//! Issued only while holding SQLite's writer lock. A source write
//! invalidates outstanding senders before committing its change. Voice
//! checks the in-memory permit for each frame without database I/O.
use super::*;
use parking_lot::{Mutex, RwLock};
use std::{
    collections::HashMap,
    sync::{Arc, Weak},
};

type ActiveRooms = HashMap<String, Weak<RwLock<bool>>>;
#[derive(Clone, Default)]
pub(crate) struct Permits(Arc<Mutex<ActiveRooms>>);

// Keep the lifetime checked by the writer with the admission. A room
// name can be reused while an accepted turn is waiting to mark activity.
#[derive(PartialEq, Eq)]
enum Lifetime {
    Channel(Channel),
    Contact {
        inviter: Vec<u8>,
        recipient: Vec<u8>,
    },
}

#[derive(PartialEq, Eq)]
struct Grant {
    epoch: u64,
    member: Admission,
    lifetime: Lifetime,
}

#[derive(Clone)]
pub(crate) struct Permit {
    live: Arc<RwLock<bool>>,
    grant: Arc<Grant>,
    expires: i64,
}

impl Permit {
    pub(crate) fn admission(&self) -> &Admission {
        &self.grant.member
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.grant.epoch
    }

    /// None if the room has moved, ended or been replaced. The refresh
    /// row alone cannot tell one creation of a named channel from another.
    pub(in crate::db) async fn activity(
        &self,
        conn: &mut SqliteConnection,
    ) -> anyhow::Result<Option<bool>> {
        let group = &self.admission().group;
        let Some(row) = sqlx::query(
            "SELECT coalesce(r.said,0) AS said, h.host,h.creation,h.origin,t.inviter,t.recipient
             FROM room_generations g JOIN public_heads p USING(room,generation)
             LEFT JOIN room_refreshes r ON r.room=g.room
             LEFT JOIN channels c ON c.room_id=g.room
             LEFT JOIN authority_heads h ON h.channel=c.id
             LEFT JOIN contact_rooms t ON t.room=g.room
             WHERE g.room=? AND g.generation=? AND g.phase='active' AND p.mls_group=?",
        )
        .bind(&group.room)
        .bind(i64::try_from(group.generation)?)
        .bind(&group.group)
        .fetch_optional(conn)
        .await?
        else {
            return Ok(None);
        };
        let current = match &self.grant.lifetime {
            Lifetime::Channel(channel) => {
                row.try_get::<Option<&str>, _>("host")? == Some(&channel.host)
                    && row.try_get::<Option<&[u8]>, _>("creation")? == Some(&channel.creation.0)
                    && row.try_get::<Option<&[u8]>, _>("origin")? == Some(&channel.origin_hash)
            }
            Lifetime::Contact { inviter, recipient } => {
                row.try_get::<Option<&[u8]>, _>("inviter")? == Some(inviter)
                    && row.try_get::<Option<&[u8]>, _>("recipient")? == Some(recipient)
            }
        };
        Ok(current.then_some(row.try_get("said")?))
    }

    /// The queued recording can outlive a group. Even a new turn at
    /// the same epoch and leaf number must not inherit its recording.
    pub(in crate::db) async fn matches_recording(
        &self,
        conn: &mut SqliteConnection,
        room: &str,
        epoch: u64,
    ) -> anyhow::Result<bool> {
        let member = self.admission();
        if member.group.room != room || self.epoch() != epoch {
            return Ok(false);
        }
        let admission = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT a.admission FROM rooms r JOIN public_heads p ON p.room=r.id
             JOIN group_admissions a ON a.room=p.room
             WHERE r.id=? AND r.epoch=? AND p.generation=? AND p.mls_group=? AND a.leaf=?",
        )
        .bind(room)
        .bind(i64::try_from(epoch)?)
        .bind(i64::try_from(member.group.generation)?)
        .bind(&member.group.group)
        .bind(member.leaf)
        .fetch_optional(conn)
        .await?;
        Ok(admission
            .as_deref()
            .map(serde_json::from_slice::<Admission>)
            .transpose()?
            .as_ref()
            == Some(member))
    }

    pub(crate) fn continues(&self, old: &Self) -> bool {
        Arc::ptr_eq(&self.live, &old.live)
            && self.grant == old.grant
            && old.send(|| ()).is_some()
            && self.send(|| ()).is_some()
    }
    pub(crate) fn send<R>(&self, send: impl FnOnce() -> R) -> Option<R> {
        self.send_at(crate::history::now(), send)
    }
    pub(crate) fn expired(&self, now: i64) -> bool {
        now >= self.expires
    }
    pub(crate) fn recordable(&self, now: i64) -> bool {
        // A staff interruption can end a turn while already holding
        // this same room's read lock for the incoming talker.
        !self.expired(now) && *self.live.read_recursive()
    }
    pub(crate) fn send_at<R>(&self, now: i64, send: impl FnOnce() -> R) -> Option<R> {
        let allowed = self.live.read();
        if !*allowed || self.expired(now) {
            return None;
        }
        Some(send())
    }
}
impl Permits {
    fn issue(&self, grant: Grant, expires: i64) -> Permit {
        let grant = Arc::new(grant);
        let room = grant.member.group.room.as_str();
        let mut rooms = self.0.lock();
        if let Some(active) = rooms.get(room).and_then(Weak::upgrade) {
            return Permit {
                live: active,
                grant,
                expires,
            };
        }
        rooms.retain(|_, v| v.strong_count() != 0);
        let active = Arc::new(RwLock::new(true));
        rooms.insert(room.into(), Arc::downgrade(&active));
        Permit {
            live: active,
            grant,
            expires,
        }
    }
    pub(in crate::db) fn pause(&self, room: &str) {
        if let Some(live) = self.0.lock().remove(room).and_then(|w| w.upgrade()) {
            *live.write() = false;
        }
    }
    pub(in crate::db) fn pause_all(&self) {
        for live in self.0.lock().drain().filter_map(|(_, w)| w.upgrade()) {
            *live.write() = false;
        }
    }
}

impl Db {
    pub(crate) async fn send_permit(
        &self,
        room: &str,
        user: i64,
        session: Option<&Session>,
        epoch: Option<u64>,
    ) -> anyhow::Result<Option<Permit>> {
        let Some(s) = session.filter(|s| s.binding().challenge.room == room) else {
            return Ok(None);
        };
        use crate::voice_timing::{Stage, Start};
        #[cfg(not(feature = "voice-timing"))]
        let mut tx = self.begin_write().await?;
        #[cfg(feature = "voice-timing")]
        let mut tx = self.begin_permit_write().await?;
        let held = Start::now();
        if directory(&mut tx, user, s).await?.is_none() {
            return Ok(None);
        }
        let group = Start::now();
        let Some(live) = live::Live::load(&mut tx, room).await? else {
            return Ok(None);
        };
        group.record(Stage::LoadGroup);
        let mut check = live.head.attempt.clone();
        check.operation = Operation::Renew;
        check.control_revision = live.at.control_revision;
        let Some(place) = live.member(s) else {
            return Ok(None);
        };
        if epoch.is_some_and(|e| e != live.at.epoch) {
            return Ok(None);
        }
        // Use the pending-contact lookup to capture the two account
        // incarnations in the same snapshot as the access check.
        let contact = sqlx::query(
            "SELECT inviter,recipient,confirmation IS NULL AS pending FROM contact_rooms WHERE room=?",
        )
        .bind(room)
        .fetch_optional(&mut *tx)
        .await?;
        if contact
            .as_ref()
            .is_some_and(|row| row.get::<bool, _>("pending"))
            || live.held(&mut tx).await?
            || !super::super::rotation::current(&mut tx, &live.key).await?
            || !access(&mut tx, s, &live.head.channel, &check).await?
        {
            return Ok(None);
        }
        let member = place.clone();
        let lifetime = match contact {
            Some(row) => Lifetime::Contact {
                inviter: row.try_get("inviter")?,
                recipient: row.try_get("recipient")?,
            },
            None => Lifetime::Channel(live.head.channel),
        };
        let permit = self.permits.issue(
            Grant {
                epoch: live.at.epoch,
                member,
                lifetime,
            },
            s.binding().challenge.expires,
        );
        tx.commit().await?;
        held.record(Stage::WriterHeld);
        Ok(Some(permit))
    }
}

/// Repeat the check inside the writer. A recording may have spent
/// time waiting for storage after the last packet was relayed.
pub(in crate::db) async fn blocked(
    conn: &mut SqliteConnection,
    room: &str,
    epoch: u64,
) -> anyhow::Result<bool> {
    let Some(row) = sqlx::query(
        "SELECT p.proposer, g.phase!='active' OR g.epoch!=?2
         OR EXISTS(SELECT 1 FROM channels c WHERE c.room_id=?1 AND (c.suspended_at!=0
            OR EXISTS(SELECT 1 FROM channel_holds h WHERE h.channel=c.id))) AS held
         FROM room_generations g LEFT JOIN public_heads p USING(room,generation) WHERE g.room=?1",
    )
    .bind(room)
    .bind(i64::try_from(epoch)?)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(false);
    };
    let Some(proposer) = row.try_get::<Option<&[u8]>, _>("proposer")? else {
        return Ok(true);
    };
    Ok(row.try_get::<bool, _>("held")?
        || contacts::pending(conn, room).await?
        || pending(conn, room).await?
        || !super::super::rotation::current(conn, &serde_json::from_slice(proposer)?).await?)
}

/// A history request cannot block its own completion. It and a
/// routine request for fresh keys are not removal authority.
pub(super) async fn pending(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM removal_causes WHERE room=?1)
         OR EXISTS(SELECT 1 FROM group_admissions WHERE room=?1 AND guest_wait)
         OR EXISTS(SELECT 1 FROM room_dues WHERE room=?1
            AND json_type(due,'$.history') IS NULL AND due NOT IN ('\"rules\"','\"refresh\"'))",
    )
    .bind(room)
    .fetch_one(conn)
    .await?)
}
