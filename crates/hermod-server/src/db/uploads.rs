//! Quarantine untrusted parts until the device authorizes the complete
//! manifest. A device may resume on another connection with the same
//! identity, membership signer and list. Recheck the session each time.
use super::{Db, ownership::directory};
use hermod_proto::{
    binding::{Attempt, Id, Operation, Session},
    objects::{Assembly, Commit, Manifest, Object, Part, PartError, STAGING_SECONDS, Transfer},
    proposed::Reason,
    record::Digest,
    wire::Event,
};
use sqlx::{Row, SqliteConnection};

// Include manifests so many tiny recovery pages cannot evade the limit.
const STAGING_BYTES: i64 = 128 * 1024 * 1024;
const STAGING_SLOTS: i64 = 1024;
const ACCOUNT_SLOTS: i64 = 16;
const ACCOUNT_BYTES: i64 = 16 * 1024 * 1024;

fn room_for_part(total: i64, owned: i64, added: i64) -> bool {
    added <= STAGING_BYTES - total && added <= ACCOUNT_BYTES - owned
}

fn object_name(manifest: &Manifest) -> anyhow::Result<String> {
    let mut name = serde_json::to_string(&manifest.object)?;
    if manifest.object == Object::RestartEvidence {
        name.push_str(&hermod_proto::to_b64(&manifest.digest.0));
    }
    Ok(name)
}

fn permitted(m: &Manifest) -> bool {
    use Operation::*;
    m.transfer == Transfer::Submit
        && m.valid()
        && match m.object {
            Object::SealedInfo => m.scope.operation != Control,
            Object::Commit => !matches!(m.scope.operation, Control | Repair),
            Object::PublicTree | Object::InitialInfo => {
                matches!(m.scope.operation, Create | StartOver)
            }
            Object::SealedJoin => m.scope.operation == Join,
            Object::RestartEvidence => m.scope.operation == StartOver,
            Object::ReplayEvidence | Object::RemovalState | Object::AdmissionProof => false,
        }
}

struct Scope<'a> {
    room: &'a str,
    actor: Digest,
    account: Digest,
    bound: Vec<u8>,
    session: Id,
}
impl<'a> Scope<'a> {
    fn new(session: &'a Session, a: &Attempt) -> anyhow::Result<Self> {
        let b = session.binding();
        let device = &b.membership.cert;
        Ok(Self {
            room: &b.challenge.room,
            account: Digest::of("upload account", &[&b.challenge.account.incarnation.0]),
            actor: Digest::of(
                "upload owner",
                &[&b.challenge.account.incarnation.0, device.device.as_bytes()],
            ),
            bound: serde_json::to_vec(&(a, b.membership_key, b.list_hash, &device.key))?,
            session: b.challenge.session,
        })
    }

    async fn discard(&self, conn: &mut SqliteConnection) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM group_uploads WHERE room=? AND actor=?")
            .bind(self.room)
            .bind(self.actor.0.as_slice())
            .execute(conn)
            .await?;
        Ok(())
    }

    async fn store(
        &self,
        conn: &mut SqliteConnection,
        part: Part,
        now: i64,
    ) -> anyhow::Result<Result<(), Reason>> {
        let m = &part.manifest;
        let name = object_name(m)?;
        let manifest = serde_json::to_vec(m)?;
        let attempt = m.scope.attempt.0;
        let row = sqlx::query("SELECT scope,expires FROM group_uploads WHERE room=? AND actor=?")
            .bind(self.room)
            .bind(self.actor.0.as_slice())
            .fetch_optional(&mut *conn)
            .await?;
        if row
            .as_ref()
            .is_none_or(|r| r.get::<i64, _>("expires") > now)
            && crate::clock::may_delete_by_time()
        {
            sqlx::query("DELETE FROM group_uploads WHERE expires<=?")
                .bind(now)
                .execute(&mut *conn)
                .await?;
        }
        let start = if let Some(row) = row {
            let expires: i64 = row.try_get("expires")?;
            if expires <= now {
                self.discard(conn).await?;
                return Ok(Err(Reason::Stale));
            }
            if row.try_get::<&[u8], _>("scope")? != self.bound {
                return Ok(Err(Reason::Conflict));
            }
            sqlx::query(
                "UPDATE group_uploads SET account=? WHERE room=? AND actor=? AND account IS NULL",
            )
            .bind(self.account.0.as_slice())
            .bind(self.room)
            .bind(self.actor.0.as_slice())
            .execute(&mut *conn)
            .await?;
            expires - STAGING_SECONDS
        } else {
            let (total, owned): (i64, i64) = sqlx::query_as(
                "SELECT count(*),count(*) FILTER(WHERE account=?) FROM group_uploads",
            )
            .bind(self.account.0.as_slice())
            .fetch_one(&mut *conn)
            .await?;
            if total >= STAGING_SLOTS || owned >= ACCOUNT_SLOTS {
                return Ok(Err(Reason::Unavailable));
            }
            sqlx::query(
                "INSERT INTO group_uploads(room,actor,attempt,scope,expires,account) VALUES(?,?,?,?,?,?)",
            )
            .bind(self.room)
            .bind(self.actor.0.as_slice())
            .bind(attempt.as_slice())
            .bind(&self.bound)
            .bind(now + STAGING_SECONDS)
            .bind(self.account.0.as_slice())
            .execute(&mut *conn)
            .await?;
            now
        };
        // Revalidate duplicate bytes with the protocol assembler. The
        // deadline belongs to the attempt, never to its newest part.
        let mut assembly = Assembly::new(m.clone(), self.session, start)?;
        let rows=sqlx::query("SELECT manifest,part,bytes FROM group_parts WHERE room=? AND actor=? AND object=? ORDER BY part")
            .bind(self.room).bind(self.actor.0.as_slice()).bind(&name).fetch_all(&mut *conn).await?;
        let mut duplicate = false;
        for row in rows {
            let stored = Part {
                manifest: serde_json::from_slice(row.try_get("manifest")?)?,
                index: row.try_get("part")?,
                bytes: row.try_get("bytes")?,
            };
            duplicate |= stored.index == part.index;
            if assembly.put(self.session, stored, now).is_err() {
                self.discard(conn).await?;
                return Ok(Err(Reason::Conflict));
            }
        }
        if assembly.put(self.session, part.clone(), now).is_err()
            || !matches!(assembly.finish(now), Ok(_) | Err(PartError::Incomplete))
        {
            self.discard(conn).await?;
            return Ok(Err(Reason::Invalid));
        }
        if !duplicate {
            let (total, owned): (i64, i64) = sqlx::query_as(
                "SELECT coalesce(sum(size),0),coalesce(sum(size) FILTER(WHERE account=?),0)
                FROM (SELECT account,length(bytes)+length(manifest)+length(object) AS size
                      FROM group_parts JOIN group_uploads USING(room,actor))",
            )
            .bind(self.account.0.as_slice())
            .fetch_one(&mut *conn)
            .await?;
            let added = i64::try_from(part.bytes.len() + manifest.len() + name.len())?;
            if !room_for_part(total, owned, added) {
                self.discard(conn).await?;
                return Ok(Err(Reason::Unavailable));
            }
            sqlx::query("INSERT INTO group_parts(room,actor,object,part,manifest,bytes) VALUES(?,?,?,?,?,?)")
                .bind(self.room).bind(self.actor.0.as_slice()).bind(name).bind(part.index)
                .bind(manifest).bind(part.bytes).execute(conn).await?;
        }
        Ok(Ok(()))
    }
}
/// A late reply must never discard a newer upload for the same device.
pub(super) async fn discard_attempt(
    conn: &mut SqliteConnection,
    session: &Session,
    a: &Attempt,
) -> anyhow::Result<()> {
    let scope = Scope::new(session, a)?;
    sqlx::query("DELETE FROM group_uploads WHERE room=? AND actor=? AND scope=?")
        .bind(scope.room)
        .bind(scope.actor.0.as_slice())
        .bind(scope.bound)
        .execute(conn)
        .await?;
    Ok(())
}

/// Reassemble against the device's signed manifest inside the accepting
/// transaction. Deleting the upload rolls back with a failed MLS write.
pub(super) async fn consume(
    conn: &mut SqliteConnection,
    session: &Session,
    commit: &Commit,
    now: i64,
) -> anyhow::Result<Option<std::collections::HashMap<Object, Vec<u8>>>> {
    Ok(assemble(conn, session, commit, now)
        .await?
        .and_then(|(objects, pages)| pages.is_empty().then_some(objects)))
}

pub(super) async fn assemble(
    conn: &mut SqliteConnection,
    session: &Session,
    commit: &Commit,
    now: i64,
) -> anyhow::Result<
    Option<(
        std::collections::HashMap<Object, Vec<u8>>,
        Vec<(Digest, Vec<u8>)>,
    )>,
> {
    let mut pages = Vec::new();
    let scope = Scope::new(session, &commit.attempt)?;
    let Some(expires) = sqlx::query_scalar::<_, i64>(
        "SELECT expires FROM group_uploads WHERE room=? AND actor=? AND scope=? AND expires>?",
    )
    .bind(scope.room)
    .bind(scope.actor.0.as_slice())
    .bind(&scope.bound)
    .bind(now)
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };
    let mut objects = std::collections::HashMap::new();
    for m in &commit.objects {
        let mut a = Assembly::new(m.clone(), scope.session, expires - STAGING_SECONDS)?;
        let rows=sqlx::query("SELECT manifest,part,bytes FROM group_parts WHERE room=? AND actor=? AND object=? ORDER BY part")
            .bind(scope.room).bind(scope.actor.0.as_slice()).bind(object_name(m)?).fetch_all(&mut *conn).await?;
        for row in rows {
            let part = Part {
                manifest: serde_json::from_slice(row.try_get("manifest")?)?,
                index: row.try_get("part")?,
                bytes: row.try_get("bytes")?,
            };
            if a.put(scope.session, part, now).is_err() {
                return Ok(None);
            }
        }
        let Ok(bytes) = a.finish(now) else {
            return Ok(None);
        };
        if m.object == Object::RestartEvidence {
            pages.push((m.digest, bytes));
        } else if objects.insert(m.object, bytes).is_some() {
            return Ok(None);
        }
    }
    scope.discard(conn).await?;
    Ok(Some((objects, pages)))
}

impl Db {
    pub(crate) async fn stage_part(
        &self,
        user: i64,
        session: &Session,
        part: Part,
    ) -> anyhow::Result<Option<Event>> {
        let now = crate::history::now();
        let m = &part.manifest;
        let mut tx = self.begin_write().await?;
        if !permitted(m)
            || session.binding().challenge.room != m.scope.group.room
            || directory(&mut tx, user, session).await?.is_none()
        {
            return Ok(None);
        }
        let held:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND suspended_until>?)
            OR EXISTS(SELECT 1 FROM channel_holds h JOIN channels c ON h.channel=c.id WHERE c.room_id=?)")
            .bind(user).bind(now).bind(&m.scope.group.room).fetch_one(&mut *tx).await?;
        if held {
            return Ok(None);
        }
        let scope = Scope::new(session, &m.scope)?;
        let request = Digest::of("upload part", &[&serde_json::to_vec(&part)?]);
        let event = match scope.store(&mut tx, part, now).await? {
            Ok(()) => Event::Received { request },
            Err(reason) => Event::Refused { request, reason },
        };
        tx.commit().await?;
        Ok(Some(event))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermod_proto::{TREE_PART, binding::Group};
    use sqlx::SqliteConnection;

    #[test]
    fn staging_counts_the_whole_part_against_both_byte_limits() {
        let bytes = TREE_PART as i64;
        assert!(room_for_part(
            STAGING_BYTES - bytes,
            ACCOUNT_BYTES - bytes,
            bytes
        ));
        assert!(!room_for_part(STAGING_BYTES - bytes + 1, 0, bytes));
        assert!(!room_for_part(
            ACCOUNT_BYTES,
            ACCOUNT_BYTES - bytes + 1,
            bytes
        ));
    }

    async fn count(c: &mut SqliteConnection) -> anyhow::Result<i64> {
        Ok(sqlx::query_scalar("SELECT COUNT(*) FROM group_parts")
            .fetch_one(c)
            .await?)
    }

    #[tokio::test]
    async fn assembly_is_scoped_bounded_and_expires_from_the_first_byte() -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let mut tx = db.begin_write().await?;
        let room = hermod_proto::to_b64(&[7; 32]);
        let scope = Scope {
            room: &room,
            actor: Digest::of("device", &[b"test"]),
            account: Digest::of("account", &[b"Kim"]),
            bound: vec![1],
            session: Id::fresh(),
        };
        let group = Group {
            room: room.clone(),
            generation: 1,
            group: [room.as_bytes(), b"\0", &[1; 16]].concat(),
        };
        let attempt = Attempt {
            group,
            base: 0,
            revision: 1,
            control_revision: 1,
            operation: Operation::Create,
            attempt: Id::fresh(),
        };
        let tree = vec![7; TREE_PART + 1];
        let m = Manifest::describe(attempt, Transfer::Submit, Object::PublicTree, &tree).unwrap();
        let last = Part {
            manifest: m.clone(),
            index: 1,
            bytes: vec![7],
        };
        let first = Part {
            manifest: m,
            index: 0,
            bytes: vec![7; TREE_PART],
        };
        assert!(permitted(&first.manifest));
        // A second device on the same account cannot take another
        // share. Use tiny last fragments, one open attempt per device.
        for device in 0u8..16 {
            let sibling = Scope {
                actor: Digest::of("other device", &[&[device]]),
                bound: vec![1],
                ..scope
            };
            assert_eq!(
                sibling
                    .store(&mut tx, last.clone(), -STAGING_SECONDS)
                    .await?,
                Ok(())
            );
        }
        assert_eq!(
            scope.store(&mut tx, last.clone(), -1).await?,
            Err(Reason::Unavailable)
        );
        let sam = Scope {
            account: Digest::of("account", &[b"Sam"]),
            actor: Digest::of("device", &[b"Sam"]),
            bound: vec![1],
            ..scope
        };
        assert_eq!(sam.store(&mut tx, last.clone(), -1).await?, Ok(()));
        sam.discard(&mut tx).await?;
        // Reclaim expired attempts during admission, before the hourly sweep.

        assert_eq!(scope.store(&mut tx, last.clone(), 0).await?, Ok(()));
        assert_eq!(scope.store(&mut tx, last.clone(), 10).await?, Ok(()));
        assert_eq!(count(&mut tx).await?, 1);
        let other = Scope {
            bound: vec![2],
            ..scope
        };
        assert_eq!(
            other.store(&mut tx, first.clone(), 15).await?,
            Err(Reason::Conflict)
        );
        assert_eq!(scope.store(&mut tx, first.clone(), 20).await?, Ok(()));
        assert_eq!(count(&mut tx).await?, 2);
        let mut forged = last.clone();
        forged.bytes[0] ^= 1;
        assert_eq!(
            scope.store(&mut tx, forged.clone(), 30).await?,
            Err(Reason::Invalid)
        );
        assert_eq!(count(&mut tx).await?, 0);
        assert_eq!(scope.store(&mut tx, first.clone(), 40).await?, Ok(()));
        assert_eq!(
            scope.store(&mut tx, forged, 41).await?,
            Err(Reason::Invalid)
        );
        assert_eq!(count(&mut tx).await?, 0);
        assert_eq!(scope.store(&mut tx, last.clone(), 50).await?, Ok(()));
        assert_eq!(
            scope.store(&mut tx, last, 50 + STAGING_SECONDS - 1).await?,
            Ok(())
        );
        assert_eq!(
            scope.store(&mut tx, first, 50 + STAGING_SECONDS).await?,
            Err(Reason::Stale)
        );
        assert_eq!(count(&mut tx).await?, 0);
        Ok(())
    }
}
