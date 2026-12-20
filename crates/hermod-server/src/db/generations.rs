//! Cutover is a database decision. Read the fixed deadline and the
//! first verified open under the same write lock as retirement.
use super::Db;
use anyhow::{Context, ensure};
use hermod_mls::storage::Storage;
use hermod_proto::{binding::Session, wire::Adoption};
use sqlx::{Row, SqliteConnection};

#[cfg(test)]
mod opening;

pub(super) async fn awaiting(
    conn: &mut SqliteConnection,
    room: &str,
) -> anyhow::Result<Option<Adoption>> {
    let Some(row)=sqlx::query("SELECT generation,epoch,cutover,opened FROM room_generations WHERE room=? AND phase='awaiting'")
        .bind(room).fetch_optional(conn).await? else {return Ok(None)};
    Ok(Some(Adoption {
        room: room.into(),
        generation: row.try_get::<i64, _>("generation")?.try_into()?,
        epoch: row.try_get::<i64, _>("epoch")?.try_into()?,
        cutover: row.try_get("cutover")?,
        opened: row.try_get("opened")?,
    }))
}

async fn retire(conn: &mut SqliteConnection, start: &Adoption, now: i64) -> anyhow::Result<()> {
    ensure!(start.retire(now), "Room is still eligible for adoption.");
    super::retirements::remember(conn, &start.room, false).await?;
    let done=sqlx::query("UPDATE room_generations SET phase='retired',revision=revision+1,cutover=NULL,epoch=0
        WHERE room=? AND generation=? AND phase='awaiting' AND opened IS NULL AND epoch=? AND cutover=?")
        .bind(&start.room).bind(i64::try_from(start.generation)?).bind(i64::try_from(start.epoch)?).bind(start.cutover)
        .execute(&mut *conn).await?;
    ensure!(done.rows_affected() == 1, "Room changed while retiring.");
    // The channel, authorities, active access restrictions, source
    // facts and monotonic counters survive. Nothing sealed for that
    // audience can be delivered to a fresh group.
    remove_sealed(conn, &start.room).await
}

/// Retire through the library so queued external proposals go before
/// their group. Never delete the adapter's rows by a guessed SQL layout.
pub(super) async fn retire_public(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<()> {
    let public = sqlx::query("SELECT generation,mls_group,proposer FROM public_heads WHERE room=?")
        .bind(room)
        .fetch_optional(&mut *conn)
        .await?;
    if let Some(row) = public {
        let group = hermod_proto::binding::Group {
            room: room.into(),
            generation: row.try_get::<i64, _>("generation")?.try_into()?,
            group: row.try_get("mls_group")?,
        };
        hermod_mls::observer::Observer::retire(&Storage::new(conn), &group)?;
        sqlx::query("DELETE FROM public_heads WHERE room=?")
            .bind(room)
            .execute(&mut *conn)
            .await?;
        super::rotation::release(conn, row.try_get("proposer")?).await?;
    }
    Ok(())
}

pub(super) async fn end(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<()> {
    retire_public(conn, room).await?;
    remove_sealed(conn, room).await?;
    for sql in [
        "DELETE FROM removal_causes WHERE room=?",
        "DELETE FROM room_dues WHERE room=?",
        "DELETE FROM room_retention WHERE room=?",
        "UPDATE room_generations SET phase='ended',epoch=0,revision=revision+1,opened=NULL,cutover=NULL WHERE room=? AND phase!='ended'",
    ] {
        sqlx::query(sql).bind(room).execute(&mut *conn).await?;
    }
    Ok(())
}

async fn remove_sealed(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<()> {
    for sql in [
        "DELETE FROM group_uploads WHERE room=?",
        "DELETE FROM group_attempts WHERE room=?",
        "DELETE FROM history_handoffs WHERE room=?",
        "DELETE FROM history_bundles WHERE room=?",
        "DELETE FROM room_refreshes WHERE room=?",
        "DELETE FROM room_watches WHERE room_id=?",
        "DELETE FROM room_items WHERE room=?",
        "DELETE FROM room_welcome WHERE room=?",
        "DELETE FROM federation_outbox WHERE room=?",
        "DELETE FROM rooms WHERE id=?",
    ] {
        sqlx::query(sql).bind(room).execute(&mut *conn).await?;
    }
    Ok(())
}

impl Db {
    pub(super) async fn prepare_observer_storage(&self) -> anyhow::Result<()> {
        let mut conn = self.pool.acquire().await?;
        // The adapter owns its migrations and begins its own transaction.
        // Never hand it a transaction already borrowed for a Hermod write.
        tokio::task::spawn_blocking(move || {
            Storage::new(&mut conn)
                .run_migrations()
                .context("preparing public group storage")
        })
        .await??;
        Ok(())
    }

    /// Called only for an authenticated member after room access, the
    /// signed list and the membership signer have been checked. An open
    /// from a known but stale epoch still qualifies. A poll never does.
    /// Return whether the room still exists after applying its deadline.
    pub(crate) async fn record_member_open(
        &self,
        user: i64,
        session: &Session,
    ) -> anyhow::Result<bool> {
        let auth = session.binding();
        let mut tx = self.begin_write().await?;
        ensure!(
            super::ownership::directory(&mut tx, user, session)
                .await?
                .is_some(),
            "Room identity changed."
        );
        let room = &auth.challenge.room;
        let existing = if auth.opening.is_some()
            && let Some(frozen) = awaiting(&mut tx, room).await?
            && !frozen.retire(crate::history::now())
            && frozen.opened.is_none()
        {
            super::groups::existing_open(&mut tx, session, &frozen).await?
        } else {
            false
        };
        let now = crate::history::now();
        ensure!(auth.challenge.expires > now, "Room session expired.");
        decide(&mut tx, room, now, existing).await?;
        let exists = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM rooms WHERE id=?)")
            .bind(room)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(exists)
    }

    pub(super) async fn retire_unopened(&self, now: i64) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        let rooms: Vec<String> = sqlx::query_scalar(
            "SELECT room FROM room_generations WHERE phase='awaiting'
            AND opened IS NULL AND cutover<=? ORDER BY cutover LIMIT 128",
        )
        .bind(now.saturating_sub(hermod_proto::wire::ADOPTION_SECONDS))
        .fetch_all(&mut *tx)
        .await?;
        for room in rooms {
            decide(&mut tx, &room, now, false).await?;
        }
        sqlx::query("DELETE FROM group_uploads WHERE expires<=?")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM restart_requests WHERE expires<=?")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        let cutoff = super::groups::replay::cutoff(now);
        sqlx::query("DELETE FROM invitation_windows WHERE accepted<=? OR
            last_epoch-epoch+(SELECT epoch FROM room_generations g WHERE g.room=invitation_windows.room)>=?")
            .bind(cutoff).bind(i64::try_from(hermod_proto::objects::REPLAY_COMMITS)?)
            .execute(&mut *tx).await?;
        sqlx::query("DELETE FROM retired_handshakes WHERE accepted<=? OR
            last_epoch-epoch+(SELECT epoch FROM room_generations g WHERE g.room=retired_handshakes.room)>=?")
            .bind(cutoff).bind(i64::try_from(hermod_proto::objects::REPLAY_COMMITS)?)
            .execute(&mut *tx).await?;
        sqlx::query("DELETE FROM move_changes WHERE accepted<=?")
            .bind(cutoff)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM group_attempts WHERE at<=?")
            .bind(cutoff)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM group_replay WHERE accepted<=? OR epoch<=(SELECT epoch-? FROM room_generations g WHERE g.room=group_replay.room)")
            .bind(cutoff)
            .bind(i64::try_from(hermod_proto::objects::REPLAY_COMMITS)?).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }
}

async fn decide(
    conn: &mut SqliteConnection,
    room: &str,
    now: i64,
    member: bool,
) -> anyhow::Result<Option<Adoption>> {
    let Some(mut start) = awaiting(conn, room).await? else {
        return Ok(None);
    };
    if start.retire(now) {
        retire(conn, &start, now).await?;
        return Ok(None);
    }
    if member && start.opened.is_none() {
        ensure!(start.admit_open(now), "Cannot verify the adoption time.");
        sqlx::query("UPDATE room_generations SET opened=? WHERE room=? AND phase='awaiting' AND opened IS NULL")
            .bind(now).bind(room).execute(conn).await?;
    }
    Ok(Some(start))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn restart_discards_staging_and_only_expired_attempts_are_swept() -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        sqlx::query(
            "INSERT INTO room_generations(room,generation,revision,phase,epoch)
            VALUES('den',1,1,'active',0)",
        )
        .execute(&db.pool)
        .await?;
        sqlx::query("INSERT INTO group_uploads(room,actor,attempt,scope,expires) VALUES('den',X'01',X'02',X'03',9999999999)")
            .execute(&db.pool).await?;
        sqlx::query(
            "INSERT INTO group_parts(room,actor,object,part,manifest,bytes)
            VALUES('den',X'01','initial_info',0,X'04',X'05')",
        )
        .execute(&db.pool)
        .await?;
        sqlx::query(
            "INSERT INTO group_attempts(room,generation,attempt,actor,digest,result,at)
            VALUES('den',1,X'01',X'02',X'03',X'04',100),('den',1,X'02',X'02',X'03',X'04',101)",
        )
        .execute(&db.pool)
        .await?;
        db.reconcile_authority("example.org").await?;
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT (SELECT count(*) FROM group_parts)+(SELECT count(*) FROM group_uploads)"
            )
            .fetch_one(&db.pool)
            .await?,
            0
        );
        db.retire_unopened(100 + 30 * 86400).await?;
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT at FROM group_attempts")
                .fetch_all(&db.pool)
                .await?,
            [101]
        );
        Ok(())
    }
}
