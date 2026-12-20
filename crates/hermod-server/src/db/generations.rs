//! Current public group storage and expiry of replay evidence.
use super::Db;
use anyhow::{Context, ensure};
use hermod_mls::storage::Storage;
use hermod_proto::binding::Session;
use sqlx::{Row, SqliteConnection};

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
        "UPDATE room_generations SET phase='ended',epoch=0,revision=revision+1 WHERE room=? AND phase!='ended'",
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

    /// Recheck the session and account after the room access decision.
    pub(crate) async fn check_member_open(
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
        let now = crate::history::now();
        ensure!(auth.challenge.expires > now, "Room session expired.");
        let exists = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM rooms WHERE id=?)")
            .bind(room)
            .fetch_one(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(exists)
    }

    pub(super) async fn sweep_group_evidence(&self, now: i64) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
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
        db.sweep_group_evidence(100 + 30 * 86400).await?;
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT at FROM group_attempts")
                .fetch_all(&db.pool)
                .await?,
            [101]
        );
        Ok(())
    }
}
