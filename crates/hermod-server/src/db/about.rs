//! What the server says about itself on its pages and in its discovery
//! document: its logo, the numbers, and the reasons servers are blocked.

use super::Db;

impl Db {
    /// The kept logo's type, bytes, and when it was set.
    pub async fn brand_logo(&self) -> anyhow::Result<Option<(String, Vec<u8>, i64)>> {
        Ok(
            sqlx::query_as("SELECT mime, bytes, changed FROM brand_logo WHERE id = 1")
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// When the kept logo was set, if there is one.
    pub async fn brand_logo_changed(&self) -> anyhow::Result<Option<i64>> {
        Ok(
            sqlx::query_scalar("SELECT changed FROM brand_logo WHERE id = 1")
                .fetch_optional(&self.pool)
                .await?,
        )
    }

    /// Keeps a logo in place of any before it. Its time moves on even
    /// when set twice in a second, so the pages ask for the new one.
    pub async fn set_brand_logo(&self, mime: &str, bytes: &[u8]) -> anyhow::Result<()> {
        sqlx::query(
            "INSERT INTO brand_logo (id, mime, bytes, changed) VALUES (1, ?1, ?2,
                 max(unixepoch(), coalesce((SELECT CAST(value AS INTEGER) + 1
                     FROM settings WHERE key='last_removed_logo'), 0)))
             ON CONFLICT(id) DO UPDATE SET mime = excluded.mime, bytes = excluded.bytes,
                 changed = max(excluded.changed, brand_logo.changed + 1)",
        )
        .bind(mime)
        .bind(bytes)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Takes the logo away. Whether there was one.
    pub async fn remove_brand_logo(&self) -> anyhow::Result<bool> {
        let mut tx = self.begin_write().await?;
        // Keep only the high-water mark. Neither the bytes nor the
        // presence of a logo should survive removal.
        sqlx::query(
            "INSERT INTO settings(key,value)
            SELECT 'last_removed_logo',CAST(changed AS TEXT) FROM brand_logo WHERE id=1
            ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        )
        .execute(&mut *tx)
        .await?;
        let removed = sqlx::query("DELETE FROM brand_logo WHERE id = 1")
            .execute(&mut *tx)
            .await?
            .rows_affected()
            > 0;
        tx.commit().await?;
        Ok(removed)
    }

    /// The server's accounts, sign-ups waiting for approval left out, and
    /// those of them with a device that connected in the last 30 days.
    pub async fn account_numbers(&self) -> anyhow::Result<(u64, u64)> {
        let (all, active): (i64, i64) = sqlx::query_as(
            "SELECT COUNT(*),
                    COUNT(*) FILTER (WHERE EXISTS (
                        SELECT 1 FROM devices d
                        WHERE d.user_id = users.id AND d.last_seen > unixepoch() - 30 * 86400))
             FROM users WHERE NOT pending",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok((all.max(0) as u64, active.max(0) as u64))
    }

    /// The servers the command line blocked, with the reason it gave.
    pub async fn blocked_with_reasons(&self) -> anyhow::Result<Vec<(String, Option<String>)>> {
        Ok(sqlx::query_as(
            "SELECT domain, reason FROM federation_policy WHERE action = 'block' ORDER BY domain",
        )
        .fetch_all(&self.pool)
        .await?)
    }

    /// Sets why `domain` is blocked, or takes the reason away.
    pub async fn set_block_reason(&self, domain: &str, reason: Option<&str>) -> anyhow::Result<()> {
        sqlx::query("UPDATE federation_policy SET reason = ?2 WHERE domain = ?1")
            .bind(domain)
            .bind(reason)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn logo_revisions_survive_removal_even_if_the_clock_moves_back() -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        db.set_brand_logo("image/png", b"first").await?;
        // Put the revision ahead of the clock. No wait or clock race.
        sqlx::query("UPDATE brand_logo SET changed=4102444800")
            .execute(&db.pool)
            .await?;
        db.set_brand_logo("image/png", b"second").await?;
        assert_eq!(db.brand_logo_changed().await?, Some(4102444801));
        assert!(db.remove_brand_logo().await?);
        assert!(db.brand_logo().await?.is_none());
        assert!(!db.remove_brand_logo().await?);
        db.set_brand_logo("image/png", b"third").await?;
        assert_eq!(db.brand_logo_changed().await?, Some(4102444802));
        Ok(())
    }

    #[test]
    fn nginx_allows_a_full_logo_and_form_overhead_only_at_the_upload_route() {
        for text in [
            include_str!("../../../../packaging/nginx.conf"),
            include_str!("../../../../docs/tls-and-nginx.md"),
        ] {
            let (_, location) = text
                .split_once("location = /admin/server/logo {")
                .expect("exact logo route");
            let block = location.split_once('}').unwrap().0;
            assert!(block.contains("client_max_body_size 300k;"));
            assert!(block.contains("limit_req zone=hermod_pages"));
            assert!(block.contains("proxy_pass http://hermod;"));
        }
    }
}
