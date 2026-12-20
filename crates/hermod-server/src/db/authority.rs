//! Materialize the authority already verified by the channel's signature
//! chain. Never derive rights from a session, a capacity row or the quota
//! counter. Keep last good assignments through an unreadable update.

use super::Db;
use hermod_proto::{
    IdentityInfo, account_key, account_of_server,
    binding::{Account, Channel, Id},
    control::{Authority, rules_hash, valid_owners},
    moderation::{Admin, ChannelState, Level, first_link},
    record::Digest,
    split_address, user_key,
};
use sqlx::{Row, SqliteConnection};

pub(super) async fn principal(
    conn: &mut SqliteConnection,
    address: &str,
    domain: &str,
) -> anyhow::Result<Option<Account>> {
    let Some(address) = account_of_server(address, domain) else {
        return Ok(None);
    };
    let Some(row) = sqlx::query(
        "SELECT a.incarnation,u.identity FROM account_lifetimes a JOIN users u ON u.id=a.account
        WHERE u.name_key=? AND u.pending=0 AND u.identity IS NOT NULL",
    )
    .bind(user_key(split_address(&address).0))
    .fetch_optional(conn)
    .await?
    else {
        return Ok(None);
    };
    let Ok(info) = serde_json::from_str::<IdentityInfo>(row.try_get("identity")?) else {
        return Ok(None);
    };
    let Ok(identity) = info.identity_key.try_into() else {
        return Ok(None);
    };
    Ok(Some(Account {
        address,
        incarnation: Id(row.try_get::<&[u8], _>("incarnation")?.try_into()?),
        identity,
    }))
}

pub(crate) const REFUSED: &str =
    "Use a local Owner account and an accepted handoff. A private channel needs exactly one Owner.";

/// The caller must roll back a new write if its head or a principal
/// could not be verified. Startup reconciliation can retain uncertainty.
pub(super) async fn verified(conn: &mut SqliteConnection, room: &str) -> anyhow::Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM channels c JOIN authority_heads h ON c.id=h.channel
        WHERE c.room_id=? AND h.status='verified' AND NOT EXISTS(SELECT 1 FROM channel_owners o WHERE o.channel=c.id AND NOT o.active))")
        .bind(room).fetch_one(conn).await?)
}

/// Check ordinary staff edits and moves under the same lock as the
/// update. A handoff requires its separate two-signature transaction.
pub(super) async fn preserves(
    conn: &mut SqliteConnection,
    room: &str,
    state: &ChannelState,
) -> anyhow::Result<bool> {
    let old: Option<String> = sqlx::query_scalar("SELECT state FROM channels WHERE room_id=?")
        .bind(room)
        .fetch_one(conn)
        .await?;
    let Some(old) = old else { return Ok(false) };
    let current: ChannelState = serde_json::from_str(&old)?;
    let (Some(before), Some(after)) = (current.admins(None), state.admins(None)) else {
        return Ok(false);
    };
    Ok(after.roster.keeps_owners_from(&before.roster))
}

// Damaged bytes alone never authorize deletion. Protect the matching
// account from erasure while its key is disputed.
async fn damaged(
    conn: &mut SqliteConnection,
    id: i64,
    domain: &str,
    admins: &[Admin],
) -> anyhow::Result<()> {
    for a in admins.iter().filter(|a| a.level == Level::Owner) {
        if let Some(local) = principal(conn, &a.address, domain)
            .await?
            .filter(|v| v.identity.as_slice() == a.key)
        {
            sqlx::query("INSERT OR IGNORE INTO channel_owners(channel,address,identity,incarnation,active) VALUES(?,?,?,?,0)")
                        .bind(id).bind(local.address).bind(a.key.as_slice()).bind(local.incarnation.0.as_slice()).execute(&mut *conn).await?;
        }
    }

    Ok(())
}

async fn unknown(conn: &mut SqliteConnection, id: i64) -> anyhow::Result<()> {
    sqlx::query("UPDATE authority_heads SET status='unknown' WHERE channel=?")
        .bind(id)
        .execute(conn)
        .await?;
    Ok(())
}

/// A verified move changes the current room without changing the signed
/// origin. Missing or damaged data cannot release a holding.
pub(super) async fn index(
    conn: &mut SqliteConnection,
    room: &str,
    domain: &str,
) -> anyhow::Result<()> {
    check_head(conn, room, domain, false).await
}

// Only reconciliation of a stored signed head can close a channel here.
// A failed edit always rolls back, even if it supplies a valid signature.
async fn check_head(
    conn: &mut SqliteConnection,
    room: &str,
    domain: &str,
    startup: bool,
) -> anyhow::Result<()> {
    let Some(row)=sqlx::query("SELECT c.id,c.state,c.name IS NULL AS private,h.creation,h.origin,h.host,h.roster,h.transition,x.revision
        FROM channels c JOIN authority_heads h ON h.channel=c.id JOIN channel_controls x ON x.channel=c.id
        WHERE c.room_id=?").bind(room).fetch_optional(&mut *conn).await? else {return Ok(())};
    let id = row.try_get::<i64, _>("id")?;
    let private: bool = row.try_get("private")?;
    if row
        .try_get::<Option<&str>, _>("host")?
        .is_some_and(|h| h != domain)
    {
        return unknown(conn, id).await;
    }
    let Some(json) = row.try_get::<Option<&str>, _>("state")? else {
        if private {
            return unknown(conn, id).await;
        }
        sqlx::query("UPDATE authority_heads SET status=CASE WHEN origin IS NULL THEN 'unsigned' ELSE 'unknown' END WHERE channel=?")
            .bind(id).execute(conn).await?;
        return Ok(());
    };
    let Ok(state) = serde_json::from_str::<ChannelState>(json) else {
        return unknown(conn, id).await;
    };
    let transition = state.inheritance.as_ref().map(|i| i.digest());
    if transition.as_ref().map(|v| v.0.as_slice())
        != row.try_get::<Option<&[u8]>, _>("transition")?
    {
        return unknown(conn, id).await;
    }
    let state = super::succession::restore(conn, room, state).await?;
    let admins = state.admins(None);
    let head = admins.as_ref().map(|a| &a.roster);
    let ownerless = if head.is_none() && startup {
        state.ownerless_end()
    } else {
        None
    };
    let Some(roster) = head.or(ownerless.as_ref()) else {
        // No authority is conferred by damaged historical data. Keep
        // only a dispute for an identifiable matching local principal.
        if let Some(last) = state.rosters.last()
            && let Ok(raw) =
                serde_json::from_slice::<hermod_proto::moderation::Roster>(&last.roster)
        {
            damaged(conn, id, domain, &raw.admins).await?;
        }
        return unknown(conn, id).await;
    };
    let origin_hash = first_link(&roster.origin);
    let prev = row.try_get::<Option<&[u8]>, _>("roster")?;
    if row
        .try_get::<Option<&[u8]>, _>("origin")?
        .is_some_and(|h| h != origin_hash)
        || prev.is_some_and(|h| !state.rosters.iter().any(|r| r.hash() == h))
    {
        return unknown(conn, id).await;
    }
    let owners = roster
        .admins
        .iter()
        .filter(|a| a.level == Level::Owner)
        .collect::<Vec<_>>();
    let mut principals = Vec::with_capacity(owners.len());
    for owner in &owners {
        principals.push(
            principal(conn, &owner.address, domain)
                .await?
                .filter(|a| a.identity.as_slice() == owner.key),
        );
    }
    if !valid_owners(&roster.admins, domain, private)
        || (prev.is_none() && principals.iter().all(Option::is_none))
    {
        if startup {
            // Bind the terminal notice without granting these roles even
            // temporarily. The normal close captures recipients, retires
            // generations and deletes the channel in this same write.
            sqlx::query("UPDATE authority_heads SET host=?,origin=? WHERE channel=?")
                .bind(domain)
                .bind(origin_hash.as_slice())
                .bind(id)
                .execute(&mut *conn)
                .await?;
            Db::close_in(conn, room)
                .await?
                .ok_or_else(|| anyhow::anyhow!("Channel closure failed."))?;
            return Ok(());
        }
        return unknown(conn, id).await;
    }
    let Some(admins) = admins.as_ref() else {
        return unknown(conn, id).await;
    };
    if state.policy.is_some()
        && state
            .rules_for(room, None)
            .is_none_or(|p| p.private != private)
    {
        return unknown(conn, id).await;
    }
    let authority = Authority {
        private,
        channel: Channel {
            host: domain.into(),
            creation: Id(row.try_get::<&[u8], _>("creation")?.try_into()?),
            origin_hash,
        },
        revision: u64::try_from(row.try_get::<i64, _>("revision")?)?,
        roster: Digest(admins.pin.hash.as_slice().try_into()?),
        policy: state.policy.as_ref().map(rules_hash),
        transition,
    };
    let old = sqlx::query(
        "SELECT holding,address,identity,active,incarnation FROM channel_owners WHERE channel=?",
    )
    .bind(id)
    .fetch_all(&mut *conn)
    .await?;
    let mut unresolved = false;
    for (owner, local) in owners.iter().zip(principals) {
        let address = account_key(&owner.address);
        if let Some(existing) = old.iter().find(|r| r.get::<&str, _>("address") == address) {
            if !existing.try_get::<bool, _>("active")?
                || existing.try_get::<&[u8], _>("identity")? != owner.key
                || existing.try_get::<Option<&[u8]>, _>("incarnation")?
                    != local.as_ref().map(|a| a.incarnation.0.as_slice())
            {
                unresolved = true;
            }
            continue;
        }
        sqlx::query("INSERT INTO channel_owners(channel,address,identity,incarnation,active) VALUES(?,?,?,?,?)")
            .bind(id).bind(address).bind(&owner.key)
            .bind(local.as_ref().map(|a|a.incarnation.0.as_slice())).bind(local.is_some()).execute(&mut *conn).await?;
        unresolved |= local.is_none();
    }
    if unresolved {
        return unknown(conn, id).await;
    }
    for current in old {
        let address = current.try_get::<&str, _>("address")?;
        if !owners.iter().any(|o| account_key(&o.address) == address) {
            super::deletion::settled(
                conn,
                room,
                Some(current.try_get("holding")?),
                &authority.roster.0,
            )
            .await?;
            sqlx::query("DELETE FROM channel_owners WHERE holding=?")
                .bind(current.try_get::<&[u8], _>("holding")?)
                .execute(&mut *conn)
                .await?;
        }
    }
    sqlx::query("UPDATE authority_heads SET host=?,origin=?,roster=?,policy=?,status='verified' WHERE channel=?")
        .bind(domain).bind(origin_hash.as_slice()).bind(authority.roster.0.as_slice())
        .bind(authority.policy.map(|d|d.0.to_vec())).bind(id).execute(&mut *conn).await?;
    // A capacity row can expire long before a signed membership. Cancel
    // nominations in the same transaction as the ban, even in that case.
    if let Some(policy) = state.rules_for(room, None) {
        let places = sqlx::query(
            "SELECT a.account,p.address FROM account_places p
            JOIN account_lifetimes a ON a.incarnation=p.lifetime WHERE p.channel=?",
        )
        .bind(id)
        .fetch_all(&mut *conn)
        .await?;
        for place in places {
            if !policy.allows(place.try_get("address")?) {
                super::ownership::lapse(conn, place.try_get("account")?, Some(room)).await?;
            }
        }
    }
    Ok(())
}

/// A pre-upgrade deletion or departure lacks the exact identity. Only the
/// migration can schedule this closure. Recheck both identities, even
/// when an offline command already verified this channel's ownership.
async fn close_old_deletions(conn: &mut SqliteConnection, domain: &str) -> anyhow::Result<()> {
    let rooms: Vec<String> = sqlx::query_scalar(
        "SELECT c.room_id FROM pending_old_deletions d
         JOIN authority_heads h ON h.creation=d.creation
         JOIN channels c ON c.id=h.channel AND c.room_id=d.room
         JOIN room_generations g ON g.room=d.room AND g.generation=d.generation
         WHERE g.phase='awaiting' AND (h.host IS NULL OR h.host=?) ORDER BY c.id",
    )
    .bind(domain)
    .fetch_all(&mut *conn)
    .await?;
    for room in rooms {
        close_old_room(conn, domain, &room).await?;
    }
    // A moved or replaced room must never inherit a skipped decision.
    sqlx::query("DELETE FROM pending_old_deletions")
        .execute(conn)
        .await?;
    Ok(())
}

async fn close_old_room(
    conn: &mut SqliteConnection,
    domain: &str,
    room: &str,
) -> anyhow::Result<()> {
    // Keep a verified origin across moves. A room without a signed
    // roster has only its initial link and no observed MLS group.
    // That retirement can ask about an old copy, never erase it.
    sqlx::query(
        "UPDATE authority_heads SET host=?,origin=COALESCE(origin,?)
            WHERE channel=(SELECT id FROM channels WHERE room_id=?)",
    )
    .bind(domain)
    .bind(first_link(room).as_slice())
    .bind(room)
    .execute(&mut *conn)
    .await?;
    Db::close_in(conn, room)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Channel closure failed."))?;
    Ok(())
}

/// A frozen pre-v4 group has no device signatures binding its guest
/// passes to individual admissions. Restrict this decision to the
/// original startup snapshot and the still-unadopted first generation.
async fn close_old_guests(conn: &mut SqliteConnection, domain: &str) -> anyhow::Result<()> {
    let rows=sqlx::query("SELECT c.room_id,c.state,
        EXISTS(SELECT 1 FROM room_dues d WHERE d.room=c.room_id
        AND CASE WHEN json_valid(d.due) THEN json_type(d.due,'$.guest_ended')='object' END) AS pending
        FROM pending_room_kinds k JOIN authority_heads h ON h.creation=k.creation
        JOIN channels c ON c.id=h.channel AND c.room_id=k.room
        JOIN room_generations g ON g.room=k.room AND g.generation=1 AND g.phase='awaiting'
        WHERE k.name IS NULL AND c.name IS NULL AND h.host=? AND k.local=c.local
        AND NOT EXISTS(SELECT 1 FROM public_heads WHERE room=k.room)
        ORDER BY c.id").bind(domain).fetch_all(&mut *conn).await?;
    for row in rows {
        let room: &str = row.try_get("room_id")?;
        if row.try_get::<bool, _>("pending")? {
            close_old_room(conn, domain, room).await?;
            continue;
        }
        let passes: Vec<Option<String>> = sqlx::query_scalar(
            "SELECT join_accept FROM channel_members
            WHERE room=? AND guest_until IS NOT NULL AND guest_origin IS NULL",
        )
        .bind(room)
        .fetch_all(&mut *conn)
        .await?;
        if passes.is_empty() {
            continue;
        }
        let state: ChannelState = serde_json::from_str(row.try_get("state")?)?;
        let staff = state.admins_at(None, domain, true);
        let policy = state.rules_for(room, None);
        let restricted = passes.iter().any(|raw| {
            let Some(accept) = raw
                .as_ref()
                .and_then(|s| serde_json::from_str::<hermod_proto::JoinAccept>(s).ok())
            else {
                return true;
            };
            !staff
                .as_ref()
                .is_some_and(|a| a.roster.level_of(&accept.address).is_some())
                && !policy
                    .as_ref()
                    .is_some_and(|p| p.keeps(&accept.address, accept.at))
        });
        if restricted {
            close_old_room(conn, domain, room).await?;
        }
    }
    Ok(())
}

// Old signed rooms cannot be renamed without their owner's signatures
// on both the move and the destination rules. A private id on its own
// reveals no public name. Use only names frozen before startup.
async fn close_old_names(conn: &mut SqliteConnection, domain: &str) -> anyhow::Result<()> {
    use hermod_proto::{Reach, channel_room_id, channel_room_key, keys::room_auth_key, room_id};
    let names: Vec<String> = sqlx::query_scalar("SELECT name FROM old_public_names")
        .fetch_all(&mut *conn)
        .await?;
    let mut former = std::collections::HashSet::new();
    for name in names {
        for reach in [Reach::Local, Reach::Federated] {
            let old = room_id(&room_auth_key(&channel_room_key(&name, domain, reach)));
            if reach == Reach::Local {
                // A directory alias is a name index. Its underlying
                // private channel, membership and room do not move.
                sqlx::query("UPDATE channel_listings SET name_room=? WHERE name_room=? AND name=?")
                    .bind(channel_room_id(&name, domain, reach))
                    .bind(&old)
                    .bind(&name)
                    .execute(&mut *conn)
                    .await?;
            }
            former.insert(old);
        }
    }
    let rows=sqlx::query("SELECT c.room_id,c.name,c.local FROM pending_room_kinds d
        JOIN authority_heads h ON h.creation=d.creation
        JOIN channels c ON c.id=h.channel AND c.room_id=d.room AND c.name IS d.name AND c.local=d.local
        LEFT JOIN room_generations g ON g.room=c.room_id
        WHERE (g.phase IS NULL OR g.phase='awaiting') AND (h.host IS NULL OR h.host=?) ORDER BY c.id")
        .bind(domain).fetch_all(&mut *conn).await?;
    for row in rows {
        let room: &str = row.try_get("room_id")?;
        let close = match row.try_get::<Option<&str>, _>("name")? {
            Some(name) => {
                channel_room_id(name, domain, super::reach_of(row.try_get("local")?)) != room
            }
            None => former.contains(room),
        };
        if close {
            close_old_room(conn, domain, room).await?;
        }
    }
    sqlx::query("DELETE FROM pending_room_kinds")
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM old_public_names")
        .execute(conn)
        .await?;
    Ok(())
}

impl Db {
    /// Run inside startup, before serving any account requests. The same
    /// write lock serializes reconciliation with creation and settlement.
    pub(crate) async fn reconcile_authority(&self, domain: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            hermod_proto::validate_domain(domain).is_ok_and(|name| name == domain),
            "A canonical server domain is required before checking ownership."
        );
        self.index_stored(domain, true).await
    }

    pub(super) async fn index_stored(&self, domain: &str, startup: bool) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        if startup {
            // The connection that authenticated each partial upload
            // is gone. Discard the parts, including any clear start.
            sqlx::query("DELETE FROM group_uploads")
                .execute(&mut *tx)
                .await?;
        }
        let pending: Vec<String> = sqlx::query_scalar(
            "SELECT c.room_id FROM channels c JOIN authority_heads h ON h.channel=c.id
            WHERE h.status IN ('pending','unknown') OR h.host!=? ORDER BY c.id",
        )
        .bind(domain)
        .fetch_all(&mut *tx)
        .await?;
        for room in pending {
            check_head(&mut tx, &room, domain, startup).await?;
            if startup {
                super::places::recover(&mut tx, &room, None).await?;
            }
            if startup && !super::moved_from(&mut tx, &room).await?.is_empty() {
                super::retirements::remember(&mut tx, &room, false).await?;
            }
        }
        if startup {
            close_old_deletions(&mut tx, domain).await?;
            close_old_guests(&mut tx, domain).await?;
            close_old_names(&mut tx, domain).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Serialize a terminal account operation against new local
    /// grants, including when invoked by an offline command.
    pub async fn begin_settlement(&self, id: i64, domain: &str) -> anyhow::Result<()> {
        // An offline command may need the index before the first
        // startup. It must never close other accounts' channels.
        self.index_stored(domain, false).await?;
        let mut tx = self.begin_write().await?;
        Self::check_settled(&mut tx, id).await?;
        let done = sqlx::query("UPDATE account_lifetimes SET fenced=1 WHERE account=?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        anyhow::ensure!(done.rows_affected() == 1, "Account unavailable.");
        tx.commit().await?;
        Ok(())
    }

    /// An incomplete home index blocks account erasure. Return no facts
    /// about any affected channel to the operator.
    pub(super) async fn check_settled(conn: &mut SqliteConnection, id: i64) -> anyhow::Result<()> {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS(
            SELECT 1 FROM account_lifetimes a JOIN channel_owners o ON o.incarnation=a.incarnation
            WHERE a.account=?)",
        )
        .bind(id)
        .fetch_one(conn)
        .await?;
        anyhow::ensure!(!blocked, "Account settlement is incomplete.");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hermod_e2ee::AccountSecret;
    use hermod_proto::moderation::NextRoster;
    const HOST: &str = "example.org";

    fn config() -> crate::Config {
        crate::Config {
            domain: HOST.into(),
            ..Default::default()
        }
    }

    async fn owner(db: &Db, name: &str) -> anyhow::Result<(i64, AccountSecret, Admin)> {
        let id = db.create_user(name, "a password").await?.id;
        let secret = AccountSecret::generate();
        db.set_identity(id, &secret.identity_info()).await?;
        let admin = Admin {
            address: format!("{name}@{HOST}"),
            key: secret.identity_key(),
            level: Level::Owner,
        };
        Ok((id, secret, admin))
    }

    async fn assignments(db: &Db) -> anyhow::Result<Vec<(String, Vec<u8>, String)>> {
        Ok(sqlx::query_as("SELECT address,holding,CASE WHEN active THEN 'active' ELSE 'disputed' END FROM channel_owners ORDER BY address").fetch_all(&db.pool).await?)
    }

    async fn existing(db: &Db, room: &str, state: &ChannelState, maker: i64) -> anyhow::Result<()> {
        sqlx::query("INSERT INTO channels(room_id,state,created_by) VALUES(?,?,?)")
            .bind(room)
            .bind(serde_json::to_string(state)?)
            .bind(maker)
            .execute(&db.pool)
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn reconcile_current_signatures_preserve_only_continuous_ownership() -> anyhow::Result<()>
    {
        let db = Db::open_in_memory().await?;
        let (kim, key, k) = owner(&db, "Kim").await?;
        let (sam, second, s) = owner(&db, "Sam").await?;
        let (ana, _, a) = owner(&db, "Ana").await?;
        let mut state = ChannelState::start(
            "den",
            key.sign_roster(&NextRoster::first("den").roster(vec![k.clone()])),
        )
        .unwrap();
        let next = state
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![s.clone(), a.clone()]);
        assert!(state.extend(key.sign_roster(&next)));
        sqlx::query(
            "INSERT INTO channels(room_id,state,created_by,name) VALUES('den',?,?,'Public')",
        )
        .bind(serde_json::to_string(&state)?)
        .bind(kim)
        .execute(&db.pool)
        .await?;
        db.note_member("den", kim).await?;
        db.reconcile_authority(HOST).await?;
        let before = assignments(&db).await?;
        assert_eq!(before.len(), 2);
        assert_eq!(before[0].0, "ana@example.org");
        assert_eq!(before[1].0, "sam@example.org");
        assert!(db.begin_settlement(sam, HOST).await.is_err());
        assert!(db.delete_user("Sam").await.is_err());
        db.begin_settlement(kim, HOST).await?;
        db.erase_settled(kim, &config()).await?;
        let next = state
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![s.clone()]);
        assert!(state.extend(second.sign_roster(&next)));
        db.set_channel_state(HOST, "den", &state).await?;
        assert_eq!(assignments(&db).await?, before[1..]);
        db.begin_settlement(ana, HOST).await?;
        // A new grant cannot land behind the account's deletion fence.
        let next = state
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![s, a]);
        assert!(state.extend(second.sign_roster(&next)));
        assert!(db.set_channel_state(HOST, "den", &state).await.is_err());
        assert_eq!(assignments(&db).await?, before[1..]);
        db.erase_settled(ana, &config()).await?;
        db.reconcile_authority(HOST).await?;
        assert_eq!(assignments(&db).await?, before[1..]);
        Ok(())
    }

    #[tokio::test]
    async fn reassignment_and_reuse_cannot_restore_an_old_holding() -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let (kim, key, k) = owner(&db, "Kim").await?;
        let mut state = ChannelState::start(
            "den",
            key.sign_roster(&NextRoster::first("den").roster(vec![k])),
        )
        .unwrap();
        existing(&db, "den", &state, kim).await?;
        db.reconcile_authority(HOST).await?;
        let token = |room: &'static str| {
            sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT creation FROM authority_heads JOIN channels ON channel=id WHERE room_id=?",
            )
            .bind(room)
            .fetch_one(&db.pool)
        };
        let original = token("den").await?;
        sqlx::query("UPDATE channels SET room_id='second' WHERE room_id='den'")
            .execute(&db.pool)
            .await?;
        db.reconcile_authority(HOST).await?;
        assert_eq!(token("second").await?, original);
        db.set_identity(kim, &AccountSecret::generate().identity_info())
            .await?;
        assert_eq!(assignments(&db).await?[0].2, "disputed");
        db.set_identity(kim, &key.identity_info()).await?;
        assert_eq!(assignments(&db).await?[0].2, "disputed");
        state.rosters[0].signature[0] ^= 1;
        assert!(db.set_channel_state(HOST, "second", &state).await.is_err());
        sqlx::query("UPDATE channels SET state=? WHERE room_id='second'")
            .bind(serde_json::to_string(&state)?)
            .execute(&db.pool)
            .await?;
        db.reconcile_authority(HOST).await?;
        assert_eq!(assignments(&db).await?.len(), 1);
        assert!(db.begin_settlement(kim, HOST).await.is_err());
        sqlx::query("DELETE FROM channels")
            .execute(&db.pool)
            .await?;
        assert!(assignments(&db).await?.is_empty());
        db.begin_settlement(kim, HOST).await?;
        let old = principal(&mut *db.pool.acquire().await?, "kim@example.org", HOST)
            .await?
            .unwrap();
        db.erase_settled(kim, &config()).await?;
        let new = db.create_user("Kim", "another password").await?.id;
        db.set_identity(new, &key.identity_info()).await?;
        let fresh = principal(&mut *db.pool.acquire().await?, "kim@example.org", HOST)
            .await?
            .unwrap();
        assert_ne!(old.incarnation, fresh.incarnation);
        assert_eq!(old.identity, fresh.identity);
        existing(&db, "den", &state, new).await?;
        db.reconcile_authority(HOST).await?;
        assert_ne!(token("den").await?, original);
        assert_eq!(assignments(&db).await?[0].2, "disputed");
        assert!(db.begin_settlement(new, HOST).await.is_err());
        let (other, _, _) = owner(&db, "Sam").await?;
        db.begin_settlement(other, HOST).await?;
        db.erase_settled(other, &config()).await?;
        Ok(())
    }

    #[tokio::test]
    async fn private_creation_and_edits_cannot_change_owner_without_a_handoff() -> anyhow::Result<()>
    {
        use super::super::Maker;
        use hermod_proto::Reach;
        let db = Db::open_in_memory().await?;
        let (kim, key, k) = owner(&db, "Kim").await?;
        let (_, _, sam) = owner(&db, "Sam").await?;
        let maker = Maker {
            user_id: kim,
            private_per_account: 0,
            staff: false,
        };
        let private = hermod_e2ee::RoomKey::random();
        let den = private.id();
        let first = |admins| {
            ChannelState::start(
                &den,
                key.sign_roster(&NextRoster::first(&den).roster(admins)),
            )
            .unwrap()
        };
        let mut foreign = sam.clone();
        foreign.address = "sam@hermod.test".into();
        for state in [
            ChannelState::default(),
            first(vec![k.clone(), sam.clone()]),
            first(vec![k.clone(), foreign.clone()]),
        ] {
            assert!(
                db.create_private_channel(
                    HOST,
                    &private.auth_key(),
                    &state,
                    maker,
                    Reach::Federated
                )
                .await?
                .is_err()
            );
            assert!(db.channel_by_room(&den).await?.is_none());
        }
        let public_room = hermod_proto::channel_room_id("Club", HOST, Reach::Federated);
        let public_roster =
            NextRoster::first(&public_room).roster(vec![k.clone(), foreign.clone()]);
        let invalid = ChannelState::start(&public_room, key.sign_roster(&public_roster)).unwrap();
        let operator = crate::db::public::operator(&db).await;
        assert!(
            db.create_channel("Club", HOST, &invalid, operator, Reach::Federated)
                .await?
                .is_err()
        );
        foreign.level = Level::Moderator;
        let state = first(vec![k, foreign]);
        assert_eq!(
            db.create_private_channel(HOST, &private.auth_key(), &state, maker, Reach::Federated)
                .await?,
            Ok(true)
        );
        let mut attack = state.clone();
        let next = attack
            .admins(None)
            .unwrap()
            .next()
            .unwrap()
            .roster(vec![sam]);
        assert!(attack.extend(key.sign_roster(&next)));
        assert!(db.set_channel_state(HOST, &den, &attack).await.is_err());
        assert_eq!(db.channel_by_room(&den).await?.unwrap().1, Some(state));
        assert_eq!(assignments(&db).await?.len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn a_broken_empty_roster_is_neither_authority_nor_a_global_deletion_hold()
    -> anyhow::Result<()> {
        let db = Db::open_in_memory().await?;
        let (kim, _, _) = owner(&db, "Kim").await?;
        let (sam, _, _) = owner(&db, "Sam").await?;
        existing(&db, "den", &ChannelState::default(), kim).await?;
        db.begin_settlement(sam, HOST).await?;
        db.erase_settled(sam, &config()).await?;
        assert!(assignments(&db).await?.is_empty());
        assert_eq!(
            sqlx::query_scalar::<_, String>("SELECT status FROM authority_heads")
                .fetch_one(&db.pool)
                .await?,
            "unknown"
        );
        Ok(())
    }
}
