//! The authenticated and pre-login paths share these transactions.
//! Mail is handed to its worker only after a successful commit.
use super::{AuthError, Db};
use crate::{
    AppState,
    auth::Step,
    email::{Code, Mailer, NOT_READY, SEND_ERROR, Settings},
    history::now,
};
use anyhow::ensure;
use hermod_proto::{
    ServerMessage, ServerRole,
    email::{
        Change, Event, Kind, MAX_RULES_BYTES, MAX_WAIT_SECONDS, Pending, Policy, Request, Status,
    },
};
use sqlx::{Row, SqliteConnection};

const TAKEN: &str = "That address is already used by an account on this server.";
const INCORRECT: &str = "That code is incorrect or expired. Send another code if needed.";
const STALE: &str = "That request is no longer current.";
const FAILED: &str = "Could not complete the request. Try again later.";
const RULES: &str = "Read and agree to the current server rules.";
const RATE: &str = "Too many attempts. Try again later.";

pub(crate) struct Registration {
    pub code: Option<Code>,
    pub rules: Option<u64>,
    pub settings: Settings,
}

pub(super) async fn policy(
    conn: &mut SqliteConnection,
    settings: &Settings,
) -> anyhow::Result<Policy> {
    let r=sqlx::query("SELECT required,reset,wait_seconds,accounts_per_address,body,version FROM email_settings CROSS JOIN server_rules")
        .fetch_one(conn).await?;
    Ok(Policy {
        ready: settings.enabled,
        require: r
            .try_get::<Option<bool>, _>("required")?
            .unwrap_or_default(),
        password_reset: settings.enabled
            && r.try_get::<Option<bool>, _>("reset")?
                .unwrap_or(settings.password_reset),
        wait_seconds: r
            .try_get::<Option<u32>, _>("wait_seconds")?
            .unwrap_or(settings.wait_seconds),
        accounts_per_address: r
            .try_get::<Option<u32>, _>("accounts_per_address")?
            .unwrap_or(settings.accounts_per_address),
        rules: r.try_get("body")?,
        version: r.try_get::<i64, _>("version")?.try_into()?,
    })
}

async fn free(
    conn: &mut SqliteConnection,
    mailbox: &[u8],
    user: i64,
    cap: u32,
) -> anyhow::Result<bool> {
    let used: i64 = sqlx::query_scalar("SELECT count(*) FROM users WHERE mailbox=? AND id<>?")
        .bind(mailbox)
        .bind(user)
        .fetch_one(conn)
        .await?;
    Ok(used < i64::from(cap))
}

async fn save(
    conn: &mut SqliteConnection,
    user: i64,
    purpose: &str,
    code: &Code,
) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO email_challenges(account,purpose,operation,mailbox,proof,expires)
        VALUES(?,?,?,?,?,?) ON CONFLICT(account,purpose) DO UPDATE SET operation=excluded.operation,
        mailbox=excluded.mailbox, proof=excluded.proof, expires=excluded.expires, remaining=5",
    )
    .bind(user)
    .bind(purpose)
    .bind(&code.operation)
    .bind(code.mailbox.as_slice())
    .bind(&code.proof)
    .bind(now() + 900)
    .execute(conn)
    .await?;
    Ok(())
}

impl Registration {
    pub(super) async fn apply(
        &self,
        conn: &mut SqliteConnection,
        user: i64,
        approval: bool,
    ) -> Result<(), AuthError> {
        let p = policy(conn, &self.settings).await?;
        if self.rules != p.agreement() {
            return Err(AuthError::Invalid(RULES.into()));
        }
        if p.require != self.code.is_some() {
            return Err(AuthError::Invalid(
                "Sign-up settings changed. Try again.".into(),
            ));
        }
        if let Some(code) = &self.code {
            if !free(conn, &code.mailbox, user, p.accounts_per_address).await? {
                return Err(AuthError::Invalid(TAKEN.into()));
            }
            sqlx::query("UPDATE users SET pending=1,mailbox=?,verify_until=?,approval_after_email=? WHERE id=?")
                .bind(code.mailbox.as_slice()).bind(now()+86400).bind(approval).bind(user)
                .execute(&mut *conn).await.map_err(anyhow::Error::from)?;
            save(conn, user, "signup", code).await?;
        }
        if let Some(version) = self.rules {
            sqlx::query(
                "UPDATE users SET agreed_at=?, agreed_version=?2,rules_seen=?2 WHERE id=?3",
            )
            .bind(now())
            .bind(version as i64)
            .bind(user)
            .execute(conn)
            .await
            .map_err(anyhow::Error::from)?;
        }
        Ok(())
    }
}

impl Db {
    /// Also cover a change of the on-disk policy while stopped and
    /// suspensions recorded before the cancellation trigger existed.
    pub(crate) async fn reconcile_resets(&self, settings: &Settings) -> anyhow::Result<()> {
        let mut tx = self.begin_write().await?;
        let enabled = policy(&mut tx, settings).await?.password_reset;
        sqlx::query(
            "DELETE FROM email_resets WHERE NOT ? OR NOT EXISTS
            (SELECT 1 FROM users WHERE id=account AND auth_generation=generation
            AND NOT disabled AND NOT pending AND suspended_until<=?)",
        )
        .bind(enabled)
        .bind(now())
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM email_challenges WHERE purpose='reset' AND (NOT ? OR
            account IN (SELECT id FROM users WHERE disabled OR pending OR suspended_until>?))",
        )
        .bind(enabled)
        .bind(now())
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn email_policy(&self, settings: &Settings) -> anyhow::Result<Policy> {
        policy(&mut *self.pool.acquire().await?, settings).await
    }

    pub(super) async fn cancel_email_resets(conn: &mut SqliteConnection) -> anyhow::Result<()> {
        sqlx::query("DELETE FROM email_resets")
            .execute(&mut *conn)
            .await?;
        sqlx::query("DELETE FROM email_challenges WHERE purpose='reset'")
            .execute(&mut *conn)
            .await?;
        Ok(())
    }

    pub async fn has_email_addresses(&self) -> anyhow::Result<bool> {
        Ok(
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE mailbox IS NOT NULL)")
                .fetch_one(&self.pool)
                .await?,
        )
    }

    pub async fn change_email_policy(
        &self,
        settings: &Settings,
        actor: Option<i64>,
        change: Change,
    ) -> anyhow::Result<Policy> {
        let mut tx = self.begin_write().await?;
        if let Some(user) = actor {
            ensure!(sqlx::query_scalar::<_,bool>("SELECT owner AND NOT disabled AND suspended_until<=unixepoch() FROM users WHERE id=?")
                .bind(user).fetch_optional(&mut *tx).await?==Some(true),"Only an Owner can change this setting.");
        }
        ensure!(
            settings.enabled
                || !(change.require == Some(true) || change.password_reset == Some(true)),
            NOT_READY
        );
        ensure!(
            change.wait_seconds.is_none_or(|s| s <= MAX_WAIT_SECONDS)
                && change.accounts_per_address != Some(0),
            "Invalid email settings."
        );
        sqlx::query("UPDATE email_settings SET required=coalesce(?,required),reset=coalesce(?,reset),
            wait_seconds=coalesce(?,wait_seconds),accounts_per_address=coalesce(?,accounts_per_address)")
            .bind(change.require).bind(change.password_reset).bind(change.wait_seconds).bind(change.accounts_per_address)
            .execute(&mut *tx).await?;
        if change.password_reset == Some(false) {
            Self::cancel_email_resets(&mut tx).await?;
        }
        if let Some(text) = change.rules {
            let text = text.trim();
            ensure!(
                text.len() <= MAX_RULES_BYTES,
                "The server rules are too long."
            );
            sqlx::query("UPDATE server_rules SET version=version+1,body=?1 WHERE body!=?1")
                .bind(text)
                .execute(&mut *tx)
                .await?;
        }
        let answer = policy(&mut tx, settings).await?;
        tx.commit().await?;
        Ok(answer)
    }

    pub async fn rules_notice(&self, user: i64) -> anyhow::Result<Option<(String, u64)>> {
        let r=sqlx::query("SELECT body,version FROM server_rules,users WHERE id=? AND rules_seen<version AND body<>''")
            .bind(user).fetch_optional(&self.pool).await?;
        let Some(r) = r else { return Ok(None) };
        let version: i64 = r.try_get("version")?;
        let changed=sqlx::query("UPDATE users SET rules_seen=?1 WHERE id=?2 AND rules_seen<?1 AND ?1=(SELECT version FROM server_rules)")
            .bind(version).bind(user).execute(&self.pool).await?;
        Ok((changed.rows_affected() == 1).then(|| (r.get("body"), version as u64)))
    }

    pub async fn email_status(&self, user: i64) -> anyhow::Result<Status> {
        let verified_at = sqlx::query_scalar("SELECT verified_at FROM users WHERE id=?")
            .bind(user)
            .fetch_one(&self.pool)
            .await?;
        let mut pending = Vec::new();
        for r in sqlx::query("SELECT operation,due,0 AS closure FROM email_resets WHERE account=?1
          UNION ALL SELECT operation,NULL,0 FROM email_challenges WHERE account=?1 AND purpose='reset' AND expires>unixepoch()
          UNION ALL SELECT operation,due,1 FROM web_closures WHERE account=?1")
            .bind(user).fetch_all(&self.pool).await? {
            pending.push(Pending{kind:if r.try_get("closure")? { Kind::Closure }else{Kind::Reset},id:r.try_get("operation")?,applies_at:r.try_get("due")?});
        }
        Ok(Status {
            verified_at,
            pending,
        })
    }

    pub(crate) async fn still_verifying(&self, name: &str) -> anyhow::Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM users WHERE name_key=? AND verify_until IS NOT NULL)",
        )
        .bind(hermod_proto::user_key(name))
        .fetch_one(&self.pool)
        .await?)
    }

    pub(crate) async fn expire_verifications(&self) -> anyhow::Result<()> {
        if !crate::clock::may_delete_by_time() {
            return Ok(());
        }
        let now = now();
        if sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM users WHERE verify_until<=?) OR EXISTS(SELECT 1 FROM email_challenges WHERE expires<=?)")
            .bind(now).bind(now).fetch_one(&self.pool).await? {
            let mut tx=self.begin_write().await?;
            sqlx::query("DELETE FROM users WHERE pending AND verify_until<=?").bind(now).execute(&mut *tx).await?;
            sqlx::query("DELETE FROM email_challenges WHERE expires<=?").bind(now).execute(&mut *tx).await?;
            tx.commit().await?;
        }
        Ok(())
    }
}

impl AppState {
    pub async fn email_policy(&self) -> anyhow::Result<Policy> {
        self.db.email_policy(&self.config.email).await
    }

    pub(crate) fn mailer(&self) -> Result<&Mailer, &'static str> {
        self.mail.as_deref().ok_or(NOT_READY)
    }

    pub(crate) async fn registration(
        &self,
        address: Option<&str>,
        rules: Option<u64>,
        peer: &str,
    ) -> Result<Registration, AuthError> {
        let p = self.email_policy().await?;
        if rules != p.agreement() {
            return Err(AuthError::Invalid(RULES.into()));
        }
        let code = if p.require {
            let mailer = self.mailer().map_err(|e| AuthError::Invalid(e.into()))?;
            let typed = address.unwrap_or_default();
            let (_, mac) = mailer
                .parse(typed)
                .map_err(|e| AuthError::Invalid(e.into()))?;
            if !free(
                &mut *self.db.pool.acquire().await.map_err(anyhow::Error::from)?,
                &mac,
                -1,
                p.accounts_per_address,
            )
            .await?
            {
                return Err(AuthError::Invalid(TAKEN.into()));
            }
            Some(
                mailer
                    .code(typed, peer)
                    .map_err(|e| AuthError::Invalid(e.into()))?,
            )
        } else {
            None
        };
        Ok(Registration {
            code,
            rules,
            settings: self.config.email.clone(),
        })
    }

    pub(crate) fn email_notice(&self, user: i64, event: Event) {
        self.hub
            .lock()
            .send_first_party(user, &ServerMessage::Email { event });
    }

    // The worker has no database transaction. Invalidate only its own
    // operation on failure, never a newer code issued in the meantime.
    pub(crate) fn deliver_code(&self, user: i64, code: Code, visible: bool) {
        let op = code.operation.clone();
        let state = self.clone();
        let reply = code.submit();
        tokio::spawn(async move {
            if !matches!(reply.await, Ok(Ok(_))) {
                let done = sqlx::query(
                    "UPDATE email_challenges SET proof=NULL,remaining=0 WHERE operation=?",
                )
                .bind(op)
                .execute(&state.db.pool)
                .await;
                if visible && done.is_ok_and(|r| r.rows_affected() == 1) {
                    state.email_notice(
                        user,
                        Event::Problem {
                            message: SEND_ERROR.into(),
                        },
                    );
                }
            }
        });
    }

    pub async fn email_public(&self, peer: &str, request: Request) -> Event {
        // Public replies may repeat the supplied name but must reveal
        // neither whether it is pending nor whether its address matches.
        let reply = match &request {
            Request::Reset { .. } => Some(Event::ResetRequested),
            Request::ResendSignup { username, .. } => Some(Event::SignupCode {
                username: username.clone(),
            }),
            _ => None,
        };
        let result = self.public_action(peer, request).await;
        reply.unwrap_or_else(|| result.unwrap_or_else(problem))
    }

    async fn public_action(&self, peer: &str, request: Request) -> anyhow::Result<Event> {
        if !self.limits.allow(peer) {
            return Err(reject(RATE));
        }
        match request {
            Request::Policy => Ok(Event::Policy {
                policy: self.email_policy().await?,
            }),
            Request::VerifySignup { username, code } => {
                self.check_email(Subject::Signup(username), &code).await
            }
            Request::ResendSignup { username, email } => {
                self.issue(Subject::Signup(username), &email, peer).await
            }
            Request::Reset { username, email } => {
                self.issue(Subject::Reset(username), &email, peer).await
            }
            Request::CheckReset { username, code } => {
                self.check_email(Subject::Reset(username), &code).await
            }
            Request::StartPassword {
                ticket,
                second,
                request,
            } => {
                let Some(Step::EmailCode {
                    user,
                    operation,
                    generation,
                }) = self.auth.take(&ticket)
                else {
                    return Err(reject(STALE));
                };
                let account = self
                    .db
                    .account_by_id(user)
                    .await?
                    .filter(|a| !a.disabled && a.auth_generation == generation)
                    .ok_or_else(|| reject(STALE))?;
                if self.db.security_status(user).await?.second_factor()
                    && !self
                        .check_code(&account, second.as_deref().unwrap_or_default())
                        .await?
                {
                    return Err(reject(
                        "Check the authenticator or backup code and start again.",
                    ));
                }
                let response = hermod_opaque::registration_response(
                    &self.auth.key,
                    &request,
                    &super::opaque_credential(&account.username),
                )
                .map_err(|_| reject(STALE))?;
                let step = self.auth.put(Step::EmailPassword {
                    user,
                    operation,
                    generation,
                })?;
                Ok(Event::PasswordChallenge { step, response })
            }
            Request::FinishPassword { step, record } => {
                let Some(Step::EmailPassword {
                    user,
                    operation,
                    generation,
                }) = self.auth.take(&step)
                else {
                    return Err(reject(STALE));
                };
                let record =
                    hermod_opaque::registration_record(&record).map_err(|_| reject(STALE))?;
                let mut tx = self.db.begin_write().await?;
                let p = policy(&mut tx, &self.config.email).await?;
                if !p.password_reset {
                    return Err(reject(STALE));
                }
                let at = now();
                let removed=sqlx::query("DELETE FROM email_challenges WHERE purpose='reset' AND operation=? AND account=? AND expires>? AND proof IS NULL AND remaining>0 AND EXISTS(SELECT 1 FROM users WHERE id=account AND auth_generation=? AND verified_at IS NOT NULL AND mailbox=email_challenges.mailbox AND NOT disabled AND NOT pending AND suspended_until<=?)")
                    .bind(&operation).bind(user).bind(at).bind(generation).bind(at).execute(&mut *tx).await?;
                if removed.rows_affected() != 1 {
                    return Err(reject(STALE));
                }
                let due = at + i64::from(p.wait_seconds);
                sqlx::query("INSERT INTO email_resets(account,operation,generation,record,due) VALUES (?,?,?,?,?)")
                    .bind(user).bind(&operation).bind(generation).bind(record).bind(due).execute(&mut *tx).await?;
                tx.commit().await?;
                self.email_notice(
                    user,
                    Event::Notice {
                        pending: Pending {
                            kind: Kind::Reset,
                            id: operation.clone(),
                            applies_at: Some(due),
                        },
                    },
                );
                if p.wait_seconds == 0 {
                    self.apply_reset(user, &operation, false).await?;
                }
                Ok(Event::PasswordScheduled { applies_at: due })
            }
            _ => Err(reject(STALE)),
        }
    }

    pub async fn email_account(&self, user: i64, peer: &str, request: Request) -> Event {
        self.account_email_action(user, peer, request)
            .await
            .unwrap_or_else(problem)
    }

    async fn account_email_action(
        &self,
        user: i64,
        peer: &str,
        request: Request,
    ) -> anyhow::Result<Event> {
        let a = self
            .db
            .account_by_id(user)
            .await?
            .filter(|a| !a.disabled && a.suspended_until <= now())
            .ok_or_else(|| reject(STALE))?;
        match request {
            Request::Status => {}
            Request::Policy => {
                return Ok(Event::Policy {
                    policy: self.email_policy().await?,
                });
            }
            Request::Change { email } => {
                return self.issue(Subject::Change(user), &email, peer).await;
            }
            Request::VerifyChange { code } => {
                return self.check_email(Subject::Change(user), &code).await;
            }
            Request::Remove => {
                sqlx::query("UPDATE users SET mailbox=NULL,verified_at=NULL WHERE id=? AND verify_until IS NULL")
                    .bind(user).execute(&self.db.pool).await?;
                self.email_notice(user, Event::Changed { verified_at: None });
            }
            Request::Stop { kind, id } => {
                let mut tx = self.db.begin_write().await?;
                let stopped = match kind {
                    Kind::Closure => {
                        sqlx::query("DELETE FROM web_closures WHERE account=? AND operation=?")
                            .bind(user)
                            .bind(&id)
                            .execute(&mut *tx)
                            .await?
                            .rows_affected()
                    }
                    Kind::Reset => {
                        let codes=sqlx::query("DELETE FROM email_challenges WHERE account=? AND operation=? AND purpose='reset'").bind(user).bind(&id).execute(&mut *tx).await?;
                        let records =
                            sqlx::query("DELETE FROM email_resets WHERE account=? AND operation=?")
                                .bind(user)
                                .bind(&id)
                                .execute(&mut *tx)
                                .await?;
                        codes.rows_affected() + records.rows_affected()
                    }
                };
                if stopped != 1 {
                    return Err(reject(STALE));
                }
                tx.commit().await?;
                self.email_notice(
                    user,
                    Event::Status {
                        status: self.db.email_status(user).await?,
                    },
                );
            }
            Request::ApproveReset { id } => {
                self.apply_reset(user, &id, true).await?;
            }
            Request::Set { change } if a.role == Some(ServerRole::Owner) => {
                let policy = self
                    .db
                    .change_email_policy(&self.config.email, Some(user), change)
                    .await
                    .map_err(|_| {
                        reject("Check email configuration, limits, wait and server rules.")
                    })?;
                return Ok(Event::Policy { policy });
            }
            Request::Test { email } if a.role == Some(ServerRole::Owner) => {
                self.mailer()
                    .map_err(reject)?
                    .test(&email, peer)
                    .await
                    .map_err(reject)?;
                return Ok(Event::Sent);
            }
            _ => return Err(reject(STALE)),
        }
        Ok(Event::Status {
            status: self.db.email_status(user).await?,
        })
    }

    async fn issue(&self, subject: Subject, typed: &str, peer: &str) -> anyhow::Result<Event> {
        let mailer = self.mailer().map_err(reject)?;
        let (_, mailbox) = mailer.parse(typed).map_err(reject)?;
        let mut tx = self.db.begin_write().await?;
        let p = policy(&mut tx, &self.config.email).await?;
        let user=match &subject {
            Subject::Signup(name)=>sqlx::query_scalar("SELECT id FROM users WHERE name_key=? AND mailbox=? AND pending AND verify_until>?")
                .bind(hermod_proto::user_key(name)).bind(mailbox.as_slice()).bind(now()).fetch_optional(&mut *tx).await?,
            Subject::Reset(name) if p.password_reset=>sqlx::query_scalar("SELECT id FROM users WHERE name_key=? AND mailbox=? AND verified_at IS NOT NULL AND NOT disabled AND NOT pending AND suspended_until<=? AND NOT EXISTS(SELECT 1 FROM email_resets WHERE account=users.id)")
                .bind(hermod_proto::user_key(name)).bind(mailbox.as_slice()).bind(now()).fetch_optional(&mut *tx).await?,
            Subject::Change(user)=>{
                if !free(&mut tx,&mailbox,*user,p.accounts_per_address).await?{return Err(reject(TAKEN))}
                Some(*user)
            }
            _=>None,
        }.ok_or_else(||reject(STALE))?;
        let code = mailer.code(typed, peer).map_err(reject)?;
        save(&mut tx, user, subject.purpose(), &code).await?;
        tx.commit().await?;
        let operation = code.operation.clone();
        self.deliver_code(user, code, !matches!(subject, Subject::Reset(_)));
        Ok(match subject {
            Subject::Signup(username) => Event::SignupCode { username },
            Subject::Change(_) => Event::ChangeCode,
            Subject::Reset(_) => {
                self.email_notice(
                    user,
                    Event::Notice {
                        pending: Pending {
                            kind: Kind::Reset,
                            id: operation,
                            applies_at: None,
                        },
                    },
                );
                Event::ResetRequested
            }
        })
    }

    async fn check_email(&self, subject: Subject, digits: &str) -> anyhow::Result<Event> {
        let mut tx = self.db.begin_write().await?;
        let p = policy(&mut tx, &self.config.email).await?;
        let row=sqlx::query("SELECT u.id,u.username,u.auth_generation,u.approval_after_email,c.operation,c.mailbox,c.proof,c.remaining
            FROM users u JOIN email_challenges c ON c.account=u.id
            WHERE c.purpose=? AND c.expires>? AND (u.id=? OR u.name_key=?)
            AND (c.purpose!='signup' OR (u.pending AND u.verify_until>unixepoch()))")
            .bind(subject.purpose()).bind(now()).bind(subject.id()).bind(subject.name())
            .fetch_optional(&mut *tx).await?.ok_or_else(||reject(INCORRECT))?;
        let user: i64 = row.try_get("id")?;
        let operation: String = row.try_get("operation")?;
        let proof: Option<Vec<u8>> = row.try_get("proof")?;
        let Some(proof) = proof else {
            return Err(reject(if row.try_get::<i64, _>("remaining")? == 0 {
                SEND_ERROR
            } else {
                INCORRECT
            }));
        };
        if !self
            .mailer()
            .map_err(reject)?
            .matches(&operation, digits, &proof)
        {
            sqlx::query("UPDATE email_challenges SET remaining=remaining-1 WHERE operation=?")
                .bind(&operation)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM email_challenges WHERE operation=? AND remaining<=0")
                .bind(&operation)
                .execute(&mut *tx)
                .await?;
            tx.commit().await?;
            return Err(reject(INCORRECT));
        }
        if matches!(subject, Subject::Reset(_)) {
            if !p.password_reset {
                return Err(reject(STALE));
            }
            sqlx::query("UPDATE email_challenges SET proof=NULL WHERE operation=?")
                .bind(&operation)
                .execute(&mut *tx)
                .await?;
            let ticket = self.auth.put(Step::EmailCode {
                user,
                operation,
                generation: row.try_get("auth_generation")?,
            })?;
            tx.commit().await?;
            let second = self.db.security_status(user).await?.second_factor();
            return Ok(Event::ResetVerified { ticket, second });
        }
        let mailbox: Vec<u8> = row.try_get("mailbox")?;
        if !free(&mut tx, &mailbox, user, p.accounts_per_address).await? {
            return Err(reject(TAKEN));
        }
        let pending =
            matches!(subject, Subject::Signup(_)) && row.try_get("approval_after_email")?;
        let at = now();
        sqlx::query("DELETE FROM email_challenges WHERE operation=?")
            .bind(operation)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE users SET mailbox=?,verified_at=?,verify_until=NULL,pending=?,approval_after_email=0 WHERE id=?")
            .bind(mailbox).bind(at).bind(pending).bind(user).execute(&mut *tx).await?;
        tx.commit().await?;
        if matches!(subject, Subject::Signup(_)) {
            if pending {
                crate::admin::announce_signup(self, row.try_get("username")?).await
            }
            Ok(Event::SignupVerified { pending })
        } else {
            self.email_notice(
                user,
                Event::Changed {
                    verified_at: Some(at),
                },
            );
            Ok(Event::Status {
                status: self.db.email_status(user).await?,
            })
        }
    }

    async fn apply_reset(&self, user: i64, op: &str, approved: bool) -> anyhow::Result<()> {
        let mut tx = self.db.begin_write().await?;
        let p = policy(&mut tx, &self.config.email).await?;
        if !p.password_reset {
            return Err(reject(STALE));
        }
        let changed=sqlx::query("UPDATE users SET opaque_record=(SELECT record FROM email_resets WHERE account=users.id),
            auth_generation=auth_generation+1 WHERE id=? AND NOT disabled AND NOT pending AND suspended_until<=?
            AND EXISTS(SELECT 1 FROM email_resets WHERE account=users.id AND operation=? AND generation=users.auth_generation AND (due<=? OR ?))")
            .bind(user).bind(now()).bind(op).bind(now()).bind(approved).execute(&mut *tx).await?;
        if changed.rows_affected() != 1 {
            return Err(reject(STALE));
        }
        sqlx::query("DELETE FROM tokens WHERE user_id=?")
            .bind(user)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        let mut hub = self.hub.lock();
        for conn in hub.conns_of_id(user) {
            hub.kick_conn(conn, "Your password changed. Log in again.")
        }
        Ok(())
    }

    pub(crate) async fn email_tick(&self) -> anyhow::Result<()> {
        if !crate::clock::may_delete_by_time() {
            return Ok(());
        }
        self.db.expire_verifications().await?;
        let due = sqlx::query_as::<_, (i64, String)>(
            "SELECT account,operation FROM email_resets WHERE due<=?",
        )
        .bind(now())
        .fetch_all(&self.db.pool)
        .await?;
        for (user, op) in due {
            if self.apply_reset(user, &op, false).await.is_err() {
                tracing::warn!("A password reset could not be applied");
            }
        }
        let due = sqlx::query_as::<_, (i64, String)>(
            "SELECT account,operation FROM web_closures WHERE due<=?",
        )
        .bind(now())
        .fetch_all(&self.db.pool)
        .await?;
        for (user, op) in due {
            if self.apply_web_closure(user, &op).await.is_err() {
                tracing::warn!("A web closure could not be applied");
            }
        }
        Ok(())
    }
}

enum Subject {
    Signup(String),
    Change(i64),
    Reset(String),
}
impl Subject {
    fn purpose(&self) -> &'static str {
        match self {
            Self::Signup(_) => "signup",
            Self::Change(_) => "change",
            Self::Reset(_) => "reset",
        }
    }
    fn name(&self) -> Option<String> {
        match self {
            Self::Signup(name) | Self::Reset(name) => Some(hermod_proto::user_key(name)),
            _ => None,
        }
    }
    fn id(&self) -> Option<i64> {
        match self {
            Self::Change(id) => Some(*id),
            _ => None,
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Public(&'static str);
fn reject(message: &'static str) -> anyhow::Error {
    Public(message).into()
}
fn problem(e: anyhow::Error) -> Event {
    Event::Problem {
        message: e.downcast_ref::<Public>().map_or(FAILED, |p| p.0).into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config,
        accounts::{self, Signed, Signup},
        db::{NewAccount, TokenKind},
    };
    use hermod_proto::SignupMode;
    use lettre::transport::stub::AsyncStubTransport;
    const NET: &str = "192.0.2.1";
    const BOX: &str = "kim@example.org";

    async fn setup() -> anyhow::Result<(AppState, AsyncStubTransport)> {
        let db = Db::open_in_memory().await?;
        let (email, stub) = Settings::for_test();
        db.change_email_policy(
            &email,
            None,
            Change {
                require: Some(true),
                rules: Some("Be kind.".into()),
                ..Default::default()
            },
        )
        .await?;
        db.set_signup_mode(SignupMode::Approval).await?;
        let cfg = Config {
            domain: "example.org".into(),
            email,
            ..Default::default()
        };
        Ok((AppState::open(cfg.into(), db, false).await?, stub))
    }

    async fn digits(stub: &AsyncStubTransport) -> String {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Some((_, message)) = stub.messages().await.last() {
                    let code = message.split_once("\r\n\r\n").unwrap().1.trim();
                    assert!(code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()));
                    return code.to_owned();
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("mail did not reach the stub")
    }

    async fn signup(
        s: &AppState,
        name: &str,
        invite: Option<&str>,
        rules: Option<u64>,
    ) -> Result<Signed, accounts::SignupError> {
        let password = super::super::new_secret();
        let (setup, request) = hermod_opaque::register_start(&password).unwrap();
        let (step, response) = accounts::signup_start(
            s,
            NET,
            &Signup {
                username: name,
                email: Some(BOX),
                note: "",
                invite,
                rules,
            },
            &request,
        )
        .await?;
        let record = setup.finish(&password, &response).unwrap();
        accounts::signup_finish(s, NET, &step, &record).await
    }

    #[tokio::test]
    async fn an_invite_needs_rules_and_mail_and_the_database_holds_neither_secret()
    -> anyhow::Result<()> {
        let (s, stub) = setup().await?;
        let db = &s.db;
        let invite = db.create_invite(None, 2, 1).await?;
        for rules in [None, Some(2)] {
            assert!(signup(&s, "Kim", Some(&invite.code), rules).await.is_err())
        }
        let Signed::Verifying(a) = signup(&s, "Kim", Some(&invite.code), Some(1)).await? else {
            panic!()
        };
        let code = digits(&stub).await;
        assert!(db.find_user("Kim").await?.is_none());
        assert!(db.pending_signups().await?.is_empty());
        assert!(!db.approve_signup("Kim").await?);
        assert!(db.login_record("Kim").await?.unwrap().pending);
        let row=sqlx::query("SELECT u.mailbox,c.proof,u.agreed_at,u.agreed_version FROM users u JOIN email_challenges c ON u.id=c.account WHERE u.id=?")
            .bind(a.id).fetch_one(&db.pool).await?;
        assert!(
            row.try_get::<i64, _>("agreed_at")? > 0
                && row.try_get::<i64, _>("agreed_version")? == 1
        );
        for key in ["mailbox", "proof"] {
            let bytes = row.try_get::<&[u8], _>(key)?;
            assert_eq!(bytes.len(), 32);
            assert!(!bytes.windows(BOX.len()).any(|w| w == BOX.as_bytes()));
            assert!(!bytes.windows(code.len()).any(|w| w == code.as_bytes()));
        }
        let verify = || Request::VerifySignup {
            username: "Kim".into(),
            code: code.clone(),
        };
        assert!(matches!(
            s.email_public(NET, verify()).await,
            Event::SignupVerified { pending: false }
        ));
        assert!(matches!(
            s.email_public(NET, verify()).await,
            Event::Problem { .. }
        ));
        assert!(db.find_user("Kim").await?.is_some());
        for i in [None, Some(invite.code.as_str())] {
            let e = signup(&s, "Sam", i, Some(1)).await.unwrap_err();
            assert!(e.to_string().contains("already used"));
        }
        assert!(db.rules_notice(a.id).await?.is_none());
        db.change_email_policy(
            &s.config.email,
            None,
            Change {
                rules: Some("New text".into()),
                ..Default::default()
            },
        )
        .await?;
        assert!(db.rules_notice(a.id).await?.is_some());
        assert!(db.rules_notice(a.id).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn approval_five_failures_expiry_and_operator_creation() -> anyhow::Result<()> {
        for expire in [false, true] {
            let (s, stub) = setup().await?;
            let db = &s.db;
            let operator = db
                .create_account(
                    "Bo",
                    &super::super::new_secret(),
                    NewAccount::Active { admin: true },
                    false,
                )
                .await?;
            assert!(db.email_status(operator.id).await?.verified_at.is_none());
            let Signed::Verifying(a) = signup(&s, "Kim", None, Some(1)).await? else {
                panic!()
            };
            let code = digits(&stub).await;
            if expire {
                sqlx::query("UPDATE email_challenges SET expires=0")
                    .execute(&db.pool)
                    .await?;
            } else {
                for _ in 0..5 {
                    assert!(
                        s.check_email(Subject::Signup("Kim".into()), "bad")
                            .await
                            .is_err()
                    );
                }
            }
            assert!(
                s.check_email(Subject::Signup("Kim".into()), &code)
                    .await
                    .is_err()
            );
            sqlx::query("UPDATE users SET verify_until=0 WHERE id=?")
                .bind(a.id)
                .execute(&db.pool)
                .await?;
            db.expire_verifications().await?;
            assert!(!db.name_taken("Kim").await?);
            assert!(db.find_user("Bo").await?.is_some());
        }
        Ok(())
    }

    #[tokio::test]
    async fn resend_has_one_answer_for_matching_and_unknown_signup_details() -> anyhow::Result<()> {
        let (s, stub) = setup().await?;
        let Signed::Verifying(_) = signup(&s, "Kim", None, Some(1)).await? else {
            panic!()
        };
        drop(digits(&stub).await);
        let operation = || {
            sqlx::query_scalar::<_, String>(
                "SELECT operation FROM email_challenges WHERE purpose='signup'",
            )
            .fetch_one(&s.db.pool)
        };
        let first = operation().await?;
        let limited = s
            .email_public(
                NET,
                Request::ResendSignup {
                    username: "Kim".into(),
                    email: BOX.into(),
                },
            )
            .await;
        assert!(matches!(limited, Event::SignupCode{username} if username=="Kim"));
        assert!(first == operation().await?);
        // A separate mail worker has no one-minute cooldown from
        // the initial signup. It uses the same database and address key.
        let ready = AppState::open(s.config.clone(), s.db.clone(), false).await?;
        for (name, email) in [("Ana", BOX), ("Kim", "ana@example.org"), ("Kim", BOX)] {
            let answer = ready
                .email_public(
                    NET,
                    Request::ResendSignup {
                        username: name.into(),
                        email: email.into(),
                    },
                )
                .await;
            assert!(matches!(answer,Event::SignupCode{username} if username==name));
            assert_eq!(operation().await? != first, name == "Kim" && email == BOX);
        }
        Ok(())
    }

    #[tokio::test]
    async fn verification_before_approval_and_an_owner_can_allow_another_account()
    -> anyhow::Result<()> {
        let (s, stub) = setup().await?;
        let Signed::Verifying(a) = signup(&s, "Kim", None, Some(1)).await? else {
            panic!()
        };
        let event = s
            .email_public(
                NET,
                Request::VerifySignup {
                    username: "Kim".into(),
                    code: digits(&stub).await,
                },
            )
            .await;
        assert!(matches!(event, Event::SignupVerified { pending: true }));
        assert!(
            s.db.pending_signups()
                .await?
                .iter()
                .any(|p| p.name == "Kim" && p.verified_at.is_some())
        );
        assert!(s.db.approve_signup("Kim").await?);
        let (_, hash) = s.mailer().unwrap().parse(BOX).unwrap();
        let policy =
            s.db.change_email_policy(
                &s.config.email,
                None,
                Change {
                    accounts_per_address: Some(2),
                    ..Default::default()
                },
            )
            .await?;
        assert!(
            free(
                &mut *s.db.pool.acquire().await?,
                &hash,
                -1,
                policy.accounts_per_address
            )
            .await?
        );
        assert!(
            matches!(s.email_account(a.id,NET,Request::Remove).await,Event::Status{status} if status.verified_at.is_none())
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_full_worker_cannot_hold_the_writer_or_prevent_login() -> anyhow::Result<()> {
        let (s, _) = setup().await?;
        let pw = super::super::new_secret();
        let kim = s.db.create_user("Kim", &pw).await?.id;
        let mut queue = Vec::new();
        for i in 1..=32 {
            let peer = format!("192.0.2.{i}");
            let address = format!("sam{i}@example.org");
            queue.push(s.mailer().unwrap().code(&address, &peer).unwrap());
        }
        let answer = s
            .email_account(kim, "198.51.100.1", Request::Change { email: BOX.into() })
            .await;
        assert!(matches!(answer,Event::Problem{message} if message==SEND_ERROR));
        assert!(s.db.verify("Kim", &pw).await.is_ok());
        assert!(s.db.email_status(kim).await?.verified_at.is_none());
        drop(queue);
        Ok(())
    }

    async fn reset(
        s: &AppState,
        stub: &AsyncStubTransport,
        user: i64,
    ) -> anyhow::Result<(String, bool)> {
        let (_, mail) = s.mailer().unwrap().parse(BOX).unwrap();
        sqlx::query("UPDATE users SET mailbox=?,verified_at=unixepoch() WHERE id=?")
            .bind(mail.as_slice())
            .bind(user)
            .execute(&s.db.pool)
            .await?;
        let ask = |email: &str| Request::Reset {
            username: "Kim".into(),
            email: email.into(),
        };
        let miss = s.email_public(NET, ask("sam@example.org")).await;
        assert!(stub.messages().await.is_empty());
        assert_eq!(miss, s.email_public(NET, ask(BOX)).await);
        let Event::ResetVerified { ticket, second } = s
            .email_public(
                NET,
                Request::CheckReset {
                    username: "Kim".into(),
                    code: digits(stub).await,
                },
            )
            .await
        else {
            panic!()
        };
        Ok((ticket, second))
    }

    #[tokio::test]
    async fn suspension_or_turning_mail_off_cancels_resets_before_they_can_resume()
    -> anyhow::Result<()> {
        for reason in ["suspend", "mail", "reset"] {
            let (s, _) = setup().await?;
            let db = &s.db;
            let user = db.create_user("Kim", &super::super::new_secret()).await?.id;
            sqlx::query(
                "INSERT INTO email_resets(account,operation,generation,record,due)
                SELECT id,'scheduled',auth_generation,x'00',0 FROM users WHERE id=?",
            )
            .bind(user)
            .execute(&db.pool)
            .await?;
            sqlx::query(
                "INSERT INTO email_challenges(account,operation,purpose,mailbox,expires)
                VALUES (?,'pending','reset',x'00',?)",
            )
            .bind(user)
            .bind(now() + 100)
            .execute(&db.pool)
            .await?;
            if reason == "suspend" {
                for until in [now() + 120, 0] {
                    sqlx::query("UPDATE users SET suspended_until=? WHERE id=?")
                        .bind(until)
                        .bind(user)
                        .execute(&db.pool)
                        .await?;
                }
            } else {
                let mut config = (*s.config).clone();
                if reason == "mail" {
                    config.email.enabled = false;
                } else {
                    config.email.password_reset = false;
                }
                AppState::open(config.into(), db.clone(), false).await?;
            }
            assert!(db.email_status(user).await?.pending.is_empty(), "{reason}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_reset_needs_the_second_step_and_waits_for_approval_or_the_deadline()
    -> anyhow::Result<()> {
        for mode in ["missing", "stop", "approve", "wait"] {
            let (s, stub) = setup().await?;
            let db = &s.db;
            let old = super::super::new_secret();
            let user = db.create_user("Kim", &old).await?.id;
            let secret = hermod_e2ee::AccountSecret::generate();
            db.set_identity(user, &secret.identity_info()).await?;
            let token = db.issue_token(user, TokenKind::Device, "Phone").await?;
            db.set_totp_pending(user, &[7; 20]).await?;
            db.enable_totp(user, 1).await?;
            let backup = db.new_backup_codes(user).await?;
            let (ticket, second) = reset(&s, &stub, user).await?;
            assert!(second);
            let fresh = super::super::new_secret();
            let (setup, request) = hermod_opaque::register_start(&fresh)?;
            let response = s
                .email_public(
                    NET,
                    Request::StartPassword {
                        ticket,
                        request,
                        second: (mode != "missing").then(|| backup[0].clone()),
                    },
                )
                .await;
            if mode == "missing" {
                assert!(matches!(response, Event::Problem { .. }));
                continue;
            }
            let Event::PasswordChallenge { step, response } = response else {
                panic!()
            };
            let record = setup.finish(&fresh, &response)?;
            assert!(
                matches!(s.email_public(NET,Request::FinishPassword{step,record}).await,Event::PasswordScheduled{applies_at} if applies_at>now())
            );
            let id = db.email_status(user).await?.pending[0].id.clone();
            s.email_tick().await?;
            assert!(db.verify("Kim", &old).await.is_ok());
            match mode {
                "stop" => {
                    s.email_account(
                        user,
                        NET,
                        Request::Stop {
                            kind: Kind::Reset,
                            id,
                        },
                    )
                    .await;
                }
                "approve" => {
                    s.email_account(user, NET, Request::ApproveReset { id })
                        .await;
                }
                _ => {}
            }
            sqlx::query("UPDATE email_resets SET due=0")
                .execute(&db.pool)
                .await?;
            s.email_tick().await?;
            assert!(db.email_status(user).await?.pending.is_empty());
            assert_eq!(db.verify("Kim", &fresh).await.is_ok(), mode != "stop");
            assert_eq!(
                db.use_token(&token, TokenKind::Device).await?.is_some(),
                mode == "stop"
            );
            assert!(db.security_status(user).await?.totp);
            assert!(db.identity(user).await? == Some(secret.identity_info()));
        }
        Ok(())
    }
}
