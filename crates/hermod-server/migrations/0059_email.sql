-- Only keyed digests identify mailboxes. A pending user never has a
-- device, directory entry or session. Release its name after one day.
ALTER TABLE users ADD COLUMN mailbox BLOB;
ALTER TABLE users ADD COLUMN verified_at INTEGER;
ALTER TABLE users ADD COLUMN verify_until INTEGER;
ALTER TABLE users ADD COLUMN approval_after_email INTEGER NOT NULL DEFAULT 0;
CREATE INDEX users_mailbox ON users(mailbox) WHERE mailbox IS NOT NULL;
CREATE INDEX waiting_mail ON users(verify_until) WHERE verify_until IS NOT NULL;

CREATE TABLE email_challenges (
    account INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK(purpose IN ('signup','change','reset')),
    operation TEXT NOT NULL UNIQUE,
    mailbox BLOB NOT NULL,
    proof BLOB,
    remaining INTEGER NOT NULL DEFAULT 5,
    expires INTEGER NOT NULL,
    PRIMARY KEY (account,purpose)
);
CREATE TABLE email_resets (
    account INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    operation TEXT NOT NULL UNIQUE,
    generation INTEGER NOT NULL,
    record BLOB NOT NULL,
    due INTEGER NOT NULL
);
CREATE TABLE email_settings (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    required INTEGER,
    reset INTEGER,
    wait_seconds INTEGER CHECK(wait_seconds BETWEEN 0 AND 604800),
    accounts_per_address INTEGER CHECK(accounts_per_address>0)
);
INSERT INTO email_settings(singleton) VALUES (1);

CREATE TRIGGER invalidate_mail AFTER UPDATE OF auth_generation,totp_enabled,totp_secret,disabled,mailbox ON users
BEGIN
    DELETE FROM email_resets WHERE account=NEW.id;
    DELETE FROM email_challenges WHERE account=NEW.id AND purpose!='signup';
END;
