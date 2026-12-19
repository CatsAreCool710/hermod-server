-- A reviewed web closure is cancelable until its exact snapshot
-- is checked again inside the write that performs the closure.
CREATE TABLE web_closures (
    account INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    operation TEXT NOT NULL UNIQUE,
    generation INTEGER NOT NULL,
    snapshot BLOB NOT NULL,
    due INTEGER NOT NULL
);
CREATE TRIGGER invalidate_web_closure AFTER UPDATE OF auth_generation,totp_enabled,totp_secret,disabled,suspended_until ON users
BEGIN
    DELETE FROM web_closures WHERE account=NEW.id;
END;
