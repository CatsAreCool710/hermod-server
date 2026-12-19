CREATE TABLE server_rules (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    version INTEGER NOT NULL,
    body TEXT NOT NULL
);
INSERT INTO server_rules VALUES (1,0,'');
ALTER TABLE users ADD COLUMN agreed_version INTEGER;
ALTER TABLE users ADD COLUMN agreed_at INTEGER;
ALTER TABLE users ADD COLUMN rules_seen INTEGER NOT NULL DEFAULT 0;
