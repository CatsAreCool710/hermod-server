-- Keep public heads and attempt outcomes attached to their generation.
-- Defer their composite references until the replacement has its final name.
PRAGMA defer_foreign_keys = ON;
DROP TRIGGER finish_adoption;
DROP INDEX awaiting_deadline;
DROP INDEX closed_at_cutover;
DROP INDEX retired_at_cutover;
DROP TABLE pending_old_deletions;
DROP TABLE pending_room_kinds;
DROP TABLE old_public_names;
DROP TABLE adoption_lifetimes;
DROP TABLE adoption_follows;
DROP TABLE adoption_bindings;
ALTER TABLE group_admissions DROP COLUMN observed_epoch;
ALTER TABLE identity_retirements DROP COLUMN historical;
ALTER TABLE closed_lifetimes DROP COLUMN historical;

CREATE TEMP TABLE saved_generations AS SELECT room,generation,revision,phase,epoch FROM room_generations;
DROP TABLE room_generations;
CREATE TABLE room_generations (
    room TEXT PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL CHECK(generation>0),
    revision INTEGER NOT NULL CHECK(revision>0),
    phase TEXT NOT NULL CHECK(phase IN ('active','retired','ended','moved')),
    epoch INTEGER NOT NULL CHECK(epoch>=0),
    UNIQUE(room,generation)
);
INSERT INTO room_generations SELECT * FROM saved_generations;
DROP TABLE saved_generations;
