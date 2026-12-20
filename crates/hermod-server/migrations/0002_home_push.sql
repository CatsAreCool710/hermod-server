-- Old watches cannot be associated with a login. Devices renew them on open.
DROP TABLE room_watches;
CREATE TABLE room_watches (
    room_id      TEXT NOT NULL,
    watch        TEXT NOT NULL,
    token_id     INTEGER NOT NULL REFERENCES push_subscriptions(token_id) ON DELETE CASCADE,
    refreshed_at INTEGER NOT NULL,
    PRIMARY KEY (room_id, watch),
    UNIQUE (token_id, room_id)
);
