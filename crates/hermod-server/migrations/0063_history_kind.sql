-- Each kind has its own count limit. The WITHOUT ROWID table's primary
-- key supplies seq after (room, kind), so the cutoff is an index-only read.
CREATE INDEX room_items_by_room_kind ON room_items(room, kind);
