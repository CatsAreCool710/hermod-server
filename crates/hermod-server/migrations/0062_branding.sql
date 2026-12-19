-- A server's logo on its web pages, re-encoded when it was set so it
-- holds only pixels (PNG or WebP). One row at most.
CREATE TABLE brand_logo (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    mime    TEXT NOT NULL CHECK (mime IN ('image/png', 'image/webp')),
    bytes   BLOB NOT NULL,
    -- When it was set (Unix seconds), for its address on the pages.
    changed INTEGER NOT NULL
);

-- Why the command line blocked a server, published with the list of
-- blocked servers when the Owners choose to.
ALTER TABLE federation_policy ADD COLUMN reason TEXT;
