-- The whole schema of a new database. Later changes go in new
-- migrations after this one; a shipped migration is never edited.

CREATE TABLE users (
    -- Running connections know their account by this number.
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    -- The name as account names are compared (PRECIS, RFC 8265: lower
    -- case, normalized), so two spellings of one name are one account
    -- whatever the script. Made in the program.
    name_key      TEXT NOT NULL,
    -- What the name looks like: its skeleton, by the confusable
    -- characters of Unicode Technical Standard #39. A new account gets
    -- no name whose skeleton an account has. Made in the program.
    skeleton      TEXT NOT NULL,
    created_at    INTEGER NOT NULL DEFAULT (unixepoch()),
    disabled      INTEGER NOT NULL DEFAULT 0,
    -- The account's role is Owner if `owner`, else Admin if `admin`,
    -- else Moderator if `moderator`.
    owner         INTEGER NOT NULL DEFAULT 0,
    admin         INTEGER NOT NULL DEFAULT 0,
    moderator     INTEGER NOT NULL DEFAULT 0,
    -- A sign-up that waits for approval, and what the person wrote.
    pending       INTEGER NOT NULL DEFAULT 0,
    signup_note   TEXT NOT NULL DEFAULT '',
    -- The OPAQUE (RFC 9807) registration record. The server cannot
    -- learn the password from it.
    opaque_record BLOB NOT NULL,
    -- Moves on whenever the account's logins must all end: its password
    -- changes, it logs out everywhere, or it is disabled. A running
    -- connection remembers the value it logged in with, and the server
    -- ends those whose account has moved on.
    auth_generation INTEGER NOT NULL DEFAULT 0,
    -- An authenticator app (TOTP, RFC 6238), if the person turned one
    -- on: its secret, whether it is confirmed with a code yet, and the
    -- last time step a code was taken for, so no code works twice.
    totp_secret    BLOB,
    totp_enabled   INTEGER NOT NULL DEFAULT 0,
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    -- The random id passkeys know the account by (a UUID), made with
    -- its first passkey. Not the account's name.
    webauthn_id   TEXT,
    -- The account's published keys (JSON), set by its first device.
    identity      TEXT,
    -- The account's own signed list of its devices (JSON, kept as it
    -- came): its identity key signs it, with a version that only goes
    -- up.
    device_list   TEXT,
    device_list_version INTEGER NOT NULL DEFAULT 0,
    -- The account's profile (display name and status message), sealed
    -- with a key only its devices, contacts and fellow members hold.
    profile       BLOB,
    -- How much the account has made, to cap it: counts only, never
    -- which channels or rooms. `rooms_today` counts the rooms made on
    -- day `rooms_day` (days since 1970, UTC).
    channels_made INTEGER NOT NULL DEFAULT 0,
    rooms_day     INTEGER NOT NULL DEFAULT 0,
    rooms_today   INTEGER NOT NULL DEFAULT 0,
    -- The account's own number of invite-only channels it may have made
    -- and still have, where an Admin gave it one. NULL follows the
    -- server's number (`[channels] private_per_account`); 0 is no
    -- limit.
    private_channels_most INTEGER,
    -- What the person wants this server to keep for them (JSON).
    keep          TEXT,
    -- The newest announcement the account was given.
    last_announcement INTEGER NOT NULL DEFAULT 0,
    -- An account marked as a bot: a program such as a bridge. The
    -- account asks, saying what the bot does (`bot_about`, at
    -- `bot_asked`), and an Admin approves it (`bot` = 1) or turns it
    -- down.
    bot           INTEGER NOT NULL DEFAULT 0,
    bot_about     TEXT,
    bot_asked     INTEGER,
    -- An account whose reports this server no longer takes.
    no_reports    INTEGER NOT NULL DEFAULT 0,
    -- A suspension keeps the account from logging in until a time, and
    -- lifts by itself: that time, or 0, and what the staff said.
    suspended_until  INTEGER NOT NULL DEFAULT 0,
    suspended_reason TEXT NOT NULL DEFAULT '',
    -- An account kept out of public channels, wherever they are hosted.
    restricted    INTEGER NOT NULL DEFAULT 0,
    -- An account that is local to this server: other servers get the
    -- answer for an account that does not exist, and it reaches no
    -- other server. `local_locked` says the server's Admins set it, so
    -- the person cannot change it.
    local_only    INTEGER NOT NULL DEFAULT 0,
    local_locked  INTEGER NOT NULL DEFAULT 0
, mailbox BLOB, verified_at INTEGER, verify_until INTEGER, approval_after_email INTEGER NOT NULL DEFAULT 0, agreed_version INTEGER, agreed_at INTEGER, rules_seen INTEGER NOT NULL DEFAULT 0);

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE oauth_clients (
    id            INTEGER PRIMARY KEY,
    client_id     TEXT NOT NULL UNIQUE,
    secret_hash   BLOB,
    name          TEXT NOT NULL,
    website       TEXT NOT NULL DEFAULT '',
    -- One redirect URI per line.
    redirect_uris TEXT NOT NULL,
    scopes        TEXT NOT NULL,
    created_at    INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE oauth_codes (
    hash       BLOB PRIMARY KEY,
    -- The grant (owner, client, scopes, redirect URI, PKCE) as JSON.
    grant_json TEXT NOT NULL,
    expires_at INTEGER NOT NULL
);

CREATE TABLE tokens (
    -- Running connections know their login by this number.
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    hash         BLOB NOT NULL UNIQUE,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,
    label        TEXT NOT NULL DEFAULT '',
    csrf         TEXT NOT NULL DEFAULT '',
    created_at   INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at   INTEGER NOT NULL,
    last_used_at INTEGER,
    -- Which registered app the token was given to, and what it may do.
    -- A first-party device token has every scope and no app.
    client_id    INTEGER REFERENCES oauth_clients(id) ON DELETE CASCADE,
    scopes       TEXT NOT NULL DEFAULT 'read talk admin'
);

CREATE TABLE push_subscriptions (
    token_id   INTEGER PRIMARY KEY REFERENCES tokens(id) ON DELETE CASCADE,
    endpoint   TEXT NOT NULL,
    p256dh     BLOB NOT NULL,
    auth       BLOB NOT NULL
);

CREATE TABLE devices (
    id        TEXT PRIMARY KEY,
    user_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_id  INTEGER REFERENCES tokens(id) ON DELETE CASCADE,
    cert      TEXT,
    last_seen INTEGER NOT NULL DEFAULT (unixepoch())
);

CREATE TABLE vaults (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    data    BLOB NOT NULL
);

CREATE TABLE recovery (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    data    BLOB NOT NULL
);

CREATE TABLE inbox (
    -- A device says that it has a note by this number.
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    data       BLOB NOT NULL,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    -- For a note left by another server: that server's domain, so its
    -- notes can go when the operator blocks it. NULL for a note left
    -- here.
    origin     TEXT
);

CREATE TABLE invites (
    id         INTEGER PRIMARY KEY,
    hash       BLOB NOT NULL UNIQUE,
    -- Who made it; NULL for the server's command line.
    created_by INTEGER REFERENCES users(id) ON DELETE CASCADE,
    uses_left  INTEGER NOT NULL,
    used       INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL DEFAULT (unixepoch()),
    expires_at INTEGER NOT NULL
);

CREATE TABLE backup_codes (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    hash    BLOB NOT NULL,
    PRIMARY KEY (user_id, hash)
) WITHOUT ROWID;

CREATE TABLE passkeys (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    cred_id      BLOB NOT NULL UNIQUE,
    name         TEXT NOT NULL,
    data         TEXT NOT NULL,
    created_at   INTEGER NOT NULL DEFAULT (unixepoch()),
    last_used_at INTEGER
);

CREATE TABLE device_grants (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    secret_hash BLOB NOT NULL UNIQUE,
    user_code   TEXT NOT NULL UNIQUE,
    client_id   INTEGER REFERENCES oauth_clients(id) ON DELETE CASCADE,
    scopes      TEXT NOT NULL DEFAULT '',
    -- waiting, approved or denied; who approved it.
    status      TEXT NOT NULL DEFAULT 'waiting',
    user_id     INTEGER REFERENCES users(id) ON DELETE CASCADE,
    expires_at  INTEGER NOT NULL,
    -- When the app last asked, so one asking too often is told to slow
    -- down.
    polled_at   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE account_blocks (
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind    TEXT NOT NULL CHECK (kind IN ('person', 'domain')),
    value   TEXT NOT NULL,
    PRIMARY KEY (user_id, kind, value)
) WITHOUT ROWID;

CREATE TABLE warnings (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    at      INTEGER NOT NULL,
    text    TEXT NOT NULL
);

CREATE TABLE announcements (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      INTEGER NOT NULL,
    text    TEXT NOT NULL,
    expires INTEGER NOT NULL
);

CREATE TABLE rooms (
    id         TEXT PRIMARY KEY,
    auth_key   BLOB NOT NULL,
    epoch      INTEGER NOT NULL,
    group_info BLOB NOT NULL,
    tree       BLOB NOT NULL,
    -- Rooms of two contacts may be closed by either; channels' may not.
    closable   INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE room_watches (
    room_id      TEXT NOT NULL,
    watch        TEXT NOT NULL,
    endpoint     TEXT NOT NULL,
    p256dh       BLOB NOT NULL,
    auth         BLOB NOT NULL,
    refreshed_at INTEGER NOT NULL,
    PRIMARY KEY (room_id, watch)
);

CREATE TABLE room_seq (
    room TEXT PRIMARY KEY,
    next INTEGER NOT NULL
);

CREATE TABLE room_items (
    room    TEXT NOT NULL,
    seq     INTEGER NOT NULL,
    at      INTEGER NOT NULL,
    -- 0: a text message; 1: a voice message.
    kind    INTEGER NOT NULL,
    data    BLOB NOT NULL,
    -- A voice message's frames, each with a 4-byte big-endian length in
    -- front.
    frames  BLOB,
    -- The group epoch when the voice message started.
    epoch   INTEGER NOT NULL DEFAULT 0,
    millis  INTEGER NOT NULL DEFAULT 0,
    size    INTEGER NOT NULL,
    owner   BLOB,
    -- The hub's number for an item of a room another server hosts.
    hub_seq INTEGER,
    PRIMARY KEY (room, seq)
) WITHOUT ROWID;

CREATE TABLE room_retention (
    room        TEXT NOT NULL,
    user_id     INTEGER NOT NULL,
    text_days   INTEGER NOT NULL,
    text_count  INTEGER NOT NULL,
    voice_hours INTEGER NOT NULL,
    voice_count INTEGER NOT NULL,
    PRIMARY KEY (room, user_id)
);

CREATE TABLE room_welcome (
    id    INTEGER PRIMARY KEY,
    room  TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    data  BLOB NOT NULL
);

CREATE TABLE moved_rooms (
    room       TEXT PRIMARY KEY,
    new_room   TEXT NOT NULL,
    epoch      INTEGER NOT NULL,
    data       BLOB NOT NULL,
    moved_at   INTEGER NOT NULL,
    -- Whether the room keeps its channel's name from being taken (see
    -- Db::move_channel).
    version    INTEGER NOT NULL,
    signature  BLOB NOT NULL,
    -- A room a channel moved away from while it lived on this server
    -- only stays closed to other servers' accounts, who were never in
    -- it.
    local      INTEGER NOT NULL
);

CREATE TABLE channels (
    id           INTEGER PRIMARY KEY,
    name         TEXT UNIQUE COLLATE NOCASE,
    created_at   INTEGER NOT NULL DEFAULT (unixepoch()),
    -- The channel's moderation: its admin key, the signature handing
    -- over to it, and its signed rules (moderation::ChannelState).
    state        TEXT,
    -- The channel's room. For a public channel it is a hash of the name
    -- and the server's domain, made in the program.
    room_id      TEXT NOT NULL,
    -- The channel's moves to or from a public name: how many since
    -- when, so moves cannot be used to churn through names. Counts, not
    -- who made them.
    moves_made   INTEGER NOT NULL DEFAULT 0,
    moves_since  INTEGER NOT NULL DEFAULT 0,
    -- Who made the channel, for the Owners' limit on channels per
    -- account.
    created_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
    -- When the server's staff suspended the channel, or 0: nobody opens
    -- its room until they lift that. Kept with the channel, so it stays
    -- when the channel's key changes.
    suspended_at INTEGER NOT NULL DEFAULT 0,
    -- The channel's own number of members it may have, where an Admin
    -- gave it one. NULL follows the server's number for its kind
    -- (`[channels] private_members` or `public_members`); 0 is no
    -- limit.
    members_most INTEGER,
    -- The channel lives on this server only: other servers are told
    -- nothing of it, and their accounts cannot join it. An Owner opens
    -- one to other servers from an app, which moves it to a new room.
    local        INTEGER NOT NULL DEFAULT 1,
    -- What a public channel's name looks like: its skeleton, by the
    -- confusable characters of Unicode Technical Standard #39. Two
    -- names with one skeleton can be taken for each other, so the
    -- server takes only one of them. Made in the program. NULL for an
    -- invite-only channel.
    skeleton     TEXT
);

CREATE TABLE channel_members (
    room        TEXT NOT NULL,
    user_id     INTEGER NOT NULL,
    last_open   INTEGER NOT NULL,
    -- When a guest's membership ends; NULL for a member whose time does
    -- not end.
    guest_until INTEGER,
    -- The member joined with a listen-only ticket, and neither the
    -- channel's rules nor its Admins have said otherwise since.
    listener    INTEGER NOT NULL DEFAULT 0,
    -- What the member's device signed to join with a ticket, as JSON
    -- (hermod_proto::JoinAccept), and the ticket as its maker signed
    -- it, as JSON (hermod_proto::TicketRecord). The member's devices
    -- put both into the changes that bring them into the encrypted
    -- group.
    join_accept TEXT,
    join_ticket TEXT,
    -- What one of the channel's Admins or Owners signed to make the
    -- member a member whose time does not end, or no Listener, as JSON
    -- (hermod_proto::due::SignedChannelAction): kept as the backing of
    -- that change.
    kept_by     TEXT, guest_origin BLOB,
    PRIMARY KEY (room, user_id)
) WITHOUT ROWID;

CREATE TABLE blocked_names (
    name_key TEXT PRIMARY KEY,
    name     TEXT NOT NULL
) WITHOUT ROWID;

CREATE TABLE channel_servers (
    room   TEXT NOT NULL,
    domain TEXT NOT NULL,
    PRIMARY KEY (room, domain)
) WITHOUT ROWID;

CREATE TABLE channel_listings (
    -- The channel's room.
    room        TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    -- The room a public channel of this name would have: what says two
    -- names are the same, however they are written.
    name_room   TEXT NOT NULL UNIQUE,
    description TEXT,
    -- What the name looks like, as for `channels.skeleton`.
    skeleton    TEXT NOT NULL
);

CREATE TABLE join_requests (
    room       TEXT NOT NULL,
    -- The asker's address, as addresses are compared.
    asker      TEXT NOT NULL,
    -- The asker's address, as it is written.
    address    TEXT NOT NULL,
    at         INTEGER NOT NULL,
    -- When one of the channel's Admins dealt with it, if one did. The
    -- server is not told how.
    handled_at INTEGER,
    -- The asker's token for the request, as it is written
    -- (hermod_proto::RequestToken): shown to the channel's Admins
    -- with the request, for their devices to put into the answer.
    token      TEXT NOT NULL,
    PRIMARY KEY (room, asker)
);

CREATE TABLE join_tickets (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    room         TEXT NOT NULL,
    hash         BLOB NOT NULL,
    -- The address of the account that made it.
    maker        TEXT NOT NULL,
    label        TEXT,
    created_at   INTEGER NOT NULL,
    -- When it ends, if it ends.
    expires_at   INTEGER,
    -- How many more accounts it lets in, if it has a number.
    uses_left    INTEGER,
    used         INTEGER NOT NULL DEFAULT 0,
    last_used_at INTEGER,
    -- How many seconds a guest pass gives from joining; NULL for a
    -- ticket that is none.
    guest        INTEGER,
    -- A listen-only ticket makes whoever joins with it a Listener, who
    -- hears and reads and does not talk or write.
    listener     INTEGER NOT NULL DEFAULT 0,
    -- A channel's join ticket as its maker signed it, as JSON
    -- (hermod_proto::TicketRecord). NULL for a pairing ticket and a
    -- contact ticket, which nobody joins a channel with.
    record       TEXT
);

CREATE TABLE ticket_uses (
    ticket INTEGER NOT NULL,
    who    TEXT NOT NULL,
    PRIMARY KEY (ticket, who)
);

CREATE TABLE room_dues (
    room    TEXT NOT NULL,
    id      INTEGER NOT NULL,
    due     TEXT NOT NULL,
    made_at INTEGER NOT NULL,
    PRIMARY KEY (room, id)
) WITHOUT ROWID;

CREATE TABLE history_bundles (
    room     TEXT NOT NULL,
    due      INTEGER NOT NULL,
    address  TEXT NOT NULL,
    sender   TEXT NOT NULL,
    part     INTEGER NOT NULL,
    parts    INTEGER NOT NULL,
    data     BLOB NOT NULL,
    made_at  INTEGER NOT NULL,
    complete INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (room, due, sender, part)
) WITHOUT ROWID;

CREATE TABLE history_handoffs (
    room     TEXT NOT NULL,
    address  TEXT NOT NULL,
    device   TEXT NOT NULL,
    due      INTEGER,
    handed   INTEGER,
    count    INTEGER NOT NULL DEFAULT 0,
    bad      INTEGER NOT NULL DEFAULT 0,
    carrier  INTEGER,
    first_at INTEGER NOT NULL, admission BLOB,
    PRIMARY KEY (room, address, device)
) WITHOUT ROWID;

CREATE TABLE room_due_ids (
    room TEXT PRIMARY KEY,
    next INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE room_refreshes (
    room         TEXT PRIMARY KEY,
    said         INTEGER NOT NULL DEFAULT 0,
    refreshed_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE reports (
    id           TEXT PRIMARY KEY,
    -- The account that made it. NULL for one another server passed on,
    -- and once that account is deleted.
    reporter     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    -- The reporter's address. Empty for one passed on without it, and
    -- once the account is deleted.
    from_address TEXT NOT NULL DEFAULT '',
    -- 'person', 'channel' or 'private_channel'.
    about_kind   TEXT NOT NULL,
    about        TEXT NOT NULL,
    category     TEXT NOT NULL,
    note         TEXT NOT NULL DEFAULT '',
    -- The items as JSON, without their recordings: each voice item says
    -- how many bytes `report_audio` keeps for it.
    items        TEXT NOT NULL DEFAULT '[]',
    room         TEXT,
    channel      TEXT,
    -- The domain of the server that hosts the conversation it happened
    -- in, if that is another.
    hub          TEXT,
    at           INTEGER NOT NULL,
    -- 'open', 'resolved' or 'withdrawn'.
    state        TEXT NOT NULL DEFAULT 'open',
    -- 'acted', 'no-action' or 'false', once resolved.
    outcome      TEXT,
    resolved_at  INTEGER,
    -- The staff member's address, or 'operator' for the command line.
    resolved_by  TEXT,
    -- Whether the staff here may pass the report on to the staff of
    -- another server, whether the reporter's address may go with it,
    -- and whether the note may.
    forward           INTEGER NOT NULL DEFAULT 0,
    forward_with_name INTEGER NOT NULL DEFAULT 0,
    forward_note      INTEGER NOT NULL DEFAULT 0,
    -- The domain of the server that passed the report on to this one,
    -- the id that server gave it, and the domain this server passed it
    -- on to.
    forwarded_by TEXT,
    origin_id    TEXT,
    passed_to    TEXT,
    -- Whether the note, items and recordings are still kept.
    contents     INTEGER NOT NULL DEFAULT 1,
    -- Whether the reporter was told that the staff looked at it.
    told         INTEGER NOT NULL DEFAULT 0,
    -- 1 while this server passed the report on, its reporter took it
    -- back, and the other server is still to be told to withdraw its
    -- copy.
    withdraw_owed INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE report_audio (
    report TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    item   INTEGER NOT NULL,
    audio  BLOB NOT NULL,
    UNIQUE (report, item)
);

CREATE TABLE admin_actions (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    at     INTEGER NOT NULL,
    admin  TEXT NOT NULL,
    action TEXT NOT NULL,
    -- Whom or what it concerns: an address, a channel or a room.
    about  TEXT NOT NULL DEFAULT '',
    report TEXT,
    detail TEXT NOT NULL DEFAULT ''
, operation TEXT, request_digest BLOB);

CREATE TABLE restricted_remote (
    address TEXT PRIMARY KEY
) WITHOUT ROWID;

CREATE TABLE key_log (
    seq   INTEGER PRIMARY KEY,
    entry BLOB NOT NULL
);

CREATE TABLE key_log_vrf (
    id     INTEGER PRIMARY KEY CHECK (id = 1),
    secret BLOB NOT NULL
);

CREATE TABLE federation_keys (
    id         TEXT PRIMARY KEY,
    -- The Ed25519 seed. Never leaves the server.
    secret     BLOB NOT NULL,
    public     BLOB NOT NULL,
    created_at INTEGER NOT NULL,
    -- When other servers stop accepting it.
    expires_at INTEGER NOT NULL,
    -- When it stopped signing, replaced by a newer key.
    retired_at INTEGER,
    -- When the operator revoked it; then it is listed as revoked.
    revoked_at INTEGER
);

CREATE TABLE federation_peers (
    domain       TEXT PRIMARY KEY,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    -- Its federation object as last fetched (JSON), and when.
    info         TEXT,
    fetched_at   INTEGER NOT NULL DEFAULT 0,
    -- Traffic in the hour that started at `hour` (Unix hours): requests
    -- it sent here, requests sent to it, and its requests refused for
    -- being over a limit.
    hour         INTEGER NOT NULL DEFAULT 0,
    requests_in  INTEGER NOT NULL DEFAULT 0,
    requests_out INTEGER NOT NULL DEFAULT 0,
    refused      INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;

CREATE TABLE federation_policy (
    domain TEXT PRIMARY KEY,
    action TEXT NOT NULL CHECK (action IN ('allow', 'block'))
, reason TEXT) WITHOUT ROWID;

CREATE TABLE federation_directory (
    -- name@domain, as addresses are compared.
    address      TEXT PRIMARY KEY,
    domain       TEXT NOT NULL,
    -- The newest answer that had an account (JSON), the identity key it
    -- carried and the version of the device list that key signed.
    entry        TEXT,
    identity_key BLOB,
    list_version INTEGER NOT NULL DEFAULT 0,
    -- Whether the last answer had an account.
    present      INTEGER NOT NULL DEFAULT 0,
    -- When the other server last answered, and when someone here last
    -- asked.
    fetched_at   INTEGER NOT NULL,
    asked_at     INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE federation_blocked_accounts (
    address TEXT PRIMARY KEY
) WITHOUT ROWID;

CREATE TABLE remote_members (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    address TEXT NOT NULL UNIQUE,
    seen_at INTEGER NOT NULL
, rooms_day INTEGER NOT NULL DEFAULT 0, rooms_today INTEGER NOT NULL DEFAULT 0);

CREATE TABLE room_followers (
    room    TEXT NOT NULL,
    domain  TEXT NOT NULL,
    seen_at INTEGER NOT NULL,
    PRIMARY KEY (room, domain)
) WITHOUT ROWID;

CREATE TABLE federation_outbox (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    room   TEXT NOT NULL,
    at     INTEGER NOT NULL,
    gap    INTEGER NOT NULL DEFAULT 0,
    item   BLOB NOT NULL
);

CREATE TABLE federation_report_jobs (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    origin TEXT NOT NULL,
    job    TEXT NOT NULL
);

CREATE TABLE federation_sent (
    domain TEXT PRIMARY KEY,
    sent   INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE hub_rooms (
    room      TEXT NOT NULL,
    hub       TEXT NOT NULL,
    opened_at INTEGER NOT NULL,
    PRIMARY KEY (room, hub)
) WITHOUT ROWID;

CREATE TABLE hub_gaps (
    room    TEXT NOT NULL,
    hub     TEXT NOT NULL,
    from_at INTEGER NOT NULL,
    to_at   INTEGER NOT NULL,
    PRIMARY KEY (room, hub, from_at)
) WITHOUT ROWID;

CREATE TABLE federation_hubs (
    domain  TEXT PRIMARY KEY,
    through INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE read_marks (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    version INTEGER NOT NULL,
    data    BLOB NOT NULL,
    at      INTEGER NOT NULL
);

CREATE TABLE read_receipts (
    room_id TEXT NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    epoch   INTEGER NOT NULL,
    data    BLOB NOT NULL,
    at      INTEGER NOT NULL,
    PRIMARY KEY (room_id, user_id)
);

CREATE TABLE channel_controls (
    channel INTEGER PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
    reference BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)),
    revision INTEGER NOT NULL DEFAULT 1,
    suspension_case TEXT UNIQUE
, delisted INTEGER NOT NULL DEFAULT 0, locked INTEGER NOT NULL DEFAULT 0, invitation_generation INTEGER NOT NULL DEFAULT 1, member_version INTEGER NOT NULL DEFAULT 1);

CREATE TABLE private_cases (
    report TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE
);

CREATE TABLE channel_holds (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    token BLOB PRIMARY KEY NOT NULL DEFAULT (randomblob(16)) CHECK(length(token)=16),
    source BLOB,
    report TEXT,
    started INTEGER NOT NULL,
    until_at INTEGER,
    UNIQUE (channel, source)
);

CREATE TABLE public_deletions (
    action INTEGER PRIMARY KEY REFERENCES admin_actions(id) ON DELETE CASCADE,
    token BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)),
    name TEXT NOT NULL,
    skeleton TEXT NOT NULL,
    consumed INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE name_blocks (
    name_key TEXT PRIMARY KEY REFERENCES blocked_names(name_key) ON DELETE CASCADE,
    token BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)),
    skeleton TEXT
);

CREATE TABLE admission_reviews (
    channel INTEGER PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE
);

CREATE TABLE account_lifetimes (
    account INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    incarnation BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)),
    revision INTEGER NOT NULL DEFAULT 1,
    standing_sequence INTEGER NOT NULL DEFAULT 0,
    fenced INTEGER NOT NULL DEFAULT 0);

CREATE TABLE authority_heads (
    channel INTEGER PRIMARY KEY REFERENCES channels(id) ON DELETE CASCADE,
    creation BLOB NOT NULL UNIQUE DEFAULT (randomblob(16)),
    host TEXT,
    origin BLOB,
    roster BLOB,
    policy BLOB,
    transition BLOB,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending','unknown','verified','unsigned'))
);

CREATE TABLE channel_owners (
    channel INTEGER NOT NULL REFERENCES authority_heads(channel) ON DELETE CASCADE,
    address TEXT NOT NULL,
    identity BLOB NOT NULL CHECK(length(identity)=32),
    incarnation BLOB,
    holding BLOB UNIQUE NOT NULL DEFAULT (randomblob(16)),
    active INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(channel,address)
);

CREATE TABLE room_generations (
    room TEXT PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL CHECK(generation>0),
    revision INTEGER NOT NULL CHECK(revision>0),
    phase TEXT NOT NULL CHECK(phase IN ('awaiting','active','retired','ended','moved')),
    cutover INTEGER,
    opened INTEGER,
    epoch INTEGER NOT NULL CHECK(epoch>=0),
    UNIQUE(room,generation),
    CHECK(phase!='awaiting' OR cutover IS NOT NULL)
);

CREATE TABLE public_heads (
    room TEXT PRIMARY KEY NOT NULL,
    generation INTEGER NOT NULL,
    mls_group BLOB NOT NULL UNIQUE,
    position BLOB NOT NULL,
    signed_head BLOB NOT NULL,
    proposer BLOB NOT NULL,
    snapshot BLOB NOT NULL UNIQUE,
    sealed_info BLOB NOT NULL,
    FOREIGN KEY(room,generation) REFERENCES room_generations(room,generation)
);

CREATE TABLE group_replay (
    room TEXT NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    epoch INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    change BLOB NOT NULL,
    evidence BLOB NOT NULL,
    PRIMARY KEY(room,epoch)
);

CREATE TABLE group_attempts (
    room TEXT NOT NULL,
    generation INTEGER NOT NULL,
    attempt BLOB NOT NULL,
    actor BLOB NOT NULL,
    digest BLOB NOT NULL,
    result BLOB NOT NULL,
    at INTEGER NOT NULL, committed_epoch INTEGER
    CHECK (committed_epoch IS NULL OR committed_epoch > 0),
    PRIMARY KEY(room,generation,attempt),
    FOREIGN KEY(room,generation) REFERENCES room_generations(room,generation)
);

CREATE TABLE group_uploads (
    room TEXT NOT NULL,
    actor BLOB NOT NULL,
    attempt BLOB NOT NULL,
    scope BLOB NOT NULL,
    expires INTEGER NOT NULL,
    PRIMARY KEY(room,actor)
);

CREATE TABLE group_parts (
    room TEXT NOT NULL,
    actor BLOB NOT NULL,
    object TEXT NOT NULL,
    part INTEGER NOT NULL,
    manifest BLOB NOT NULL,
    bytes BLOB NOT NULL,
    PRIMARY KEY(room,actor,object,part),
    FOREIGN KEY(room,actor) REFERENCES group_uploads(room,actor) ON DELETE CASCADE
);

CREATE TABLE group_batches (
    room TEXT PRIMARY KEY NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    batch BLOB NOT NULL,
    revision INTEGER NOT NULL,
    state BLOB NOT NULL,
    backing BLOB NOT NULL,
    nominee BLOB,
    deadline INTEGER
, announcement BLOB);

CREATE TABLE removal_causes (
    room TEXT NOT NULL,
    digest BLOB NOT NULL,
    cause BLOB NOT NULL,
    source BLOB NOT NULL,
    withheld INTEGER NOT NULL DEFAULT 0, roster BLOB, witness BLOB, idle_signer TEXT REFERENCES signing_generations(key_id),
    PRIMARY KEY(room,digest)
);

CREATE TABLE removal_holds (
    room TEXT NOT NULL,
    digest BLOB NOT NULL,
    refusal BLOB NOT NULL,
    reporter BLOB NOT NULL,
    PRIMARY KEY(room,digest,reporter),
    FOREIGN KEY(room,digest) REFERENCES removal_causes(room,digest) ON DELETE CASCADE
);

CREATE TABLE member_notices (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    notice BLOB NOT NULL UNIQUE,
    creation BLOB NOT NULL,
    revision INTEGER NOT NULL,
    lifetime BLOB NOT NULL,
    identity BLOB NOT NULL,
    address TEXT NOT NULL,
    home TEXT NOT NULL,
    local INTEGER NOT NULL,
    body BLOB NOT NULL,
    expires INTEGER, source_host TEXT,
    UNIQUE(creation,revision,lifetime,home)
);

CREATE TABLE account_places (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    address TEXT NOT NULL,
    lifetime BLOB NOT NULL,
    identity BLOB NOT NULL,
    place BLOB NOT NULL,
    evidence BLOB NOT NULL,
    guest_until INTEGER,
    revision INTEGER NOT NULL,
    PRIMARY KEY(channel,address)
);

CREATE TABLE channel_designations (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    holding BLOB NOT NULL REFERENCES channel_owners(holding) ON DELETE CASCADE,
    offer BLOB PRIMARY KEY NOT NULL,
    candidate BLOB NOT NULL,
    grant_record BLOB NOT NULL,
    acceptance BLOB,
    expires INTEGER
, conditional_transfer BLOB, countersignature BLOB);

CREATE TABLE control_outbox (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    destination TEXT NOT NULL,
    delivery BLOB NOT NULL,
    request BLOB NOT NULL UNIQUE,
    header BLOB NOT NULL,
    body BLOB NOT NULL,
    expires INTEGER, list_lifetime BLOB, list_identity BLOB, retry_at INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 0, notice_sequence INTEGER
    REFERENCES member_notices(sequence) ON DELETE CASCADE, case_report TEXT REFERENCES reports(id) ON DELETE CASCADE, withdrawal INTEGER NOT NULL DEFAULT 0,
    UNIQUE(destination,delivery)
);

CREATE TABLE control_receipts (
    direction TEXT NOT NULL CHECK(direction IN ('sent','received')),
    peer TEXT NOT NULL,
    delivery BLOB NOT NULL,
    request BLOB NOT NULL,
    receipt BLOB NOT NULL,
    recorded INTEGER NOT NULL, binding BLOB CHECK(length(binding)=32), list_version INTEGER, list_digest BLOB CHECK(length(list_digest)=32),
    PRIMARY KEY(direction,peer,delivery)
);

CREATE TABLE control_history (
    host TEXT NOT NULL,
    generation INTEGER NOT NULL,
    key_id TEXT NOT NULL,
    public_key BLOB NOT NULL,
    valid_from INTEGER NOT NULL,
    valid_to INTEGER NOT NULL,
    PRIMARY KEY(host,generation),
    UNIQUE(host,key_id)
);

CREATE TABLE control_audit (
    action INTEGER PRIMARY KEY REFERENCES admin_actions(id) ON DELETE CASCADE,
    basis TEXT NOT NULL CHECK(basis IN ('case','public','standing')),
    reason TEXT NOT NULL,
    revision INTEGER NOT NULL,
    result TEXT NOT NULL
);

CREATE TABLE ownership_changes (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    proof BLOB NOT NULL,
    PRIMARY KEY(channel,revision)
);

CREATE TABLE channel_retirements (
    lookup BLOB NOT NULL CHECK(length(lookup)=32),
    host TEXT NOT NULL,
    creation BLOB NOT NULL CHECK(length(creation)=16),
    origin BLOB NOT NULL CHECK(length(origin)=32),
    generation INTEGER NOT NULL CHECK(generation>0),
    group_digest BLOB CHECK(length(group_digest)=32),
    local INTEGER NOT NULL,
    ended INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(lookup,host,creation,generation)
);

CREATE TABLE account_freezes (
    lifetime BLOB NOT NULL REFERENCES account_lifetimes(incarnation) ON DELETE CASCADE,
    kind TEXT NOT NULL CHECK(kind IN ('suspended','disabled')),
    event BLOB UNIQUE NOT NULL DEFAULT(randomblob(16)) CHECK(length(event)=16),
    started INTEGER NOT NULL,
    until_at INTEGER,
    CHECK((kind='disabled')=(until_at IS NULL)),
    PRIMARY KEY(lifetime,kind)
);

CREATE TABLE signing_generations (
    generation INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id TEXT NOT NULL UNIQUE,
    public_key BLOB NOT NULL,
    valid_from INTEGER NOT NULL,
    valid_to INTEGER NOT NULL,
    revoked_at INTEGER
);

CREATE TABLE "group_admissions" (
    room TEXT NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    leaf INTEGER NOT NULL,
    address TEXT NOT NULL,
    lifetime BLOB NOT NULL,
    device TEXT NOT NULL,
    admission BLOB NOT NULL,
    idle_since INTEGER NOT NULL,
    confirmed INTEGER NOT NULL DEFAULT 0, history_until INTEGER NOT NULL DEFAULT 0, join_proof BLOB, guest_proof BLOB, guest_wait INTEGER NOT NULL DEFAULT 0, observed_epoch INTEGER CHECK(observed_epoch>=0),
    PRIMARY KEY(room,leaf)
);

CREATE TABLE pending_old_deletions (
    creation BLOB PRIMARY KEY NOT NULL REFERENCES authority_heads(creation) ON DELETE CASCADE,
    room TEXT NOT NULL,
    generation INTEGER NOT NULL
);

CREATE TABLE group_repairs (
    room TEXT PRIMARY KEY NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    snapshot BLOB NOT NULL,
    requested INTEGER NOT NULL
);

CREATE TABLE proposer_generations (
    generation INTEGER PRIMARY KEY NOT NULL,
    entry BLOB NOT NULL,
    active INTEGER NOT NULL CHECK (active IN (0,1)),
    request TEXT CHECK (request IN ('retire','revoke')),
    CHECK (request IS NULL OR active=1)
);

CREATE TABLE pending_room_kinds (
    creation BLOB PRIMARY KEY NOT NULL REFERENCES authority_heads(creation) ON DELETE CASCADE,
    room TEXT NOT NULL,
    name TEXT,
    local INTEGER NOT NULL
);

CREATE TABLE old_public_names (name TEXT PRIMARY KEY NOT NULL);

CREATE TABLE closed_lifetimes (
    lifetime BLOB PRIMARY KEY NOT NULL,
    address TEXT NOT NULL,
    identity BLOB NOT NULL,
    historical INTEGER NOT NULL,
    local INTEGER NOT NULL,
    final_list BLOB,
    signed BLOB NOT NULL,
    signer TEXT NOT NULL REFERENCES signing_generations(key_id),
    issued INTEGER NOT NULL
);

CREATE TABLE adoption_lifetimes (
    lifetime BLOB PRIMARY KEY NOT NULL REFERENCES account_lifetimes(incarnation) ON DELETE CASCADE
);

CREATE TABLE signed_standing (
    lifetime BLOB NOT NULL,
    sequence INTEGER NOT NULL,
    event BLOB NOT NULL UNIQUE,
    identity BLOB NOT NULL,
    signer TEXT NOT NULL REFERENCES signing_generations(key_id),
    issued INTEGER NOT NULL,
    signed BLOB NOT NULL,
    PRIMARY KEY(lifetime, sequence)
);

CREATE TABLE conditional_roles (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    decision BLOB NOT NULL UNIQUE CHECK(length(decision)=32),
    signer TEXT NOT NULL REFERENCES signing_generations(key_id),
    proof BLOB NOT NULL,
    continued_at INTEGER,
    PRIMARY KEY(channel,revision)
);

CREATE TABLE deletion_plans (
    account INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    plan BLOB UNIQUE NOT NULL CHECK(length(plan)=16),
    nonce BLOB NOT NULL DEFAULT (randomblob(16)),
    touched INTEGER NOT NULL
);

CREATE TABLE deletion_steps (
    plan BLOB NOT NULL REFERENCES deletion_plans(plan) ON DELETE CASCADE,
    holding BLOB NOT NULL,
    creation BLOB NOT NULL,
    origin BLOB NOT NULL,
    revision INTEGER NOT NULL,
    public_name TEXT,
    receipt BLOB NOT NULL,
    PRIMARY KEY(plan,holding)
);

CREATE TABLE deletion_results (
    lookup BLOB PRIMARY KEY NOT NULL CHECK(length(lookup)=32),
    request BLOB NOT NULL CHECK(length(request)=16),
    receipt BLOB NOT NULL CHECK(length(receipt)=16),
    expires INTEGER NOT NULL
);

CREATE TABLE owner_departures (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    revision INTEGER NOT NULL,
    decision BLOB NOT NULL UNIQUE CHECK(length(decision)=32),
    proof BLOB NOT NULL,
    continued_at INTEGER,
    PRIMARY KEY(channel,revision)
);

CREATE TABLE owner_end_receipts (
    operation BLOB PRIMARY KEY NOT NULL CHECK(length(operation)=32),
    decision BLOB NOT NULL CHECK(length(decision)=32),
    expires INTEGER NOT NULL
);

CREATE TABLE restart_views (
    room TEXT PRIMARY KEY NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    frozen BLOB NOT NULL UNIQUE
);

CREATE TABLE restart_reviews (
    frozen BLOB NOT NULL REFERENCES restart_views(frozen) ON DELETE CASCADE,
    request BLOB NOT NULL UNIQUE,
    actor BLOB NOT NULL,
    review BLOB NOT NULL,
    approval BLOB,
    PRIMARY KEY(frozen,actor)
);

CREATE TABLE restart_receipts (
    channel INTEGER NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
    generation INTEGER NOT NULL,
    attempt BLOB NOT NULL,
    result BLOB NOT NULL,
    PRIMARY KEY(channel,generation)
);

CREATE TABLE restart_evidence (
    room TEXT NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    object BLOB NOT NULL,
    sealed BLOB NOT NULL,
    epoch INTEGER NOT NULL CHECK(epoch=1),
    PRIMARY KEY(room,object),
    FOREIGN KEY(room,epoch) REFERENCES group_replay(room,epoch) ON DELETE CASCADE
);

CREATE TABLE restart_access (
    room TEXT PRIMARY KEY REFERENCES public_heads(room) ON DELETE CASCADE,
    previous BLOB UNIQUE NOT NULL,
    authority BLOB NOT NULL
);

CREATE TABLE restart_holdings (
    room TEXT NOT NULL REFERENCES restart_access(room) ON DELETE CASCADE,
    holding BLOB NOT NULL,
    PRIMARY KEY(room,holding)
);

CREATE TABLE restart_exclusions (
    room TEXT NOT NULL REFERENCES restart_access(room) ON DELETE CASCADE,
    fingerprint BLOB NOT NULL,
    PRIMARY KEY(room,fingerprint)
);

CREATE TABLE restart_headers (
    room TEXT PRIMARY KEY REFERENCES restart_access(room) ON DELETE CASCADE,
    epoch INTEGER NOT NULL CHECK(epoch=1),
    headers BLOB NOT NULL,
    snapshot BLOB NOT NULL,
    FOREIGN KEY(room,epoch) REFERENCES group_replay(room,epoch) ON DELETE CASCADE
);

CREATE TABLE restart_requests (
    room TEXT NOT NULL REFERENCES restart_access(room) ON DELETE CASCADE,
    recipient BLOB NOT NULL,
    digest BLOB NOT NULL UNIQUE,
    request BLOB NOT NULL,
    expires INTEGER NOT NULL,
    grant_record BLOB,
    PRIMARY KEY(room,recipient)
);

CREATE TABLE contact_rooms (
    room TEXT PRIMARY KEY NOT NULL REFERENCES public_heads(room) ON DELETE CASCADE,
    inviter BLOB NOT NULL,
    creator BLOB NOT NULL,
    recipient BLOB,
    confirmation BLOB,
    signer TEXT,
    CHECK ((recipient IS NULL) = (confirmation IS NULL)),
    CHECK ((signer IS NULL) = (confirmation IS NULL)),
    CHECK (inviter != recipient)
);

CREATE TABLE spent_identities (
    lifetime BLOB NOT NULL REFERENCES account_lifetimes(incarnation) ON DELETE CASCADE,
    fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
    operation BLOB NOT NULL CHECK(length(operation)=16),
    PRIMARY KEY(lifetime,fingerprint),
    UNIQUE(lifetime,operation)
);

CREATE TABLE identity_retirements (
    lifetime BLOB NOT NULL,
    address TEXT NOT NULL,
    identity BLOB NOT NULL CHECK(length(identity)=32),
    historical INTEGER NOT NULL,
    consent BLOB NOT NULL CHECK(length(consent)=32),
    event BLOB UNIQUE NOT NULL REFERENCES signed_standing(event) ON DELETE CASCADE,
    PRIMARY KEY(lifetime,identity)
);

CREATE TABLE identity_staging (
    holding BLOB PRIMARY KEY NOT NULL REFERENCES channel_owners(holding) ON DELETE CASCADE,
    consent BLOB NOT NULL CHECK(length(consent)=32),
    device TEXT NOT NULL,
    continuation BLOB NOT NULL,
    expires INTEGER NOT NULL
);

CREATE TABLE move_windows (
    -- Authorize against the live address before inserting the redirect
    -- in the same transaction. The foreign key holds at commit.
    room TEXT PRIMARY KEY REFERENCES moved_rooms(room) ON DELETE CASCADE
        DEFERRABLE INITIALLY DEFERRED,
    window BLOB NOT NULL
);

CREATE TABLE move_readers (
    room TEXT NOT NULL REFERENCES move_windows(room) ON DELETE CASCADE,
    reader BLOB NOT NULL,
    PRIMARY KEY(room,reader)
);

CREATE TABLE move_changes (
    room TEXT NOT NULL REFERENCES move_windows(room) ON DELETE CASCADE,
    epoch INTEGER NOT NULL,
    accepted INTEGER NOT NULL,
    change BLOB NOT NULL,
    evidence BLOB NOT NULL,
    PRIMARY KEY(room,epoch)
);

CREATE TABLE remote_device_lists (
    lifetime BLOB PRIMARY KEY NOT NULL CHECK(length(lifetime)=16),
    address TEXT NOT NULL UNIQUE,
    identity BLOB NOT NULL CHECK(length(identity)=32),
    version INTEGER NOT NULL CHECK(version>0),
    signed BLOB NOT NULL,
    checked_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE account_routes (
    lifetime BLOB NOT NULL REFERENCES account_lifetimes(incarnation) ON DELETE CASCADE,
    identity BLOB NOT NULL CHECK(length(identity)=32),
    destination TEXT NOT NULL,
    PRIMARY KEY(lifetime,identity,destination)
) WITHOUT ROWID;

CREATE TABLE control_revocations (
    host TEXT NOT NULL,
    key_id TEXT NOT NULL,
    PRIMARY KEY(host,key_id)
) WITHOUT ROWID;

CREATE TABLE case_routes (
    home TEXT NOT NULL,
    external_case BLOB NOT NULL CHECK(length(external_case)=16),
    binding BLOB NOT NULL UNIQUE CHECK(length(binding)=16),
    channel INTEGER NOT NULL,
    address TEXT NOT NULL,
    generation INTEGER NOT NULL,
    request BLOB NOT NULL CHECK(length(request)=32),
    expires INTEGER NOT NULL,
    PRIMARY KEY(home,external_case),
    FOREIGN KEY(channel,address) REFERENCES account_places(channel,address) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE case_inbox (
    home TEXT NOT NULL,
    external_case BLOB NOT NULL CHECK(length(external_case)=16),
    delivery BLOB NOT NULL CHECK(length(delivery)=16),
    job INTEGER UNIQUE REFERENCES federation_report_jobs(id) ON DELETE SET NULL,
    report TEXT UNIQUE REFERENCES reports(id) ON DELETE SET NULL,
    expires INTEGER NOT NULL,
    PRIMARY KEY(home,external_case),
    UNIQUE(home,delivery)
);

CREATE TABLE case_forwarding (
    report TEXT PRIMARY KEY REFERENCES reports(id) ON DELETE CASCADE,
    destination TEXT NOT NULL,
    external_case BLOB NOT NULL CHECK(length(external_case)=16),
    binding BLOB CHECK(length(binding)=16),
    delivery BLOB CHECK(length(delivery)=16),
    UNIQUE(destination,external_case)
);

CREATE TABLE case_cancellations (
    destination TEXT NOT NULL,
    external_case BLOB NOT NULL CHECK(length(external_case)=16),
    delivery BLOB NOT NULL CHECK(length(delivery)=16),
    sequence INTEGER UNIQUE REFERENCES control_outbox(sequence) ON DELETE CASCADE,
    expires INTEGER NOT NULL,
    PRIMARY KEY(destination,external_case)
);

CREATE TABLE retained_proposers (
    generation INTEGER PRIMARY KEY REFERENCES proposer_generations(generation),
    installed BLOB NOT NULL UNIQUE,
    -- The log writer consumes a requested revocation or publishes the
    -- final status after the last context released the signer.
    terminal TEXT CHECK (terminal IN ('revoke','revoked','retired'))
);

CREATE TABLE private_continuations (
    channel INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    room TEXT NOT NULL,
    first_index INTEGER NOT NULL,
    last_index INTEGER NOT NULL, renewal_signer TEXT REFERENCES signing_generations(key_id),
    PRIMARY KEY(channel, revision),
    FOREIGN KEY(channel, revision) REFERENCES ownership_changes(channel, revision) ON DELETE CASCADE,
    CHECK(first_index > 0 AND first_index <= last_index)
);

CREATE TABLE retired_handshakes (
    room TEXT NOT NULL,
    snapshot BLOB NOT NULL,
    previous BLOB NOT NULL CHECK(length(previous)=32),
    epoch INTEGER NOT NULL CHECK(epoch>0),
    last_epoch INTEGER NOT NULL CHECK(last_epoch>=epoch),
    accepted INTEGER NOT NULL,
    sealed BLOB NOT NULL,
    PRIMARY KEY(room,snapshot,previous),
    FOREIGN KEY(room,snapshot) REFERENCES restart_headers(room,snapshot)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
) WITHOUT ROWID;

CREATE TABLE retired_readers (
    room TEXT NOT NULL,
    snapshot BLOB NOT NULL,
    fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
    admitted INTEGER NOT NULL CHECK(admitted>=0),
    PRIMARY KEY(room,snapshot,fingerprint),
    FOREIGN KEY(room,snapshot) REFERENCES restart_headers(room,snapshot)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
) WITHOUT ROWID;

CREATE TABLE adoption_follows (
    room TEXT NOT NULL,
    hub TEXT NOT NULL,
    PRIMARY KEY(room,hub),
    FOREIGN KEY(room,hub) REFERENCES hub_rooms(room,hub) ON DELETE CASCADE
) WITHOUT ROWID;

CREATE TABLE adoption_bindings (
    room TEXT NOT NULL REFERENCES room_generations(room) ON DELETE CASCADE,
    address TEXT NOT NULL,
    identity BLOB NOT NULL CHECK(length(identity)=32),
    lifetime BLOB NOT NULL CHECK(length(lifetime)=16),
    PRIMARY KEY(room,address,identity)
) WITHOUT ROWID;

CREATE TABLE "remote_endings" (
    lifetime BLOB NOT NULL CHECK(length(lifetime)=16),
    identity BLOB NOT NULL CHECK(length(identity)=32),
    address TEXT NOT NULL,
    home TEXT NOT NULL,
    generation INTEGER NOT NULL,
    event BLOB NOT NULL,
    signed BLOB NOT NULL,
    closed INTEGER NOT NULL CHECK(closed IN (0,1)),
    final_list BLOB CHECK(final_list IS NULL OR length(final_list)=32),
    recorded INTEGER NOT NULL,
    PRIMARY KEY(lifetime,identity),
    UNIQUE(home,event),
    FOREIGN KEY(home,generation) REFERENCES control_history(host,generation)
) WITHOUT ROWID;

CREATE TABLE invitation_windows (
    channel INTEGER NOT NULL,
    address TEXT NOT NULL,
    room TEXT NOT NULL,
    anchor INTEGER NOT NULL,
    epoch INTEGER NOT NULL CHECK(epoch>0),
    accepted INTEGER NOT NULL,
    snapshot BLOB,
    last_epoch INTEGER,
    CHECK((snapshot IS NULL AND last_epoch IS NULL AND anchor=epoch)
        OR (snapshot IS NOT NULL AND last_epoch IS NOT NULL AND last_epoch>=epoch AND anchor=1)),
    PRIMARY KEY(channel,address),
    FOREIGN KEY(channel,address) REFERENCES account_places(channel,address) ON DELETE CASCADE,
    FOREIGN KEY(room,anchor) REFERENCES group_replay(room,epoch)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED,
    FOREIGN KEY(room,snapshot) REFERENCES restart_headers(room,snapshot)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
) WITHOUT ROWID;

CREATE TABLE invitation_readers (
    room TEXT NOT NULL,
    snapshot BLOB NOT NULL,
    fingerprint BLOB NOT NULL CHECK(length(fingerprint)=32),
    admitted INTEGER NOT NULL CHECK(admitted>=0),
    PRIMARY KEY(room,snapshot,fingerprint),
    FOREIGN KEY(room,snapshot) REFERENCES restart_headers(room,snapshot)
        ON DELETE CASCADE DEFERRABLE INITIALLY DEFERRED
) WITHOUT ROWID;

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

CREATE TABLE server_rules (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    version INTEGER NOT NULL,
    body TEXT NOT NULL
);

CREATE TABLE web_closures (
    account INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    operation TEXT NOT NULL UNIQUE,
    generation INTEGER NOT NULL,
    snapshot BLOB NOT NULL,
    due INTEGER NOT NULL
);

CREATE TABLE brand_logo (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    mime    TEXT NOT NULL CHECK (mime IN ('image/png', 'image/webp')),
    bytes   BLOB NOT NULL,
    -- When it was set (Unix seconds), for its address on the pages.
    changed INTEGER NOT NULL
);

CREATE UNIQUE INDEX users_by_name_key ON users(name_key);

CREATE UNIQUE INDEX users_by_webauthn_id ON users(webauthn_id);

CREATE INDEX users_skeleton ON users(skeleton);

CREATE INDEX tokens_by_user ON tokens(user_id);

CREATE INDEX devices_by_user ON devices(user_id);

CREATE INDEX inbox_by_user ON inbox(user_id);

CREATE INDEX invites_by_creator ON invites(created_by);

CREATE INDEX passkeys_by_user ON passkeys(user_id);

CREATE INDEX warnings_by_user ON warnings(user_id, id);

CREATE INDEX room_items_at ON room_items(kind, at);

CREATE INDEX room_items_by_hub_seq ON room_items(room, hub_seq)
    WHERE hub_seq IS NOT NULL;

CREATE INDEX room_welcome_by_room ON room_welcome(room);

CREATE INDEX moved_rooms_by_new_room ON moved_rooms(new_room);

CREATE INDEX channels_by_room ON channels(room_id);

CREATE INDEX channels_by_maker ON channels(created_by);

CREATE INDEX channels_skeleton ON channels(skeleton) WHERE skeleton IS NOT NULL;

CREATE INDEX channel_members_by_guest_until ON channel_members(guest_until)
    WHERE guest_until IS NOT NULL;

CREATE INDEX channel_listings_skeleton ON channel_listings(skeleton);

CREATE INDEX join_tickets_by_room ON join_tickets(room);

CREATE INDEX history_bundles_by_address ON history_bundles(room, address);

CREATE INDEX reports_by_reporter ON reports(reporter, at);

CREATE INDEX reports_by_state ON reports(state, at);

CREATE UNIQUE INDEX reports_passed_on ON reports(forwarded_by, origin_id)
    WHERE forwarded_by IS NOT NULL;

CREATE INDEX admin_actions_by_time ON admin_actions(at);

CREATE INDEX federation_directory_by_domain ON federation_directory(domain);

CREATE INDEX room_followers_by_domain ON room_followers(domain);

CREATE INDEX federation_outbox_by_domain ON federation_outbox(domain, id);

CREATE INDEX federation_report_jobs_by_origin ON federation_report_jobs(origin);

CREATE INDEX hub_rooms_by_hub ON hub_rooms(hub);

CREATE UNIQUE INDEX staff_operation ON admin_actions(operation) WHERE operation IS NOT NULL;

CREATE UNIQUE INDEX staff_hold ON channel_holds(channel) WHERE source IS NULL;

CREATE INDEX blocked_skeletons ON name_blocks(skeleton);

CREATE INDEX unclaimed_deletions ON public_deletions(skeleton) WHERE consumed=0;

CREATE INDEX holdings_by_address ON channel_owners(address);

CREATE INDEX holdings_by_lifetime ON channel_owners(incarnation);

CREATE INDEX awaiting_deadline ON room_generations(cutover)
    WHERE phase='awaiting' AND opened IS NULL;

CREATE INDEX upload_deadline ON group_uploads(expires);

CREATE INDEX notice_queue ON member_notices(lifetime,local,sequence);

CREATE INDEX notice_end ON member_notices(expires) WHERE expires IS NOT NULL;

CREATE UNIQUE INDEX one_designation ON channel_designations(holding)
    WHERE acceptance IS NOT NULL;

CREATE INDEX pending_delivery ON control_outbox(destination,sequence);

CREATE INDEX offers_by_candidate ON channel_designations(candidate,channel);

CREATE UNIQUE INDEX one_pending_offer ON channel_designations(holding)
    WHERE acceptance IS NULL;

CREATE INDEX retirement_by_creation ON channel_retirements(creation) WHERE ended=0;

CREATE INDEX freeze_expiry ON account_freezes(until_at) WHERE until_at IS NOT NULL;

CREATE INDEX affected_accounts ON group_admissions(address,lifetime);

CREATE INDEX occupied_devices ON group_admissions(room,lifetime,device);

CREATE UNIQUE INDEX one_active_proposer ON proposer_generations(active) WHERE active=1;

CREATE INDEX history_by_due ON history_handoffs(room,due);

CREATE INDEX history_by_bundle ON history_handoffs(room,handed);

CREATE UNIQUE INDEX closed_at_cutover ON closed_lifetimes(address,identity) WHERE historical;

CREATE INDEX standing_history ON signed_standing(issued);

CREATE INDEX unresolved_roles ON conditional_roles(channel,revision)
    WHERE continued_at IS NULL;

CREATE INDEX deletion_expiry ON deletion_results(expires);

CREATE INDEX pending_departures ON owner_departures(channel,revision)
    WHERE continued_at IS NULL;

CREATE INDEX end_receipts_expire ON owner_end_receipts(expires);

CREATE INDEX restart_expiry ON restart_requests(expires);

CREATE INDEX contact_creator ON contact_rooms(inviter);

CREATE INDEX contact_recipient ON contact_rooms(recipient) WHERE recipient IS NOT NULL;

CREATE UNIQUE INDEX retired_at_cutover ON identity_retirements(address,identity) WHERE historical;

CREATE INDEX identity_staging_expiry ON identity_staging(expires);

CREATE INDEX move_change_expiry ON move_changes(accepted);

CREATE INDEX committed_attempts ON group_attempts(room,committed_epoch)
    WHERE committed_epoch IS NOT NULL;

CREATE INDEX remote_list_age ON remote_device_lists(checked_at);

CREATE UNIQUE INDEX current_list_delivery
    ON control_outbox(destination,list_lifetime,list_identity)
    WHERE list_lifetime IS NOT NULL;

CREATE INDEX due_control ON control_outbox(retry_at,sequence);

CREATE INDEX receipt_age ON control_receipts(recorded);

CREATE UNIQUE INDEX sent_notice ON control_outbox(notice_sequence)
    WHERE notice_sequence IS NOT NULL;

CREATE INDEX outgoing_notice ON member_notices(home,sequence) WHERE NOT local;

CREATE INDEX incoming_notices ON member_notices(lifetime,source_host) WHERE source_host IS NOT NULL;

CREATE INDEX case_route_member ON case_routes(channel,address);

CREATE INDEX case_route_age ON case_routes(expires);

CREATE INDEX case_inbox_age ON case_inbox(expires);

CREATE UNIQUE INDEX case_pending ON control_outbox(case_report) WHERE case_report IS NOT NULL;

CREATE INDEX receipt_binding ON control_receipts(peer,binding,list_version)
    WHERE direction='received' AND binding IS NOT NULL;

CREATE INDEX installed_proposer ON public_heads(proposer);

CREATE INDEX pending_proposer_status ON retained_proposers(terminal)
    WHERE terminal IS NOT NULL;

CREATE INDEX private_continuation_by_pin ON private_continuations(channel, last_index);

CREATE UNIQUE INDEX restart_snapshot ON restart_headers(room,snapshot);

CREATE INDEX retired_handshake_age ON retired_handshakes(accepted);

CREATE INDEX invitation_snapshot ON invitation_windows(room,snapshot);

CREATE INDEX invitation_anchors ON invitation_windows(room,anchor);

CREATE INDEX invitation_age ON invitation_windows(accepted);

CREATE INDEX users_mailbox ON users(mailbox) WHERE mailbox IS NOT NULL;

CREATE INDEX waiting_mail ON users(verify_until) WHERE verify_until IS NOT NULL;

CREATE INDEX room_items_by_room_kind ON room_items(room, kind);

CREATE TRIGGER users_leave_rooms AFTER DELETE ON users BEGIN
    DELETE FROM room_retention WHERE user_id = OLD.id;
    DELETE FROM channel_members WHERE user_id = OLD.id;
END;

CREATE TRIGGER staff_binding AFTER INSERT ON channels BEGIN
    INSERT INTO channel_controls(channel) VALUES(NEW.id);
END;

CREATE TRIGGER expire_case AFTER UPDATE OF state ON reports
WHEN NEW.state != 'open' BEGIN
    DELETE FROM private_cases WHERE report = NEW.id;
END;

CREATE TRIGGER channel_rebound AFTER UPDATE OF name, room_id, local ON channels
WHEN NEW.name IS NOT OLD.name OR NEW.room_id != OLD.room_id OR NEW.local != OLD.local BEGIN
    UPDATE channel_controls SET reference = randomblob(16), revision = revision + 1 WHERE channel = NEW.id;
    DELETE FROM private_cases WHERE channel = NEW.id;
END;

CREATE TRIGGER channel_revision AFTER UPDATE OF suspended_at, members_most, state ON channels
WHEN NEW.suspended_at != OLD.suspended_at OR NEW.members_most IS NOT OLD.members_most OR NEW.state IS NOT OLD.state BEGIN
    UPDATE channel_controls SET revision = revision + 1 WHERE channel = NEW.id;
END;

CREATE TRIGGER add_hold AFTER INSERT ON channel_holds BEGIN
    UPDATE channel_controls SET revision=revision+1
        WHERE channel=NEW.channel AND (SELECT suspended_at FROM channels WHERE id=NEW.channel)!=0;
    UPDATE channels SET suspended_at=NEW.started WHERE id=NEW.channel AND suspended_at=0;
END;

CREATE TRIGGER lift_hold AFTER DELETE ON channel_holds BEGIN
    UPDATE channel_controls SET revision=revision+1
        WHERE channel=OLD.channel AND EXISTS(SELECT 1 FROM channel_holds WHERE channel=OLD.channel);
    UPDATE channels SET suspended_at=0 WHERE id=OLD.channel
        AND NOT EXISTS(SELECT 1 FROM channel_holds WHERE channel=OLD.channel);
END;

CREATE TRIGGER changed_access AFTER UPDATE OF delisted,locked ON channel_controls
WHEN NEW.delisted!=OLD.delisted OR NEW.locked!=OLD.locked BEGIN
    UPDATE channel_controls SET revision=revision+1,
        invitation_generation=invitation_generation+(NEW.locked>OLD.locked) WHERE channel=NEW.channel;
    DELETE FROM join_requests WHERE NEW.locked>OLD.locked AND room=(SELECT room_id FROM channels WHERE id=NEW.channel);
    DELETE FROM join_tickets WHERE NEW.locked>OLD.locked AND room=(SELECT room_id FROM channels WHERE id=NEW.channel);
END;

CREATE TRIGGER bind_name_block AFTER INSERT ON blocked_names BEGIN
    INSERT INTO name_blocks(name_key) VALUES(NEW.name_key);
END;

CREATE TRIGGER claimed_insert_channels AFTER INSERT ON channels
WHEN NEW.skeleton IS NOT NULL BEGIN
    UPDATE public_deletions SET consumed=1 WHERE consumed=0 AND skeleton=NEW.skeleton;
END;

CREATE TRIGGER claimed_update_channels AFTER UPDATE OF skeleton ON channels
WHEN NEW.skeleton IS NOT NULL BEGIN
    UPDATE public_deletions SET consumed=1 WHERE consumed=0 AND skeleton=NEW.skeleton;
END;

CREATE TRIGGER claimed_insert_channel_listings AFTER INSERT ON channel_listings
WHEN NEW.skeleton IS NOT NULL BEGIN
    UPDATE public_deletions SET consumed=1 WHERE consumed=0 AND skeleton=NEW.skeleton;
END;

CREATE TRIGGER claimed_update_channel_listings AFTER UPDATE OF skeleton ON channel_listings
WHEN NEW.skeleton IS NOT NULL BEGIN
    UPDATE public_deletions SET consumed=1 WHERE consumed=0 AND skeleton=NEW.skeleton;
END;

CREATE TRIGGER new_lifetime AFTER INSERT ON users BEGIN
    INSERT INTO account_lifetimes(account) VALUES(NEW.id);
END;

CREATE TRIGGER new_authority AFTER INSERT ON channels BEGIN
    INSERT INTO authority_heads(channel) VALUES(NEW.id);
END;

CREATE TRIGGER check_authority AFTER UPDATE OF state,room_id ON channels
WHEN NEW.state IS NOT OLD.state OR NEW.room_id!=OLD.room_id BEGIN
    UPDATE authority_heads SET status='pending' WHERE channel=NEW.id;
END;

CREATE TRIGGER forget_notices AFTER DELETE ON account_lifetimes BEGIN
    DELETE FROM member_notices WHERE lifetime=OLD.incarnation AND local;
END;

CREATE TRIGGER fenced_grant BEFORE INSERT ON channel_owners
WHEN EXISTS(SELECT 1 FROM account_lifetimes WHERE incarnation=NEW.incarnation AND fenced) BEGIN
    SELECT RAISE(ABORT,'Account settlement in progress');
END;

CREATE TRIGGER assignment_added AFTER INSERT ON channel_owners BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE incarnation=NEW.incarnation;
END;

CREATE TRIGGER assignment_ended AFTER DELETE ON channel_owners BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE incarnation=OLD.incarnation;
END;

CREATE TRIGGER identity_replaced AFTER UPDATE OF identity ON users
WHEN OLD.identity IS NOT NULL AND NEW.identity IS NOT OLD.identity BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE account=NEW.id;
    UPDATE channel_owners SET active=0
        WHERE incarnation=(SELECT incarnation FROM account_lifetimes WHERE account=NEW.id);
END;

CREATE TRIGGER local_authority_revision AFTER UPDATE OF revision ON channel_controls
WHEN NEW.revision!=OLD.revision BEGIN
    UPDATE account_lifetimes SET revision=revision+1 WHERE incarnation IN
        (SELECT incarnation FROM channel_owners WHERE channel=NEW.channel);
END;

CREATE TRIGGER unresolved_owner BEFORE DELETE ON account_lifetimes
WHEN EXISTS(SELECT 1 FROM channel_owners WHERE incarnation=OLD.incarnation) BEGIN
    SELECT RAISE(ABORT,'Account settlement is incomplete');
END;

CREATE TRIGGER freeze_started AFTER INSERT ON account_freezes BEGIN
    INSERT INTO channel_holds(channel,source,started,until_at)
        SELECT channel,NEW.event,NEW.started,NEW.until_at FROM channel_owners
        WHERE active AND incarnation=NEW.lifetime;
END;

CREATE TRIGGER freeze_ended AFTER DELETE ON account_freezes BEGIN
    DELETE FROM channel_holds WHERE source=OLD.event;
END;

CREATE TRIGGER inherit_freezes AFTER INSERT ON channel_owners WHEN NEW.active BEGIN
    INSERT INTO channel_holds(channel,source,started,until_at)
        SELECT NEW.channel,event,started,until_at FROM account_freezes
        WHERE lifetime=NEW.incarnation;
END;

CREATE TRIGGER leave_freezes AFTER DELETE ON channel_owners BEGIN
    DELETE FROM channel_holds WHERE channel=OLD.channel AND source IN
        (SELECT event FROM account_freezes WHERE lifetime=OLD.incarnation);
END;

CREATE TRIGGER record_signing_generation AFTER INSERT ON federation_keys BEGIN
    INSERT INTO signing_generations(key_id,public_key,valid_from,valid_to,revoked_at)
        VALUES(NEW.id,NEW.public,NEW.created_at,NEW.expires_at,NEW.revoked_at);
END;

CREATE TRIGGER shorten_signing_generation AFTER UPDATE OF expires_at,revoked_at ON federation_keys BEGIN
    UPDATE signing_generations SET valid_to=MIN(valid_to,NEW.expires_at),
        revoked_at=COALESCE(revoked_at,NEW.revoked_at) WHERE key_id=NEW.id;
END;

CREATE TRIGGER retire_repair AFTER UPDATE OF snapshot ON public_heads
WHEN NEW.snapshot != OLD.snapshot BEGIN
    DELETE FROM group_repairs WHERE room=NEW.room;
END;

CREATE TRIGGER withdraw_history AFTER DELETE ON group_admissions BEGIN
    DELETE FROM history_handoffs WHERE room=OLD.room AND admission=OLD.admission;
END;

CREATE TRIGGER forget_handoff AFTER DELETE ON history_handoffs BEGIN
    DELETE FROM room_dues WHERE room=OLD.room AND id=OLD.due;
    DELETE FROM history_bundles WHERE room=OLD.room AND due IN (OLD.due, OLD.handed);
END;

CREATE TRIGGER channel_kind_is_permanent BEFORE UPDATE OF name ON channels
WHEN (OLD.name IS NULL) != (NEW.name IS NULL)
BEGIN
    SELECT RAISE(ABORT, 'A channel cannot change kind');
END;

CREATE TRIGGER invalidate_restart AFTER UPDATE OF snapshot ON public_heads
WHEN OLD.snapshot != NEW.snapshot BEGIN
    DELETE FROM restart_views WHERE room=OLD.room;
END;

CREATE TRIGGER drop_staged_identity AFTER UPDATE ON channel_owners
WHEN NEW.active=0 OR NEW.identity!=OLD.identity OR NEW.incarnation IS NOT OLD.incarnation
BEGIN
    DELETE FROM identity_staging WHERE holding=OLD.holding;
END;

CREATE TRIGGER count_place_added AFTER INSERT ON account_places BEGIN
    UPDATE channel_controls SET member_version=member_version+1 WHERE channel=NEW.channel;
END;

CREATE TRIGGER count_place_lost AFTER DELETE ON account_places BEGIN
    UPDATE channel_controls SET member_version=member_version+1 WHERE channel=OLD.channel;
END;

CREATE TRIGGER count_place_changed AFTER UPDATE ON account_places BEGIN
    UPDATE channel_controls SET member_version=member_version+1 WHERE channel IN (OLD.channel,NEW.channel);
END;

CREATE TRIGGER count_member_added AFTER INSERT ON channel_members BEGIN
    UPDATE channel_controls SET member_version=member_version+1
    WHERE channel=(SELECT id FROM channels WHERE room_id=NEW.room);
END;

CREATE TRIGGER count_member_lost AFTER DELETE ON channel_members BEGIN
    UPDATE channel_controls SET member_version=member_version+1
    WHERE channel=(SELECT id FROM channels WHERE room_id=OLD.room);
END;

CREATE TRIGGER count_member_changed AFTER UPDATE OF
    user_id,room,guest_until,listener,join_accept,join_ticket,kept_by,guest_origin ON channel_members BEGIN
    UPDATE channel_controls SET member_version=member_version+1
    WHERE channel IN (SELECT id FROM channels WHERE room_id IN (OLD.room,NEW.room));
END;

CREATE TRIGGER count_confirmation AFTER UPDATE OF confirmed ON group_admissions
WHEN NEW.confirmed!=OLD.confirmed BEGIN
    UPDATE channel_controls SET member_version=member_version+1
    WHERE channel=(SELECT id FROM channels WHERE room_id=NEW.room);
END;

CREATE TRIGGER finish_move_replay AFTER DELETE ON move_changes BEGIN
    DELETE FROM move_windows WHERE room=OLD.room AND NOT EXISTS (
        SELECT 1 FROM move_changes WHERE room=OLD.room
    );
END;

CREATE TRIGGER forget_commit_result AFTER DELETE ON group_replay
WHEN NOT EXISTS (
    SELECT 1 FROM move_changes WHERE room=OLD.room AND epoch=OLD.epoch
)
BEGIN
    DELETE FROM group_attempts WHERE room=OLD.room AND committed_epoch=OLD.epoch;
END;

CREATE TRIGGER forget_move_result AFTER DELETE ON move_changes BEGIN
    DELETE FROM group_attempts WHERE room=OLD.room AND committed_epoch=OLD.epoch;
END;

CREATE TRIGGER notice_deadline AFTER UPDATE OF expires ON member_notices
WHEN NOT NEW.local BEGIN
    UPDATE control_outbox SET expires=NEW.expires WHERE notice_sequence=NEW.sequence;
END;

CREATE TRIGGER expire_place_route AFTER UPDATE OF place,identity,lifetime ON account_places
WHEN NEW.place!=OLD.place OR NEW.identity!=OLD.identity OR NEW.lifetime!=OLD.lifetime BEGIN
    DELETE FROM case_routes WHERE channel=OLD.channel AND address=OLD.address;
END;

CREATE TRIGGER expire_channel_route AFTER UPDATE OF room_id,local ON channels
WHEN NEW.room_id!=OLD.room_id OR NEW.local!=OLD.local BEGIN
    DELETE FROM case_routes WHERE channel=OLD.id;
END;

CREATE TRIGGER case_withdrawn AFTER UPDATE OF state ON reports
WHEN NEW.state='withdrawn' AND OLD.state='open' AND NEW.about_kind='private_channel' BEGIN
    INSERT OR IGNORE INTO case_cancellations(destination,external_case,delivery,expires)
        SELECT destination,external_case,delivery,unixepoch()+30*86400
        FROM case_forwarding WHERE report=NEW.id AND delivery IS NOT NULL;
    UPDATE reports SET withdraw_owed=0 WHERE id=NEW.id;
    DELETE FROM control_outbox WHERE case_report=NEW.id;
    DELETE FROM case_forwarding WHERE report=NEW.id;
END;

CREATE TRIGGER forget_case_binding AFTER UPDATE OF state ON reports
WHEN NEW.state='resolved' AND NEW.about_kind='private_channel' BEGIN
    DELETE FROM control_outbox WHERE case_report=NEW.id;
    DELETE FROM case_forwarding WHERE report=NEW.id;
END;

CREATE TRIGGER case_erased BEFORE DELETE ON reports
WHEN OLD.state='open' AND OLD.about_kind='private_channel' BEGIN
    INSERT OR IGNORE INTO case_cancellations(destination,external_case,delivery,expires)
        SELECT destination,external_case,delivery,unixepoch()+30*86400
        FROM case_forwarding WHERE report=OLD.id AND delivery IS NOT NULL;
END;

CREATE TRIGGER last_retired_handshake AFTER DELETE ON retired_handshakes
WHEN NOT EXISTS (SELECT 1 FROM retired_handshakes WHERE room=OLD.room AND snapshot=OLD.snapshot)
BEGIN
    DELETE FROM retired_readers WHERE room=OLD.room AND snapshot=OLD.snapshot;
END;

CREATE TRIGGER finish_adoption AFTER UPDATE OF phase ON room_generations
WHEN OLD.phase='awaiting' AND NEW.phase<>'awaiting'
BEGIN
    DELETE FROM adoption_bindings WHERE room=OLD.room;
END;

CREATE TRIGGER replaced_invitation AFTER UPDATE OF place,identity,lifetime ON account_places
BEGIN
    DELETE FROM invitation_windows WHERE channel=OLD.channel AND address=OLD.address;
END;

CREATE TRIGGER expire_invitation_readers AFTER DELETE ON invitation_windows
WHEN OLD.snapshot IS NOT NULL
BEGIN
    DELETE FROM invitation_readers WHERE room=OLD.room AND snapshot=OLD.snapshot
        AND admitted>COALESCE((SELECT max(epoch) FROM invitation_windows
            WHERE room=OLD.room AND snapshot=OLD.snapshot),-1);
END;

CREATE TRIGGER invalidate_mail AFTER UPDATE OF auth_generation,totp_enabled,totp_secret,disabled,mailbox ON users
BEGIN
    DELETE FROM email_resets WHERE account=NEW.id;
    DELETE FROM email_challenges WHERE account=NEW.id AND purpose!='signup';
END;

CREATE TRIGGER invalidate_web_closure AFTER UPDATE OF auth_generation,totp_enabled,totp_secret,disabled,suspended_until ON users
BEGIN
    DELETE FROM web_closures WHERE account=NEW.id;
END;

INSERT INTO "email_settings" (singleton, required, reset, wait_seconds, accounts_per_address) VALUES (1, NULL, NULL, NULL, NULL);

INSERT INTO "server_rules" (singleton, version, body) VALUES (1, 0, '');
