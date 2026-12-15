CREATE TABLE IF NOT EXISTS hosts (
    host_id          TEXT PRIMARY KEY,
    name             TEXT NOT NULL UNIQUE,
    pubkey           BLOB NOT NULL,
    enabled          INTEGER NOT NULL DEFAULT 1,
    last_ts_ms       INTEGER NOT NULL DEFAULT 0,  -- replay guard
    chain_cur        BLOB NOT NULL,               -- hash of the token expected next
    chain_prev       BLOB,                        -- hash of the token last used
    chain_rotated_ms INTEGER NOT NULL,
    locked_ms        INTEGER,                     -- set when a token fork is detected
    created_ms       INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS host_state (
    host_id    TEXT PRIMARY KEY REFERENCES hosts (host_id),
    ip         TEXT NOT NULL,                     -- address the connection came from
    ports      TEXT NOT NULL,                     -- sorted csv; '' = any port
    expires_ms INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS host_state_expires ON host_state (expires_ms);

CREATE TABLE IF NOT EXISTS events (
    rev   INTEGER PRIMARY KEY AUTOINCREMENT,
    host  TEXT NOT NULL,                          -- host name, as keepers see it
    op    TEXT NOT NULL CHECK (op IN ('set', 'remove')),
    ip    TEXT,
    ports TEXT,
    at_ms INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS keeper_keys (
    key_id      TEXT PRIMARY KEY,
    key_hash    BLOB NOT NULL,                    -- SHA-256 of the whole key; the key itself is never stored
    description TEXT NOT NULL,
    enabled     INTEGER NOT NULL DEFAULT 1,
    created_ms  INTEGER NOT NULL
) STRICT;
