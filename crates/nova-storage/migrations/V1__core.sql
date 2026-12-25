-- Nova schema v1: core browser tables.
-- WAL mode + busy_timeout are set on every connection at open time.

-- Browsing history with FTS5 shadow index for omnibox suggestions.
CREATE TABLE IF NOT EXISTS history (
    id          INTEGER PRIMARY KEY,
    url         TEXT NOT NULL,
    -- Normalized host (lowercase, no www) for grouping.
    host        TEXT NOT NULL,
    title       TEXT NOT NULL DEFAULT '',
    visit_count INTEGER NOT NULL DEFAULT 1,
    last_visit  INTEGER NOT NULL, -- unix seconds
    -- Shield verdict for this URL at last visit: 'allow' | 'warn' | 'block'
    last_verdict TEXT NOT NULL DEFAULT 'allow'
);

CREATE INDEX IF NOT EXISTS idx_history_last_visit ON history(last_visit DESC);
CREATE INDEX IF NOT EXISTS idx_history_host ON history(host);

-- FTS5 full-text index over title + URL. Rebuilt on migration; LIKE fallback
-- exists for SQLite builds without FTS5 (see storage/search.rs detection).
CREATE VIRTUAL TABLE IF NOT EXISTS history_fts USING fts5(
    title, url, host,
    content='history', content_rowid='id', tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS history_ai AFTER INSERT ON history BEGIN
    INSERT INTO history_fts(rowid, title, url, host)
    VALUES (new.id, new.title, new.url, new.host);
END;
CREATE TRIGGER IF NOT EXISTS history_ad AFTER DELETE ON history BEGIN
    INSERT INTO history_fts(history_fts, rowid, title, url, host)
    VALUES ('delete', old.id, old.title, old.url, old.host);
END;
CREATE TRIGGER IF NOT EXISTS history_au AFTER UPDATE ON history BEGIN
    INSERT INTO history_fts(history_fts, rowid, title, url, host)
    VALUES ('delete', old.id, old.title, old.url, old.host);
    INSERT INTO history_fts(rowid, title, url, host)
    VALUES (new.id, new.title, new.url, new.host);
END;

-- Bookmark folders (nested) and bookmarks.
CREATE TABLE IF NOT EXISTS bookmark_folders (
    id        INTEGER PRIMARY KEY,
    name      TEXT NOT NULL,
    parent_id INTEGER REFERENCES bookmark_folders(id) ON DELETE CASCADE,
    created   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS bookmarks (
    id        INTEGER PRIMARY KEY,
    url       TEXT NOT NULL,
    title     TEXT NOT NULL,
    folder_id INTEGER REFERENCES bookmark_folders(id) ON DELETE CASCADE,
    -- Comma-free JSON array of tags.
    tags      TEXT NOT NULL DEFAULT '[]',
    created   INTEGER NOT NULL,
    UNIQUE(url)
);
CREATE INDEX IF NOT EXISTS idx_bookmarks_folder ON bookmarks(folder_id);

-- Download records. Bytes go to disk as .part files managed by nova-network.
CREATE TABLE IF NOT EXISTS downloads (
    id          TEXT PRIMARY KEY,
    url         TEXT NOT NULL,
    path        TEXT NOT NULL,
    filename    TEXT NOT NULL,
    total_bytes INTEGER NOT NULL DEFAULT 0,
    received    INTEGER NOT NULL DEFAULT 0,
    state       TEXT NOT NULL DEFAULT 'running', -- running|paused|completed|cancelled|failed|quarantined
    mime        TEXT NOT NULL DEFAULT '',
    started_at  INTEGER NOT NULL,
    finished_at INTEGER,
    -- Layer-5 quarantine reason when state='quarantined'.
    quarantine_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_downloads_started ON downloads(started_at DESC);

-- Session snapshots for restart/crash restore.
CREATE TABLE IF NOT EXISTS session_tabs (
    id         TEXT PRIMARY KEY,        -- stable tab id
    window_idx INTEGER NOT NULL,
    position   INTEGER NOT NULL,
    url        TEXT NOT NULL,
    title      TEXT NOT NULL DEFAULT '',
    pinned     INTEGER NOT NULL DEFAULT 0,
    muted      INTEGER NOT NULL DEFAULT 0,
    hibernated INTEGER NOT NULL DEFAULT 0,
    group_name TEXT NOT NULL DEFAULT '',
    updated    INTEGER NOT NULL
);

-- Append-only threat log powering the Threat Monitor dashboard.
CREATE TABLE IF NOT EXISTS threat_log (
    id         INTEGER PRIMARY KEY,
    timestamp  INTEGER NOT NULL,
    url        TEXT NOT NULL,
    host       TEXT NOT NULL,
    layer      TEXT NOT NULL,  -- L1-list | L2-reputation | L3-heuristic | L4-content | L5-download
    action     TEXT NOT NULL,  -- block | warn | allow | reported
    reason     TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_threat_ts ON threat_log(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_threat_action ON threat_log(action);

-- Shield verdict cache (positive AND negative) with TTL.
CREATE TABLE IF NOT EXISTS verdict_cache (
    cache_key  TEXT PRIMARY KEY, -- layer-specific key (reputation:<url-hash>)
    verdict    TEXT NOT NULL,    -- allow|warn|block
    reason     TEXT NOT NULL DEFAULT '',
    confidence REAL NOT NULL DEFAULT 0,
    layer      TEXT NOT NULL DEFAULT '',
    created    INTEGER NOT NULL,
    ttl_secs   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_verdict_expiry ON verdict_cache(created);

-- Saved login entries (encrypted blob per entry; crypto in nova-vault).
CREATE TABLE IF NOT EXISTS vault_entries (
    id         TEXT PRIMARY KEY,
    -- eTLD+1 the credential was saved for.
    domain     TEXT NOT NULL,
    username   TEXT NOT NULL,
    -- chacha20poly1305(nonce || ciphertext) over password bytes, base64.
    secret_b64 TEXT NOT NULL,
    username_iv TEXT NOT NULL DEFAULT '',
    strength   INTEGER NOT NULL DEFAULT 0, -- 0-4
    created    INTEGER NOT NULL,
    updated    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vault_domain ON vault_entries(domain);
