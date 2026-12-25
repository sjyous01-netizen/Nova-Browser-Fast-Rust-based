-- Nova schema v2: Discover feed tables (Phase 5B).

-- Registry of feed sources the aggregator polls. `origin` distinguishes
-- bundled ('registry') from user-added ('user') sources; flagged sources are
-- auto-removed and recorded in threat_log.
CREATE TABLE IF NOT EXISTS feed_sources (
    id         INTEGER PRIMARY KEY,
    url        TEXT NOT NULL UNIQUE,
    name       TEXT NOT NULL,
    category   TEXT NOT NULL,     -- top|tech|business|sports|entertainment|science|health
    country    TEXT NOT NULL DEFAULT 'GLOBAL', -- ISO-3166 alpha-2 or GLOBAL
    origin     TEXT NOT NULL DEFAULT 'registry', -- registry|user
    enabled    INTEGER NOT NULL DEFAULT 1,
    etag       TEXT NOT NULL DEFAULT '',
    last_modified TEXT NOT NULL DEFAULT '',
    last_fetch INTEGER NOT NULL DEFAULT 0,
    last_status TEXT NOT NULL DEFAULT '', -- ok|error|flagged
    failure_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_feed_sources_cat ON feed_sources(category, country);

-- Individual feed items. One row per unique URL/GUID across sources.
CREATE TABLE IF NOT EXISTS feed_items (
    id          INTEGER PRIMARY KEY,
    guid        TEXT NOT NULL UNIQUE,     -- URL hash or feed GUID
    url         TEXT NOT NULL,
    title       TEXT NOT NULL,
    summary     TEXT NOT NULL DEFAULT '',
    source_name TEXT NOT NULL DEFAULT '',
    source_url  TEXT NOT NULL DEFAULT '',
    category    TEXT NOT NULL,
    image_url   TEXT NOT NULL DEFAULT '',
    published_at INTEGER NOT NULL DEFAULT 0,
    fetched_at  INTEGER NOT NULL,
    read        INTEGER NOT NULL DEFAULT 0,
    read_later  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_feed_items_cat ON feed_items(category, published_at DESC);
CREATE INDEX IF NOT EXISTS idx_feed_items_published ON feed_items(published_at DESC);

-- FTS5 over feed items for Discover search.
CREATE VIRTUAL TABLE IF NOT EXISTS feed_items_fts USING fts5(
    title, summary, source_name,
    content='feed_items', content_rowid='id', tokenize='unicode61'
);
CREATE TRIGGER IF NOT EXISTS feed_items_ai AFTER INSERT ON feed_items BEGIN
    INSERT INTO feed_items_fts(rowid, title, summary, source_name)
    VALUES (new.id, new.title, new.summary, new.source_name);
END;
CREATE TRIGGER IF NOT EXISTS feed_items_ad AFTER DELETE ON feed_items BEGIN
    INSERT INTO feed_items_fts(feed_items_fts, rowid, title, summary, source_name)
    VALUES ('delete', old.id, old.title, old.summary, old.source_name);
END;
CREATE TRIGGER IF NOT EXISTS feed_items_au AFTER UPDATE ON feed_items BEGIN
    INSERT INTO feed_items_fts(feed_items_fts, rowid, title, summary, source_name)
    VALUES ('delete', old.id, old.title, old.summary, old.source_name);
    INSERT INTO feed_items_fts(rowid, title, summary, source_name)
    VALUES (new.id, new.title, new.summary, new.source_name);
END;

-- Geo lookup cache: ONE call per 7 days, ever.
CREATE TABLE IF NOT EXISTS geo_cache (
    country    TEXT NOT NULL,     -- ISO alpha-2 result
    fetched_at INTEGER NOT NULL,
    source     TEXT NOT NULL DEFAULT 'ipwho.is'
);

-- Trending topics harvested from Google Trends RSS.
CREATE TABLE IF NOT EXISTS trending_topics (
    id          INTEGER PRIMARY KEY,
    title       TEXT NOT NULL UNIQUE,
    country     TEXT NOT NULL,
    approx_traffic TEXT NOT NULL DEFAULT '',
    picture_url TEXT NOT NULL DEFAULT '',
    news_item_url TEXT NOT NULL DEFAULT '',
    fetched_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trending_fetched ON trending_topics(fetched_at DESC);
