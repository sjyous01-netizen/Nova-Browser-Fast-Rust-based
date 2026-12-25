//! Feed sources + items storage (Discover). Sources carry ETag/Last-Modified
//! for conditional GET; items are deduped by GUID and retained 14 days.

use crate::Store;
use nova_core::NovaResult;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedSource {
    pub id: i64,
    pub url: String,
    pub name: String,
    pub category: String,
    pub country: String,
    pub origin: String, // registry | user
    pub enabled: bool,
    pub etag: String,
    pub last_modified: String,
    pub last_fetch: i64,
    pub last_status: String,
    pub failure_count: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedItem {
    pub id: i64,
    pub guid: String,
    pub url: String,
    pub title: String,
    pub summary: String,
    pub source_name: String,
    pub source_url: String,
    pub category: String,
    pub image_url: String,
    pub published_at: i64,
    pub fetched_at: i64,
    pub read: bool,
    pub read_later: bool,
}

pub const CATEGORIES: &[&str] =
    &["top", "tech", "business", "sports", "entertainment", "science", "health"];

impl Store {
    /// Upsert a registry source (keeps user's enabled/disabled choice).
    pub fn feed_source_upsert(&self, src: &FeedSource) -> NovaResult<()> {
        self.write(|c| {
            c.execute(
                "INSERT INTO feed_sources
                 (url, name, category, country, origin, enabled, etag, last_modified, last_fetch, last_status, failure_count)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(url) DO UPDATE SET
                    name = excluded.name, category = excluded.category,
                    country = excluded.country,
                    etag = excluded.etag, last_modified = excluded.last_modified,
                    last_status = excluded.last_status,
                    failure_count = excluded.failure_count",
                rusqlite::params![
                    src.url, src.name, src.category, src.country, src.origin,
                    src.enabled as i64, src.etag, src.last_modified, src.last_fetch,
                    src.last_status, src.failure_count
                ],
            )
            .map(|_| ()).map_err(nova_err)
        })
    }

    /// Insert an item; returns true when it was new (used by the trending
    /// clusterer to know which items are fresh). ON CONFLICT DO UPDATE
    /// always reports a change, so freshness is detected with DO NOTHING
    /// and refreshes applied via a separate UPDATE.
    pub fn feed_item_insert(&self, item: &FeedItem) -> NovaResult<bool> {
        self.write(|c| {
            c.execute(
                "INSERT INTO feed_items
                 (guid, url, title, summary, source_name, source_url, category, image_url, published_at, fetched_at, read, read_later)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, 0)
                 ON CONFLICT(guid) DO NOTHING",
                rusqlite::params![
                    item.guid, item.url, item.title, item.summary, item.source_name,
                    item.source_url, item.category, item.image_url, item.published_at,
                    item.fetched_at
                ],
            )
            .map_err(nova_err)?;
            let inserted = c.changes() > 0;
            if !inserted {
                c.execute(
                    "UPDATE feed_items SET
                        title = ?2, summary = ?3, image_url = ?4, published_at = ?5
                     WHERE guid = ?1",
                    rusqlite::params![
                        item.guid, item.title, item.summary, item.image_url, item.published_at
                    ],
                )
                .map_err(nova_err)?;
            }
            Ok(inserted)
        })
    }

    /// Sources to poll: enabled, and either never fetched or due for a
    /// refresh (> refresh interval).
    pub fn feed_sources_due(&self, max_age_secs: i64) -> NovaResult<Vec<FeedSource>> {
        self.read(|c| {
            let mut stmt = c
                .prepare(&format!(
                    "{} WHERE enabled = 1 AND (last_fetch = 0 OR last_fetch <= ?1)",
                    source_row_sql()
                ))
                .map_err(nova_err)?;
            let rows = stmt
                .query_map(rusqlite::params![now() - max_age_secs], row_to_source)
                .map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    pub fn feed_sources_all(&self) -> NovaResult<Vec<FeedSource>> {
        self.read(|c| {
            let mut stmt = c.prepare(&source_row_sql()).map_err(nova_err)?;
            let rows = stmt.query_map([], row_to_source).map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    pub fn feed_sources_for_country(&self, country: &str) -> NovaResult<Vec<FeedSource>> {
        self.read(|c| {
            let mut stmt = c
                .prepare(&format!(
                    "{} WHERE enabled = 1 AND (country = ?1 OR country = 'GLOBAL')",
                    source_row_sql()
                ))
                .map_err(nova_err)?;
            let rows = stmt
                .query_map(rusqlite::params![country.to_uppercase()], row_to_source)
                .map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    pub fn feed_source_update_fetch_state(
        &self,
        url: &str,
        etag: &str,
        last_modified: &str,
        status: &str,
    ) -> NovaResult<()> {
        self.write(|c| {
            let failures = if status == "error" { "failure_count + 1" } else { "0" };
            let sql = format!(
                "UPDATE feed_sources SET etag = ?2, last_modified = ?3, last_status = ?4,
                 last_fetch = ?5, failure_count = {failures} WHERE url = ?1"
            );
            c.execute(&sql, rusqlite::params![url, etag, last_modified, status, now()])
                .map(|_| ())
                .map_err(nova_err)
        })
    }

    /// Auto-remove a source that served a shield-flagged URL (registry rule
    /// from the spec) and log it into the threat log via the caller.
    pub fn feed_source_flag_and_remove(&self, url: &str) -> NovaResult<()> {
        self.write(|c| {
            c.execute(
                "UPDATE feed_sources SET enabled = 0, last_status = 'flagged' WHERE url = ?1",
                rusqlite::params![url],
            )
            .map(|_| ())
            .map_err(nova_err)
        })
    }

    pub fn feed_source_by_url(&self, url: &str) -> NovaResult<Option<FeedSource>> {
        self.read(|c| {
            let sql = format!("{} WHERE url = ?1", source_row_sql());
            c.query_row(&sql, rusqlite::params![url], row_to_source).optional().map_err(nova_err)
        })
    }

    pub fn feed_source_set_enabled(&self, url: &str, enabled: bool) -> NovaResult<()> {
        self.write(|c| {
            c.execute(
                "UPDATE feed_sources SET enabled = ?2 WHERE url = ?1",
                rusqlite::params![url, enabled as i64],
            )
            .map(|_| ())
            .map_err(nova_err)
        })
    }

    pub fn feed_source_remove(&self, url: &str) -> NovaResult<()> {
        self.write(|c| {
            c.execute(
                "DELETE FROM feed_sources WHERE url = ?1 AND origin = 'user'",
                rusqlite::params![url],
            )
            .map(|_| ())
            .map_err(nova_err)
        })
    }

    /// Cached items for the Discover grid, newest first. This is what the
    /// new tab renders from — instant, no network wait (stale-while-
    /// revalidate).
    pub fn feed_items_for_category(&self, category: &str, limit: u32) -> NovaResult<Vec<FeedItem>> {
        self.read(|c| {
            let mut stmt = c
                .prepare(&format!(
                    "{} WHERE category = ?1 ORDER BY published_at DESC LIMIT ?2",
                    item_row_sql()
                ))
                .map_err(nova_err)?;
            let rows = stmt
                .query_map(rusqlite::params![category, limit], row_to_item)
                .map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    /// Items from the last 24h across ALL categories — input for the local
    /// virality clusterer (Signal B of Trending).
    pub fn feed_items_recent_all(&self, since: i64) -> NovaResult<Vec<FeedItem>> {
        self.read(|c| {
            let mut stmt = c
                .prepare(&format!("{} WHERE published_at >= ?1", item_row_sql()))
                .map_err(nova_err)?;
            let rows = stmt.query_map(rusqlite::params![since], row_to_item).map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    pub fn feed_items_search(&self, q: &str, limit: u32) -> NovaResult<Vec<FeedItem>> {
        let pat = format!("%{q}%");
        self.read(|c| {
            let mut stmt = c
                .prepare(&format!(
                    "{} WHERE title LIKE ?1 OR summary LIKE ?1 ORDER BY published_at DESC LIMIT ?2",
                    item_row_sql()
                ))
                .map_err(nova_err)?;
            let rows =
                stmt.query_map(rusqlite::params![pat, limit], row_to_item).map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    pub fn feed_item_set_read(&self, id: i64, read: bool) -> NovaResult<()> {
        self.write(|c| {
            c.execute(
                "UPDATE feed_items SET read = ?2 WHERE id = ?1",
                rusqlite::params![id, read as i64],
            )
            .map(|_| ())
            .map_err(nova_err)
        })
    }

    pub fn feed_item_set_read_later(&self, id: i64, rl: bool) -> NovaResult<()> {
        self.write(|c| {
            c.execute(
                "UPDATE feed_items SET read_later = ?2 WHERE id = ?1",
                rusqlite::params![id, rl as i64],
            )
            .map(|_| ())
            .map_err(nova_err)
        })
    }

    /// Enforce the 14-day retention window (daily maintenance). The
    /// comparison is `<=` so a 0-day window really removes everything,
    /// including items fetched this very second.
    pub fn feed_items_prune(&self, keep_days: u32) -> NovaResult<usize> {
        let cutoff = now() - (keep_days as i64) * 86_400;
        self.write(|c| {
            c.execute("DELETE FROM feed_items WHERE fetched_at <= ?1", rusqlite::params![cutoff])
                .map_err(nova_err)
        })
    }

    pub fn feed_items_count(&self) -> NovaResult<i64> {
        self.read(|c| {
            c.query_row("SELECT COUNT(*) FROM feed_items", [], |r| r.get(0)).map_err(nova_err)
        })
    }
}

fn source_row_sql() -> String {
    "SELECT id, url, name, category, country, origin, enabled, etag, last_modified, last_fetch, last_status, failure_count FROM feed_sources".into()
}

fn row_to_source(r: &rusqlite::Row<'_>) -> rusqlite::Result<FeedSource> {
    Ok(FeedSource {
        id: r.get(0)?,
        url: r.get(1)?,
        name: r.get(2)?,
        category: r.get(3)?,
        country: r.get(4)?,
        origin: r.get(5)?,
        enabled: r.get::<_, i64>(6)? != 0,
        etag: r.get(7)?,
        last_modified: r.get(8)?,
        last_fetch: r.get(9)?,
        last_status: r.get(10)?,
        failure_count: r.get(11)?,
    })
}

fn item_row_sql() -> String {
    "SELECT id, guid, url, title, summary, source_name, source_url, category, image_url, published_at, fetched_at, read, read_later FROM feed_items".into()
}

fn row_to_item(r: &rusqlite::Row<'_>) -> rusqlite::Result<FeedItem> {
    Ok(FeedItem {
        id: r.get(0)?,
        guid: r.get(1)?,
        url: r.get(2)?,
        title: r.get(3)?,
        summary: r.get(4)?,
        source_name: r.get(5)?,
        source_url: r.get(6)?,
        category: r.get(7)?,
        image_url: r.get(8)?,
        published_at: r.get(9)?,
        fetched_at: r.get(10)?,
        read: r.get::<_, i64>(11)? != 0,
        read_later: r.get::<_, i64>(12)? != 0,
    })
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn nova_err(e: rusqlite::Error) -> nova_core::NovaError {
    nova_core::NovaError::Storage(e.to_string())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn store() -> Store {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("f.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        store
    }

    fn source(url: &str, cat: &str, country: &str) -> FeedSource {
        FeedSource {
            id: 0,
            url: url.into(),
            name: url.into(),
            category: cat.into(),
            country: country.into(),
            origin: "registry".into(),
            enabled: true,
            etag: String::new(),
            last_modified: String::new(),
            last_fetch: 0,
            last_status: String::new(),
            failure_count: 0,
        }
    }

    fn item(guid: &str, cat: &str, src: &str) -> FeedItem {
        FeedItem {
            id: 0,
            guid: guid.into(),
            url: format!("https://example.com/{guid}"),
            title: format!("Story {guid}"),
            summary: "summary".into(),
            source_name: src.into(),
            source_url: format!("https://{src}"),
            category: cat.into(),
            image_url: String::new(),
            published_at: now(),
            fetched_at: now(),
            read: false,
            read_later: false,
        }
    }

    #[test]
    fn sources_upsert_due_and_flag() {
        let s = store();
        s.feed_source_upsert(&source("https://a.com/rss", "top", "IN"))
            .unwrap_or_else(|e| panic!("{e}"));
        s.feed_source_upsert(&source("https://b.com/rss", "top", "GLOBAL"))
            .unwrap_or_else(|e| panic!("{e}"));

        // Never fetched ⇒ due.
        let due = s.feed_sources_due(900).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(due.len(), 2);

        // Mark fetched now ⇒ no longer due.
        s.feed_source_update_fetch_state("https://a.com/rss", "etag1", "", "ok")
            .unwrap_or_else(|e| panic!("{e}"));
        let due = s.feed_sources_due(900).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(due.len(), 1);

        // Flagged source is disabled.
        s.feed_source_flag_and_remove("https://b.com/rss").unwrap_or_else(|e| panic!("{e}"));
        let flagged = s
            .feed_source_by_url("https://b.com/rss")
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("missing"));
        assert!(!flagged.enabled);
        assert_eq!(flagged.last_status, "flagged");
    }

    #[test]
    fn items_insert_dedup_and_prune() {
        let s = store();
        s.feed_source_upsert(&source("https://a.com/rss", "tech", "IN"))
            .unwrap_or_else(|e| panic!("{e}"));

        let i1 = item("g1", "tech", "a.com");
        let fresh = s.feed_item_insert(&i1).unwrap_or_else(|e| panic!("{e}"));
        assert!(fresh);
        let dup = s.feed_item_insert(&i1).unwrap_or_else(|e| panic!("{e}"));
        assert!(!dup);

        s.feed_item_insert(&item("g2", "tech", "a.com")).unwrap_or_else(|e| panic!("{e}"));
        s.feed_item_insert(&item("g3", "top", "a.com")).unwrap_or_else(|e| panic!("{e}"));

        let tech = s.feed_items_for_category("tech", 10).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(tech.len(), 2);
        let recent = s.feed_items_recent_all(now() - 60).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(recent.len(), 3);

        // Prune with a 0-day window removes everything.
        let removed = s.feed_items_prune(0).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(removed, 3);
    }
}
