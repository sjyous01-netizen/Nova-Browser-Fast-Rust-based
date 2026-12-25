//! History store: visit recording, FTS5 search (LIKE fallback), deletion.

use crate::Store;
use nova_core::NovaResult;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: i64,
    pub url: String,
    pub host: String,
    pub title: String,
    pub visit_count: i64,
    pub last_visit: i64,
    pub last_verdict: String,
}

impl Store {
    /// Record a visit. Existing rows for the same URL are incremented so
    /// omnibox frequency ranking works without a second table.
    pub fn history_add(&self, url: &str, host: &str, title: &str, verdict: &str) -> NovaResult<()> {
        self.write(|c| {
            let tx = c.unchecked_transaction().map_err(nova_err)?;
            tx.execute(
                "UPDATE history SET visit_count = visit_count + 1, last_visit = ?2,
                    title = ?3, last_verdict = ?4 WHERE url = ?1",
                rusqlite::params![url, now(), title, verdict],
            )
            .map_err(nova_err)?;
            if tx.query_row("SELECT changes()", [], |r| r.get::<_, i64>(0)).map_err(nova_err)? == 0
            {
                tx.execute(
                    "INSERT INTO history (url, host, title, last_visit, last_verdict)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![url, host, title, now(), verdict],
                )
                .map_err(nova_err)?;
            }
            tx.commit().map_err(nova_err)?;
            Ok(())
        })
    }

    /// Search history by prefix/substring. Tries FTS5 first; falls back to
    /// LIKE when the SQLite build lacks FTS5 (probe once, cache the answer).
    pub fn history_search(&self, query: &str, limit: u32) -> NovaResult<Vec<HistoryEntry>> {
        if query.trim().is_empty() {
            return self.history_recent(limit);
        }
        self.read(|c| {
            if fts_available(c) {
                // FTS5 MATCH with a trailing * makes it prefix-search.
                let pattern = sanitize_fts(query);
                query_rows(
                    c,
                    "SELECT h.id, h.url, h.host, h.title, h.visit_count, h.last_visit, h.last_verdict
                     FROM history_fts f JOIN history h ON h.id = f.rowid
                     WHERE history_fts MATCH ?1
                     ORDER BY h.visit_count DESC, h.last_visit DESC LIMIT ?2",
                    rusqlite::params![pattern, limit],
                )
            } else {
                query_rows(
                    c,
                    "SELECT id, url, host, title, visit_count, last_visit, last_verdict
                     FROM history
                     WHERE title LIKE ?1 OR url LIKE ?1 OR host LIKE ?1
                     ORDER BY visit_count DESC, last_visit DESC LIMIT ?2",
                    rusqlite::params![format!("%{query}%"), limit],
                )
            }
        })
    }

    pub fn history_recent(&self, limit: u32) -> NovaResult<Vec<HistoryEntry>> {
        self.read(|c| {
            query_rows(
                c,
                "SELECT id, url, host, title, visit_count, last_visit, last_verdict
                 FROM history ORDER BY last_visit DESC LIMIT ?1",
                rusqlite::params![limit],
            )
        })
    }

    /// Top hosts the user actually visits — feeds the "frequent sites"
    /// section of the new tab and typosquat allowlist weighting.
    pub fn history_top_hosts(&self, limit: u32) -> NovaResult<Vec<(String, i64)>> {
        self.read(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT host, SUM(visit_count) AS v FROM history
                     GROUP BY host ORDER BY v DESC LIMIT ?1",
                )
                .map_err(nova_err)?;
            let rows = stmt
                .query_map(rusqlite::params![limit], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .map_err(nova_err)?;
            let mut out = Vec::new();
            for row in rows {
                let row = row.map_err(nova_err)?;
                out.push(row);
            }
            Ok(out)
        })
    }

    pub fn history_clear(&self) -> NovaResult<()> {
        self.write(|c| c.execute("DELETE FROM history", []).map(|_| ()).map_err(nova_err))
    }

    pub fn history_delete(&self, id: i64) -> NovaResult<()> {
        self.write(|c| {
            c.execute("DELETE FROM history WHERE id = ?1", rusqlite::params![id])
                .map(|_| ())
                .map_err(nova_err)
        })
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn nova_err(e: rusqlite::Error) -> nova_core::NovaError {
    nova_core::NovaError::Storage(e.to_string())
}

fn fts_available(c: &Connection) -> bool {
    static FTS: once_cell::sync::OnceCell<bool> = once_cell::sync::OnceCell::new();
    *FTS.get_or_init(|| {
        c.query_row("SELECT COUNT(*) FROM sqlite_master WHERE name = 'history_fts'", [], |r| {
            r.get::<_, i64>(0)
        })
        .map(|n| n > 0)
        .unwrap_or(false)
    })
}

/// Escape user input into a safe FTS5 prefix query: keep alphanumerics,
/// collapse runs of non-alphanumerics to a single space, quote the phrase,
/// append `*` for prefix matching.
fn sanitize_fts(q: &str) -> String {
    let mut cleaned = String::with_capacity(q.len() + 2);
    let mut last_space = false;
    for ch in q.chars() {
        if ch.is_alphanumeric() {
            cleaned.push(ch);
            last_space = false;
        } else if !last_space {
            cleaned.push(' ');
            last_space = true;
        }
    }
    let cleaned = cleaned.trim();
    if cleaned.is_empty() {
        return "\"\"".into();
    }
    format!("\"{cleaned}\"*")
}

fn query_rows(
    c: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> NovaResult<Vec<HistoryEntry>> {
    let mut stmt = c.prepare(sql).map_err(nova_err)?;
    let rows = stmt
        .query_map(params, |r| {
            Ok(HistoryEntry {
                id: r.get(0)?,
                url: r.get(1)?,
                host: r.get(2)?,
                title: r.get(3)?,
                visit_count: r.get(4)?,
                last_visit: r.get(5)?,
                last_verdict: r.get(6)?,
            })
        })
        .map_err(nova_err)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(nova_err)?);
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn store() -> Store {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("h.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        store
    }

    #[test]
    fn add_search_recent() {
        let s = store();
        s.history_add("https://example.com/", "example.com", "Example", "allow")
            .unwrap_or_else(|e| panic!("{e}"));
        s.history_add("https://example.com/", "example.com", "Example", "allow")
            .unwrap_or_else(|e| panic!("{e}"));
        s.history_add("https://rust-lang.org/", "rust-lang.org", "Rust", "allow")
            .unwrap_or_else(|e| panic!("{e}"));

        let all = s.history_recent(10).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(all.len(), 2);

        let hits = s.history_search("rust", 10).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].host, "rust-lang.org");
        assert_eq!(hits[0].visit_count, 1);

        let ex = s.history_search("example", 10).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ex[0].visit_count, 2);
    }

    #[test]
    fn fts_sanitizer_rejects_injection() {
        // Quotes, `=`, `--` and `OR` operators are defused: everything is
        // collapsed to plain words inside a quoted prefix query, so user
        // input can never alter the FTS5 query structure.
        assert_eq!(sanitize_fts("a\" OR 1=1--"), "\"a OR 1 1\"*");
        assert_eq!(sanitize_fts("  rust**lang  "), "\"rust lang\"*");
        // Punctuation-only input sanitizes to an empty phrase (matches
        // nothing) — still a well-formed FTS5 query, no injection.
        assert_eq!(sanitize_fts("\"\"\""), "\"\"");
    }
}
