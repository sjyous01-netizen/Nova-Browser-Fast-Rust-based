//! Download records + pause/resume bookkeeping. Bytes live on disk as
//! `.part` files; nova-network drives the transfer, this module only tracks
//! state transitions so the UI survives restarts.

use crate::Store;
use nova_core::NovaResult;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadRecord {
    pub id: String,
    pub url: String,
    pub path: String,
    pub filename: String,
    pub total_bytes: i64,
    pub received: i64,
    pub state: String,
    pub mime: String,
    pub started_at: i64,
    pub finished_at: Option<i64>,
    pub quarantine_reason: String,
}

impl Store {
    pub fn download_insert(&self, rec: &DownloadRecord) -> NovaResult<()> {
        self.write(|c| {
            c.execute(
                "INSERT OR REPLACE INTO downloads
                 (id, url, path, filename, total_bytes, received, state, mime, started_at, finished_at, quarantine_reason)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                rusqlite::params![
                    rec.id, rec.url, rec.path, rec.filename, rec.total_bytes,
                    rec.received, rec.state, rec.mime, rec.started_at, rec.finished_at,
                    rec.quarantine_reason
                ],
            )
            .map(|_| ()).map_err(nova_err)
        })
    }

    pub fn download_update_progress(&self, id: &str, received: i64, state: &str) -> NovaResult<()> {
        self.write(|c| {
            c.execute(
                "UPDATE downloads SET received = ?2, state = ?3 WHERE id = ?1",
                rusqlite::params![id, received, state],
            )
            .map(|_| ())
            .map_err(nova_err)
        })
    }

    pub fn download_set_state(&self, id: &str, state: &str, reason: &str) -> NovaResult<()> {
        self.write(|c| {
            let finished = if matches!(state, "completed" | "cancelled" | "failed" | "quarantined")
            {
                now()
            } else {
                0
            };
            c.execute(
                "UPDATE downloads SET state = ?2, quarantine_reason = ?3,
                    finished_at = CASE WHEN ?4 > 0 THEN ?4 ELSE finished_at END
                 WHERE id = ?1",
                rusqlite::params![id, state, reason, finished],
            )
            .map(|_| ())
            .map_err(nova_err)
        })
    }

    pub fn download_get(&self, id: &str) -> NovaResult<Option<DownloadRecord>> {
        self.read(|c| {
            let sql = format!("{} WHERE id = ?1", row_sql());
            c.query_row(&sql, rusqlite::params![id], row_to_rec).optional().map_err(nova_err)
        })
    }

    pub fn downloads_recent(&self, limit: u32) -> NovaResult<Vec<DownloadRecord>> {
        self.read(|c| {
            let mut stmt = c
                .prepare(&format!("{} ORDER BY started_at DESC LIMIT ?1", row_sql()))
                .map_err(nova_err)?;
            let rows = stmt.query_map(rusqlite::params![limit], row_to_rec).map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    /// Downloads that were `running` when the browser died — offered for
    /// resume on next startup.
    pub fn downloads_interrupted(&self) -> NovaResult<Vec<DownloadRecord>> {
        self.read(|c| {
            let mut stmt = c
                .prepare(&format!("{} WHERE state IN ('running','paused')", row_sql()))
                .map_err(nova_err)?;
            let rows = stmt.query_map([], row_to_rec).map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    pub fn download_remove(&self, id: &str) -> NovaResult<()> {
        self.write(|c| {
            c.execute("DELETE FROM downloads WHERE id = ?1", rusqlite::params![id])
                .map(|_| ())
                .map_err(nova_err)
        })
    }

    pub fn downloads_clear_finished(&self) -> NovaResult<()> {
        self.write(|c| {
            c.execute("DELETE FROM downloads WHERE state IN ('completed','cancelled','failed')", [])
                .map(|_| ())
                .map_err(nova_err)
        })
    }
}

fn row_sql() -> String {
    "SELECT id, url, path, filename, total_bytes, received, state, mime, started_at, finished_at, quarantine_reason FROM downloads"
        .into()
}

fn row_to_rec(r: &rusqlite::Row<'_>) -> rusqlite::Result<DownloadRecord> {
    Ok(DownloadRecord {
        id: r.get(0)?,
        url: r.get(1)?,
        path: r.get(2)?,
        filename: r.get(3)?,
        total_bytes: r.get(4)?,
        received: r.get(5)?,
        state: r.get(6)?,
        mime: r.get(7)?,
        started_at: r.get(8)?,
        finished_at: r.get(9)?,
        quarantine_reason: r.get(10)?,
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
        let store = Store::open(&dir.path().join("d.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        store
    }

    fn rec(id: &str) -> DownloadRecord {
        DownloadRecord {
            id: id.into(),
            url: "https://example.com/f.zip".into(),
            path: "/tmp/f.zip.part".into(),
            filename: "f.zip".into(),
            total_bytes: 1000,
            received: 100,
            state: "running".into(),
            mime: "application/zip".into(),
            started_at: now(),
            finished_at: None,
            quarantine_reason: String::new(),
        }
    }

    #[test]
    fn insert_progress_state_interrupted() {
        let s = store();
        s.download_insert(&rec("d1")).unwrap_or_else(|e| panic!("{e}"));
        s.download_update_progress("d1", 500, "running").unwrap_or_else(|e| panic!("{e}"));
        let got = s
            .download_get("d1")
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("missing"));
        assert_eq!(got.received, 500);

        s.download_set_state("d1", "paused", "").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.downloads_interrupted().unwrap_or_else(|e| panic!("{e}")).len(), 1);

        s.download_set_state("d1", "completed", "").unwrap_or_else(|e| panic!("{e}"));
        assert!(s.downloads_interrupted().unwrap_or_else(|e| panic!("{e}")).is_empty());
        assert_eq!(s.downloads_recent(10).unwrap_or_else(|e| panic!("{e}"))[0].state, "completed");
    }
}
