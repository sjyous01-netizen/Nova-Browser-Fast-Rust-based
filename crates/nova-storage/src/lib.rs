//! nova-storage: the single crate that touches SQLite. Every other crate
//! goes through its typed APIs, which keeps queries auditable in one place
//! and lets WAL/pool tuning live at one site.
//!
//! Concurrency model: SQLite in WAL mode handles concurrent readers with a
//! single writer well. We keep a small pool of connections; writers are
//! serialized through `write()` which grabs a dedicated connection and a
//! busy-timeout so UI-facing reads never starve.

pub mod bookmarks;
pub mod downloads;
pub mod feed;
pub mod geo;
pub mod history;
pub mod sessions;
pub mod threat_log;
pub mod trending;
pub mod verdict_cache;

use nova_core::NovaResult;
use parking_lot::Mutex;
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Embedded migrations (refinery). `embed_migrations!` picks up the
/// `migrations/` dir relative to the crate root at compile time.
// refinery's macro internally calls .unwrap() on the embedded file list;
// that is build-time constant data, not a runtime failure path, so the
// crate-wide unwrap ban does not apply here.
#[allow(clippy::disallowed_methods)]
mod embedded {
    use refinery::embed_migrations;
    embed_migrations!("migrations/");
}

/// Handle to the Nova database. Cheap to clone; connections are pooled
/// behind `Arc`. All methods are sync — storage calls are fast (indexed
/// point lookups) and tokio users wrap them in `spawn_blocking` where the
/// caller is async.
#[derive(Clone)]
pub struct Store {
    path: PathBuf,
    /// Dedicated writer connection (WAL allows one writer at a time anyway;
    /// serialising here avoids SQLITE_BUSY churn on the hot write path).
    writer: Arc<Mutex<Connection>>,
    /// Reader connections handed out per call. SQLite pools of size ~4 are
    /// plenty for a desktop browser's read volume.
    readers: Arc<Mutex<Vec<Connection>>>,
}

impl Store {
    /// Open (creating if needed) and migrate the database at `path`.
    pub fn open(path: &Path) -> NovaResult<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let conn = Self::open_conn(path)?;
        // refinery runs the embedded migrations in a transaction; report
        // path context on failure so support logs point at the right file.
        // Migrations run on a dedicated connection so the pooled `conn`
        // keeps its pragmas untouched.
        {
            let mut mig_conn = Self::open_conn(path)?;
            embedded::migrations::runner().run(&mut mig_conn).map_err(|e| {
                nova_core::NovaError::Storage(format!(
                    "migration failed for {}: {e}",
                    path.display()
                ))
            })?;
        }
        let writer = Arc::new(Mutex::new(conn));
        let mut readers = Vec::with_capacity(4);
        for _ in 0..4 {
            readers.push(Self::open_conn(path)?);
        }
        Ok(Self { path: path.to_path_buf(), writer, readers: Arc::new(Mutex::new(readers)) })
    }

    fn open_conn(path: &Path) -> NovaResult<Connection> {
        let conn = Connection::open(path)
            .map_err(|e| nova_core::NovaError::Storage(format!("open {}: {e}", path.display())))?;
        // WAL: readers never block the writer and vice versa. NORMAL sync
        // is durable enough for browser data and much faster than FULL.
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| nova_core::NovaError::Storage(e.to_string()))?;
        conn.pragma_update(None, "synchronous", "NORMAL")
            .map_err(|e| nova_core::NovaError::Storage(e.to_string()))?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| nova_core::NovaError::Storage(e.to_string()))?;
        conn.busy_timeout(std::time::Duration::from_millis(250))
            .map_err(|e| nova_core::NovaError::Storage(e.to_string()))?;
        Ok(conn)
    }

    /// Run a read-only closure against a pooled reader connection.
    pub fn read<T>(&self, f: impl FnOnce(&Connection) -> NovaResult<T>) -> NovaResult<T> {
        let mut pool = self.readers.lock();
        let (conn, is_pooled) = match pool.pop() {
            Some(c) => (c, true),
            // Pool exhausted: open a one-shot connection rather than block.
            None => (Self::open_conn(&self.path)?, false),
        };
        let out = f(&conn);
        if is_pooled {
            pool.push(conn);
        }
        out
    }

    /// Run a write closure against the dedicated writer connection. Calls
    /// are serialized by the mutex; keep closures short and transactional.
    pub fn write<T>(&self, f: impl FnOnce(&Connection) -> NovaResult<T>) -> NovaResult<T> {
        let conn = self.writer.lock();
        f(&conn)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn open_migrates_and_pools() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("test.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        store
            .write(|c| {
                c.execute("INSERT INTO history (url, host, title, last_visit) VALUES ('https://a.com/', 'a.com', 'A', 1)", [])
                    .map_err(|e| nova_core::NovaError::Storage(e.to_string()))?;
                Ok(())
            })
            .unwrap_or_else(|e| panic!("{e}"));
        let n = store
            .read(|c| {
                c.query_row("SELECT COUNT(*) FROM history", [], |r| r.get::<_, i64>(0))
                    .map_err(|e| nova_core::NovaError::Storage(e.to_string()))
            })
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(n, 1);
    }
}

#[cfg(test)]
mod dbg_migrations_ran {
    use super::*;
    #[test]
    fn migrations_really_ran() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("m.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        let tables: Vec<String> = store
            .read(|c| {
                let mut stmt = c
                    .prepare("SELECT name FROM sqlite_master WHERE type='table'")
                    .map_err(|e| nova_core::NovaError::Storage(e.to_string()))?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(|e| nova_core::NovaError::Storage(e.to_string()))?;
                rows.collect::<Result<Vec<_>, _>>()
                    .map_err(|e| nova_core::NovaError::Storage(e.to_string()))
            })
            .unwrap_or_else(|e| panic!("{e}"));
        println!("LIBTEST TABLES: {tables:?}");
        assert!(tables.iter().any(|t| t == "history"));
    }
}
