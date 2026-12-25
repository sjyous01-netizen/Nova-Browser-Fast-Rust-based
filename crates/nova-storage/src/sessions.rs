//! Session persistence: snapshot the tab list so a restart — or a crash —
//! restores exactly what the user had. Written on every tab change with a
//! small debounce; `clean_shutdown` flag distinguishes restart-restore from
//! crash-recovery in the UI.

use crate::Store;
use nova_core::NovaResult;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionTab {
    pub id: String,
    pub window_idx: u32,
    pub position: u32,
    pub url: String,
    pub title: String,
    pub pinned: bool,
    pub muted: bool,
    pub hibernated: bool,
    pub group_name: String,
}

impl Store {
    /// Replace the whole session snapshot atomically.
    pub fn session_save(&self, tabs: &[SessionTab]) -> NovaResult<()> {
        self.write(|c| {
            let tx = c.unchecked_transaction().map_err(nova_err)?;
            tx.execute("DELETE FROM session_tabs", []).map_err(nova_err)?;
            for t in tabs {
                tx.execute(
                    "INSERT INTO session_tabs
                     (id, window_idx, position, url, title, pinned, muted, hibernated, group_name, updated)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                    rusqlite::params![
                        t.id, t.window_idx, t.position, t.url, t.title,
                        t.pinned as i64, t.muted as i64, t.hibernated as i64,
                        t.group_name, now()
                    ],
                )
                .map_err(nova_err)?;
            }
            tx.commit().map_err(nova_err)?;
            Ok(())
        })
    }

    pub fn session_load(&self) -> NovaResult<Vec<SessionTab>> {
        self.read(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT id, window_idx, position, url, title, pinned, muted, hibernated, group_name
                     FROM session_tabs ORDER BY window_idx, position",
                )
                .map_err(nova_err)?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(SessionTab {
                        id: r.get(0)?,
                        window_idx: r.get(1)?,
                        position: r.get(2)?,
                        url: r.get(3)?,
                        title: r.get(4)?,
                        pinned: r.get::<_, i64>(5)? != 0,
                        muted: r.get::<_, i64>(6)? != 0,
                        hibernated: r.get::<_, i64>(7)? != 0,
                        group_name: r.get(8)?,
                    })
                })
                .map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    /// A marker file (not a table) records how the last run ended. Crashes
    /// never get to clear it, which is exactly the signal we need.
    pub fn session_mark_running(&self) {
        let marker = self.path().with_extension("running");
        let _ = std::fs::write(&marker, b"1");
    }

    pub fn session_clear_running(&self) {
        let marker = self.path().with_extension("running");
        let _ = std::fs::remove_file(&marker);
    }

    pub fn session_was_crash(&self) -> bool {
        let marker = self.path().with_extension("running");
        marker.exists()
    }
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
        let store = Store::open(&dir.path().join("s.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        store
    }

    #[test]
    fn save_load_roundtrip_and_crash_marker() {
        let s = store();
        let tabs = vec![
            SessionTab {
                id: "t1".into(),
                window_idx: 0,
                position: 0,
                url: "https://a.com".into(),
                title: "A".into(),
                pinned: true,
                muted: false,
                hibernated: false,
                group_name: "Work".into(),
            },
            SessionTab {
                id: "t2".into(),
                window_idx: 0,
                position: 1,
                url: "https://b.com".into(),
                title: "B".into(),
                pinned: false,
                muted: true,
                hibernated: true,
                group_name: String::new(),
            },
        ];
        s.session_save(&tabs).unwrap_or_else(|e| panic!("{e}"));
        let back = s.session_load().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(back.len(), 2);
        assert!(back[0].pinned);
        assert!(back[1].muted && back[1].hibernated);
        assert_eq!(back[0].group_name, "Work");

        s.session_mark_running();
        assert!(s.session_was_crash());
        s.session_clear_running();
        assert!(!s.session_was_crash());
    }
}
