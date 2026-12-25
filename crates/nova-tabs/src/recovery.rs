//! Session persistence: snapshot the TabManager to SQLite on every change
//! (debounced by the caller), restore after restart, salvage after crash.
//!
//! Crash detection: a "running" marker file exists for the lifetime of the
//! browser. A clean shutdown removes it; a crash leaves it behind, which is
//! exactly the signal restore needs to offer "restore tabs?".

use crate::manager::{Tab, TabManager, TabState};
use nova_storage::sessions::SessionTab;
use nova_storage::Store;

/// Persist the current tab list as the session snapshot.
pub fn snapshot_tabs(store: &Store, manager: &TabManager) -> Result<(), String> {
    let tabs: Vec<SessionTab> = manager
        .all()
        .into_iter()
        .enumerate()
        .map(|(i, t)| SessionTab {
            id: t.id,
            window_idx: 0,
            position: i as u32,
            url: t.url,
            title: t.title,
            pinned: t.pinned,
            muted: t.muted,
            hibernated: t.state == TabState::Hibernated,
            group_name: t.group.unwrap_or_default(),
        })
        .collect();
    store.session_save(&tabs).map_err(|e| e.to_string())
}

/// Load the persisted session (empty on first run).
pub fn restore_tabs(store: &Store) -> Vec<SessionTab> {
    store.session_load().unwrap_or_default()
}

/// Result of a startup restore decision.
pub struct SessionBackup {
    pub tabs: Vec<SessionTab>,
    /// True when the previous run ended in a crash (marker still present).
    pub crashed: bool,
    /// True when tabs were actually restored (user setting honoured).
    pub restored: bool,
}

/// Decide what to restore at startup. `restore_setting` comes from config
/// (behavior.restore_session).
pub fn salvage_session(store: &Store, restore_setting: bool) -> SessionBackup {
    let crashed = store.session_was_crash();
    let tabs = if restore_setting { restore_tabs(store) } else { Vec::new() };
    let restored = restore_setting && !tabs.is_empty();
    // Start-of-run: mark running again (previous marker state consumed).
    store.session_mark_running();
    SessionBackup { tabs, crashed, restored }
}

/// Rebuild a TabManager from persisted tabs (hibernated tabs restore as
/// hibernated so Nova doesn't reload them all at once).
pub fn manager_from_tabs(tabs: &[SessionTab]) -> TabManager {
    let m = TabManager::new();
    for st in tabs {
        let mut tab = Tab::new_tab(&st.url);
        tab.id = st.id.clone(); // keep ids stable across restarts
        tab.title = st.title.clone();
        tab.pinned = st.pinned;
        tab.muted = st.muted;
        tab.state = if st.hibernated { TabState::Hibernated } else { TabState::Active };
        tab.group = if st.group_name.is_empty() { None } else { Some(st.group_name.clone()) };
        m.restore_push(tab);
    }
    m
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn setup() -> Store {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("sess.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        store
    }

    #[test]
    fn snapshot_restore_roundtrip() {
        let store = setup();
        let m = TabManager::new();
        let t1 = m.create("https://a.com");
        m.set_title(&t1.id, "A");
        m.toggle_pin(&t1.id);
        let t2 = m.create("https://b.com");
        m.hibernate(&t2.id);

        snapshot_tabs(&store, &m).unwrap_or_else(|e| panic!("{e}"));
        let restored = restore_tabs(&store);
        assert_eq!(restored.len(), 2);
        assert!(restored[0].pinned);
        assert_eq!(restored[0].title, "A");
        assert!(restored[1].hibernated);
    }

    #[test]
    fn crash_marker_flow() {
        let store = setup();
        store.session_mark_running();
        // Simulate crash: marker left behind.
        let backup = salvage_session(&store, true);
        assert!(backup.crashed);
        // After salvage the marker is back (this run is now "running").
        assert!(store.session_was_crash());
        store.session_clear_running();
        // Clean shutdown next time.
        let backup = salvage_session(&store, true);
        assert!(!backup.crashed);
        assert!(!backup.restored); // no tabs saved
    }

    #[test]
    fn manager_rebuild_keeps_ids_and_hibernation() {
        let store = setup();
        let m = TabManager::new();
        let t1 = m.create("https://a.com");
        let t2 = m.create("https://b.com");
        m.hibernate(&t2.id);
        snapshot_tabs(&store, &m).unwrap_or_else(|e| panic!("{e}"));

        let tabs = restore_tabs(&store);
        let rebuilt = manager_from_tabs(&tabs);
        let all = rebuilt.all();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].id, t1.id);
        assert_eq!(all[1].id, t2.id);
        assert_eq!(all[1].state, TabState::Hibernated);
        assert_eq!(all[0].url, "https://a.com");
    }

    #[test]
    fn restore_disabled_yields_empty() {
        let store = setup();
        let m = TabManager::new();
        m.create("https://a.com");
        snapshot_tabs(&store, &m).unwrap_or_else(|e| panic!("{e}"));
        let backup = salvage_session(&store, false);
        assert!(backup.tabs.is_empty());
        assert!(!backup.restored);
    }
}
