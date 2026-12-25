//! Tab model + manager: creation, ordering, pin/mute, groups, hibernation.
//! All operations are synchronous, in-memory, and O(log n)-ish — the UI
//! applies them immediately and the session persister snapshots on change.

use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum TabState {
    /// Webview exists and is interactive.
    Active,
    /// Webview destroyed to save memory; URL kept. Restored on activation
    /// (lazy reload). This is how "suspended tab < 10MB" is achieved — the
    /// content process is gone, only this struct remains.
    Hibernated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tab {
    pub id: String,
    /// Position among non-pinned tabs (pinned tabs always sort first).
    pub index: usize,
    pub url: String,
    pub title: String,
    pub pinned: bool,
    pub muted: bool,
    pub loading: bool,
    pub state: TabState,
    /// Optional named + colored group.
    pub group: Option<String>,
    pub group_color: Option<String>,
    /// Last known favicon URL (for hibernated tab restoration).
    pub favicon_url: Option<String>,
}

impl Tab {
    pub fn new_tab(url: &str) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            index: 0,
            url: url.to_string(),
            title: String::new(),
            pinned: false,
            muted: false,
            loading: false,
            state: TabState::Active,
            group: None,
            group_color: None,
            favicon_url: None,
        }
    }
}

/// Thread-safe tab collection. One window's worth of tabs today; the
/// window_idx column in session storage keeps multi-window open.
pub struct TabManager {
    tabs: RwLock<Vec<Tab>>,
    active: RwLock<Option<String>>,
    /// Tabs exempt from auto-hibernation (user said "keep this loaded").
    pinned_awake: RwLock<HashMap<String, bool>>,
}

impl Default for TabManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TabManager {
    pub fn new() -> Self {
        Self {
            tabs: RwLock::new(Vec::new()),
            active: RwLock::new(None),
            pinned_awake: RwLock::new(HashMap::new()),
        }
    }

    pub fn create(&self, url: &str) -> Tab {
        let tab = Tab::new_tab(url);
        let mut tabs = self.tabs.write();
        // New tabs append at the end of the unpinned section (after any
        // pinned tabs, which always sit at the front).
        let insert_at = tabs.len();
        let tab = self.insert_at(tab, insert_at, &mut tabs);
        drop(tabs);
        *self.active.write() = Some(tab.id.clone());
        tab
    }

    fn insert_at(&self, mut tab: Tab, idx: usize, tabs: &mut Vec<Tab>) -> Tab {
        tab.index = idx;
        tabs.insert(idx.min(tabs.len()), tab.clone());
        self.reindex(tabs);
        tab
    }

    fn reindex(&self, tabs: &mut [Tab]) {
        for (i, t) in tabs.iter_mut().enumerate() {
            t.index = i;
        }
    }

    pub fn close(&self, id: &str) -> Option<Tab> {
        let mut tabs = self.tabs.write();
        let pos = tabs.iter().position(|t| t.id == id)?;
        let closed = tabs.remove(pos);
        self.reindex(&mut tabs);
        drop(tabs);
        self.pinned_awake.write().remove(id);
        // Activate a neighbour when we closed the active tab.
        if *self.active.read() == Some(id.to_string()) {
            let tabs = self.tabs.read();
            let next = tabs
                .get(pos.min(tabs.len().saturating_sub(1)))
                .or_else(|| tabs.last())
                .map(|t| t.id.clone());
            *self.active.write() = next;
        }
        Some(closed)
    }

    pub fn get(&self, id: &str) -> Option<Tab> {
        self.tabs.read().iter().find(|t| t.id == id).cloned()
    }

    pub fn all(&self) -> Vec<Tab> {
        self.tabs.read().clone()
    }

    pub fn active(&self) -> Option<Tab> {
        let id = self.active.read().clone();
        id.and_then(|id| self.get(&id))
    }

    pub fn activate(&self, id: &str) -> Option<Tab> {
        let tab = self.get(id)?;
        *self.active.write() = Some(id.to_string());
        // Activating a hibernated tab wakes it (the UI reloads its URL).
        let mut tabs = self.tabs.write();
        if let Some(t) = tabs.iter_mut().find(|t| t.id == id) {
            if t.state == TabState::Hibernated {
                t.state = TabState::Active;
            }
        }
        Some(tab)
    }

    pub fn update_url(&self, id: &str, url: &str, title: &str) {
        let mut tabs = self.tabs.write();
        if let Some(t) = tabs.iter_mut().find(|t| t.id == id) {
            t.url = url.to_string();
            if !title.is_empty() {
                t.title = title.to_string();
            }
            t.loading = false;
        }
    }

    pub fn set_loading(&self, id: &str, loading: bool) {
        let mut tabs = self.tabs.write();
        if let Some(t) = tabs.iter_mut().find(|t| t.id == id) {
            t.loading = loading;
        }
    }

    pub fn set_title(&self, id: &str, title: &str) {
        let mut tabs = self.tabs.write();
        if let Some(t) = tabs.iter_mut().find(|t| t.id == id) {
            t.title = title.to_string();
        }
    }

    pub fn toggle_pin(&self, id: &str) -> Option<bool> {
        let mut tabs = self.tabs.write();
        let t = tabs.iter_mut().find(|t| t.id == id)?;
        t.pinned = !t.pinned;
        let now_pinned = t.pinned;
        // Stable sort keeps relative order inside each section; pinned
        // tabs float to the front (standard browser behaviour).
        tabs.sort_by_key(|t| !t.pinned);
        self.reindex(&mut tabs);
        Some(now_pinned)
    }

    pub fn toggle_mute(&self, id: &str) -> Option<bool> {
        let mut tabs = self.tabs.write();
        let t = tabs.iter_mut().find(|t| t.id == id)?;
        t.muted = !t.muted;
        Some(t.muted)
    }

    /// Duplicate a tab: same URL right next to the original.
    pub fn duplicate(&self, id: &str) -> Option<Tab> {
        let src = self.get(id)?;
        let mut dup = Tab::new_tab(&src.url);
        dup.title = src.title.clone();
        dup.pinned = src.pinned;
        dup.muted = src.muted;
        let mut tabs = self.tabs.write();
        let pos = tabs.iter().position(|t| t.id == id)?;
        let cap = tabs.len();
        let at = (pos + 1).min(cap);
        dup.index = at;
        tabs.insert(at, dup.clone());
        self.reindex(&mut tabs);
        drop(tabs);
        *self.active.write() = Some(dup.id.clone());
        Some(dup)
    }

    /// Drag-reorder: move `id` to `to_index` (UI indices are absolute).
    pub fn move_tab(&self, id: &str, to_index: usize) -> Option<()> {
        let mut tabs = self.tabs.write();
        let from = tabs.iter().position(|t| t.id == id)?;
        if to_index >= tabs.len() {
            return None;
        }
        let tab = tabs.remove(from);
        let cap = tabs.len();
        tabs.insert(to_index.min(cap), tab);
        // Dragging a pinned tab into unpinned territory (or vice versa)
        // would break the pinned-first invariant; re-enforce it.
        tabs.sort_by_key(|t| !t.pinned);
        self.reindex(&mut tabs);
        Some(())
    }

    pub fn set_group(&self, id: &str, group: Option<String>, color: Option<String>) {
        let mut tabs = self.tabs.write();
        if let Some(t) = tabs.iter_mut().find(|t| t.id == id) {
            t.group = group;
            t.group_color = color;
        }
    }

    /// Hibernate one tab (drop its webview, keep state).
    pub fn hibernate(&self, id: &str) -> Option<Tab> {
        let mut tabs = self.tabs.write();
        let t = tabs.iter_mut().find(|t| t.id == id)?;
        if t.state == TabState::Hibernated {
            return Some(t.clone());
        }
        t.state = TabState::Hibernated;
        Some(t.clone())
    }

    /// Auto-hibernate tabs inactive for the given duration. Returns ids
    /// that were hibernated now. `active_id` and pinned/awake tabs are
    /// exempt; `last_active` maps tab id → unix ts of last activity.
    pub fn hibernate_inactive(
        &self,
        last_active: &HashMap<String, i64>,
        max_idle_secs: i64,
    ) -> Vec<String> {
        let now = chrono::Utc::now().timestamp();
        let active_id = self.active.read().clone();
        let awake = self.pinned_awake.read().clone();
        let mut hibernated = Vec::new();
        let mut tabs = self.tabs.write();
        for t in tabs.iter_mut() {
            if t.state != TabState::Active
                || Some(&t.id) == active_id.as_ref()
                || t.pinned
                || awake.get(&t.id).copied().unwrap_or(false)
            {
                continue;
            }
            let idle = now - last_active.get(&t.id).copied().unwrap_or(now);
            if idle >= max_idle_secs {
                t.state = TabState::Hibernated;
                hibernated.push(t.id.clone());
            }
        }
        hibernated
    }

    /// Estimated memory freed by hibernation. A torn-down webview process
    /// releases its full heap; the remaining tab struct is a few hundred
    /// bytes. (The <10MB budget refers to the per-tab overhead after
    /// hibernation: this struct + session row.)
    pub fn hibernated_count(&self) -> usize {
        self.tabs.read().iter().filter(|t| t.state == TabState::Hibernated).count()
    }

    pub fn keep_awake(&self, id: &str, keep: bool) {
        self.pinned_awake.write().insert(id.to_string(), keep);
    }

    /// Append a fully-formed tab preserving its id/state/position. Used
    /// only by session restore — normal creation goes through `create`.
    pub fn restore_push(&self, mut tab: Tab) {
        let mut tabs = self.tabs.write();
        tabs.push(tab.clone());
        tab.index = tabs.len() - 1;
        self.reindex(&mut tabs);
        // First restored tab becomes active.
        if self.active.read().is_none() {
            *self.active.write() = Some(tab.id);
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn create_close_activate_neighbour() {
        let m = TabManager::new();
        let t1 = m.create("https://a.com");
        let t2 = m.create("https://b.com");
        let t3 = m.create("https://c.com");
        assert_eq!(m.all().len(), 3);
        assert_eq!(m.active().map(|t| t.id), Some(t3.id.clone()));

        m.activate(&t1.id);
        m.close(&t1.id);
        // Neighbour of closed active tab becomes active.
        assert_eq!(m.active().map(|t| t.id), Some(t2.id));
    }

    #[test]
    fn pin_sorts_first() {
        let m = TabManager::new();
        // t1/t2 exist only to occupy earlier positions in the strip.
        let _t1 = m.create("https://a.com");
        let _t2 = m.create("https://b.com");
        let t3 = m.create("https://c.com");
        m.toggle_pin(&t3.id);
        let tabs = m.all();
        assert_eq!(tabs[0].id, t3.id);
        assert!(tabs[0].pinned);

        m.toggle_pin(&t3.id);
        let tabs = m.all();
        // Unpin keeps the tab where it was (stable sort, Chrome parity);
        // it just loses its pinned float-to-front privilege on the NEXT
        // pin/reorder operation.
        assert!(!tabs[0].pinned);
        assert_eq!(tabs[0].id, t3.id);
    }

    #[test]
    fn duplicate_copies_url_next_to_source() {
        let m = TabManager::new();
        let t1 = m.create("https://a.com");
        let _t2 = m.create("https://b.com");
        let dup = m.duplicate(&t1.id).unwrap_or_else(|| panic!("dup"));
        assert_eq!(dup.url, "https://a.com");
        let tabs = m.all();
        assert_eq!(tabs.len(), 3);
        assert_eq!(tabs[1].id, dup.id);
        assert_eq!(m.active().map(|t| t.id), Some(dup.id));
    }

    #[test]
    fn move_reorders() {
        let m = TabManager::new();
        let t1 = m.create("https://a.com");
        let t2 = m.create("https://b.com");
        let t3 = m.create("https://c.com");
        m.move_tab(&t3.id, 0);
        let tabs = m.all();
        assert_eq!(tabs[0].id, t3.id);
        assert_eq!(tabs[1].id, t1.id);
        assert_eq!(tabs[2].id, t2.id);
    }

    #[test]
    fn hibernate_and_wake() {
        let m = TabManager::new();
        let t1 = m.create("https://a.com");
        let t2 = m.create("https://b.com");
        m.activate(&t1.id);
        m.hibernate(&t2.id);
        assert_eq!(m.hibernated_count(), 1);
        assert_eq!(m.get(&t2.id).map(|t| t.state), Some(TabState::Hibernated));

        // Activating wakes the tab.
        m.activate(&t2.id);
        assert_eq!(m.get(&t2.id).map(|t| t.state), Some(TabState::Active));
    }

    #[test]
    fn auto_hibernate_respects_active_and_pinned() {
        let m = TabManager::new();
        let t1 = m.create("https://a.com"); // active
        let t2 = m.create("https://b.com");
        let t3 = m.create("https://c.com");
        m.toggle_pin(&t3.id);
        m.activate(&t1.id);

        let mut last_active = std::collections::HashMap::new();
        let old = chrono::Utc::now().timestamp() - 10_000;
        last_active.insert(t1.id.clone(), old);
        last_active.insert(t2.id.clone(), old);
        last_active.insert(t3.id.clone(), old);

        let hibernated = m.hibernate_inactive(&last_active, 600);
        // Active t1 and pinned t3 stay awake; only t2 hibernates.
        assert_eq!(hibernated, vec![t2.id]);
        assert_eq!(m.hibernated_count(), 1);
    }

    #[test]
    fn groups_persist_on_tab() {
        let m = TabManager::new();
        let t1 = m.create("https://a.com");
        m.set_group(&t1.id, Some("Work".into()), Some("#0af".into()));
        let t = m.get(&t1.id).unwrap_or_else(|| panic!("tab"));
        assert_eq!(t.group.as_deref(), Some("Work"));
        assert_eq!(t.group_color.as_deref(), Some("#0af"));
    }
}
