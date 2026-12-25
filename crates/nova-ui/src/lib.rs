//! nova-ui: Tauri v2 command layer and application state.
//!
//! This crate is the bridge between the webview frontend (ui/) and the
//! engine crates. It owns AppState — one instance of every engine — and
//! exposes the #[tauri::command] functions grouped by domain:
//!
//!   - tabs      : lifecycle, pin/mute, hibernate, session restore
//!   - navigation: shield pre-check, navigate, history
//!   - omnibox   : suggestions, engines
//!   - bookmarks : folders, tags, read-later
//!   - downloads : start/pause/resume/cancel + L5 guard
//!   - vault     : unlock/lock, save/reveal, reuse scan, export
//!   - shield    : threat log, summary, report, mode switching
//!   - discover  : feed grid, trending, geo, sources, OPML
//!   - settings  : config get/set with hot reload
//!   - scripts   : userscripts enable/disable/add
//!
//! Commands never block the UI thread: everything async runs on tokio,
//! everything sync-and-fast (tab model, L1 lookups) runs inline.

pub mod app;
pub mod commands;
pub mod events;
pub mod navigation;
pub mod scheduler;

pub use app::AppState;
