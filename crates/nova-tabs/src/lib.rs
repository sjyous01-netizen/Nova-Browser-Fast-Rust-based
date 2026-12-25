//! nova-tabs: tab lifecycle, hibernation, crash recovery.
//!
//! Tab STATE lives here (source of truth, mirrored to the UI via events);
//! webview INSTANCES live in nova-ui/Tauri. Splitting them keeps this
//! crate testable without a windowing system.

pub mod manager;
pub mod recovery;

pub use manager::{Tab, TabManager, TabState};
pub use recovery::{restore_tabs, salvage_session, snapshot_tabs, SessionBackup};
