//! Navigation pipeline: shield pre-check → webview load → history.
//!
//! The shield check is async with a bounded budget so a slow reputation
//! service can never stall a navigation: Balanced mode degrades to local
//! layers after 800ms, Strict mode waits up to 2s (security first).

use crate::app::AppState;
use nova_core::url_util::UrlInfo;
use nova_shield::verdict::Action;
use tauri::AppHandle;
use tauri::Emitter;

/// Result of a pre-navigation shield check, sent to the frontend.
#[derive(serde::Serialize, Clone)]
pub struct NavCheck {
    pub allowed: bool,
    pub verdict: nova_shield::verdict::Verdict,
    /// For blocked navigations: whether the user may bypass (Strict mode
    /// makes phishing blocks final).
    pub bypassable: bool,
}

/// Internal-page prefixes the shield must never block or log.
pub fn is_internal(url: &str) -> bool {
    url.starts_with("nova://") || url.starts_with("about:") || url.is_empty()
}

/// Full pre-navigation check. Called by the `navigate` command BEFORE the
/// webview is told to load anything.
pub async fn pre_check(state: &AppState, url: &str) -> NavCheck {
    pre_check_inner(&state.shield, &state.config, url).await
}

/// Same pipeline over the lightweight ref used inside async commands.
pub async fn pre_check_ref(st: &crate::app::AppStateRef, url: &str) -> NavCheck {
    pre_check_inner(&st.shield, &st.config, url).await
}

async fn pre_check_inner(
    shield: &nova_shield::Shield,
    config: &nova_core::config::ConfigHandle,
    url: &str,
) -> NavCheck {
    if is_internal(url) {
        return NavCheck {
            allowed: true,
            verdict: nova_shield::verdict::Verdict::allow(url, ""),
            bypassable: false,
        };
    }

    // Shield pipeline (L1 lists → L3 heuristics → L2 reputation → age).
    let verdict = shield.check_navigation(url).await;

    let mode = config.get().shield.mode;
    let bypassable = match (verdict.action, mode) {
        // Phishing/malware blocks in Strict mode are final. In Balanced
        // mode the user may proceed after seeing the interstitial.
        (Action::Block, nova_core::config::ShieldMode::Strict) => false,
        (Action::Block, nova_core::config::ShieldMode::Balanced) => true,
        (Action::Warn, _) => true,
        (Action::Allow, _) => false,
    };

    NavCheck { allowed: verdict.action == Action::Allow, verdict, bypassable }
}

/// Record an allowed visit in history (fire-and-forget; history must
/// never gate navigation).
pub fn record_visit(state: &AppState, url: &str, title: &str, verdict: &str) {
    if is_internal(url) {
        return;
    }
    let host = UrlInfo::parse(url).map(|i| i.host).unwrap_or_default();
    let store = state.store.clone();
    let url = url.to_string();
    let title = title.to_string();
    let verdict = verdict.to_string();
    tokio::spawn(async move {
        let _ = store.history_add(&url, &host, &title, &verdict);
    });
}

/// Push a tab-state event to the frontend. Every mutation flows through
/// events so the UI stays a pure function of the event stream.
pub fn emit_tab_event(app: &AppHandle, event: &str, payload: serde_json::Value) {
    let _ = app.emit(event, payload);
}
