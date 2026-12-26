//! All #[tauri::command] handlers. Grouped by domain, registered in
//! nova/src/main.rs via generate_handler!.
//!
//! `serde_json::json!` calls unwrap internally on values that are
//! Serialize by construction; the crate-wide unwrap ban (clippy.toml)
//! is relaxed for this module because every use is compile-time safe.
//!
//! Error model: commands return Result<T, String> — the frontend shows
//! the string in a toast. Engine errors are user-comprehensible already
//! (thiserror Display), no internal details leak.

#![allow(clippy::disallowed_methods)]

// main.rs registers the state as `Arc<AppState>`, and Tauri looks state up by
// exact type, so every command must ask for that same type.
type AppState = std::sync::Arc<crate::app::AppState>;
use crate::events;
use crate::navigation;
use tauri::AppHandle;
use tauri::Emitter;
use tauri::State;

// ---------------------------------------------------------------------------
// Tabs
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn tab_new(state: State<'_, AppState>, url: Option<String>) -> serde_json::Value {
    let tab = state.tabs.create(&url.unwrap_or_else(|| "nova://newtab".into()));
    serde_json::json!({ "created": tab, "tabs": state.tabs.all() })
}

#[tauri::command]
pub fn tab_close(state: State<'_, AppState>, id: String) -> bool {
    state.tabs.close(&id).is_some()
}

#[tauri::command]
pub fn tab_activate(state: State<'_, AppState>, id: String) -> Option<serde_json::Value> {
    crate::scheduler::note_tab_activity(&id);
    state
        .tabs
        .activate(&id)
        .map(|t| serde_json::json!({ "activated": t.id, "tabs": state.tabs.all() }))
}

#[tauri::command]
pub fn tabs_all(state: State<'_, AppState>) -> Vec<nova_tabs::manager::Tab> {
    state.tabs.all()
}

#[tauri::command]
pub fn tab_update(state: State<'_, AppState>, id: String, url: String, title: String) {
    state.tabs.update_url(&id, &url, &title);
}

#[tauri::command]
pub fn tab_toggle_pin(state: State<'_, AppState>, id: String) -> Option<bool> {
    state.tabs.toggle_pin(&id)
}

#[tauri::command]
pub fn tab_toggle_mute(state: State<'_, AppState>, id: String) -> Option<bool> {
    state.tabs.toggle_mute(&id)
}

#[tauri::command]
pub fn tab_duplicate(state: State<'_, AppState>, id: String) -> Option<serde_json::Value> {
    state
        .tabs
        .duplicate(&id)
        .map(|t| serde_json::json!({ "duplicated": t.id, "tabs": state.tabs.all() }))
}

#[tauri::command]
pub fn tab_move(state: State<'_, AppState>, id: String, to_index: usize) -> bool {
    state.tabs.move_tab(&id, to_index).is_some()
}

#[tauri::command]
pub fn tab_set_group(
    state: State<'_, AppState>,
    id: String,
    group: Option<String>,
    color: Option<String>,
) {
    state.tabs.set_group(&id, group, color);
}

#[tauri::command]
pub fn tab_hibernate(state: State<'_, AppState>, id: String) -> bool {
    state.tabs.hibernate(&id).is_some()
}

#[tauri::command]
pub fn tab_keep_awake(state: State<'_, AppState>, id: String, keep: bool) {
    state.tabs.keep_awake(&id, keep);
}

/// Restore last session (used by Ctrl+Shift+T and startup).
#[tauri::command]
pub fn session_restore(state: State<'_, AppState>) -> serde_json::Value {
    let tabs = nova_tabs::recovery::restore_tabs(&state.store);
    serde_json::json!({ "tabs": tabs })
}

// ---------------------------------------------------------------------------
// Navigation (shield-gated)
// ---------------------------------------------------------------------------

/// Pre-navigation shield check. The frontend calls this BEFORE loading a
/// URL in a webview; on `allowed == false` it must show the interstitial
/// and must NOT load the page.
#[tauri::command]
pub async fn nav_check(
    state: State<'_, AppState>,
    url: String,
) -> Result<navigation::NavCheck, String> {
    let st = state.inner().clone_shared();
    Ok(navigation::pre_check_ref(&st, &url).await)
}

/// Record a completed navigation (title may arrive later via tab_update).
#[tauri::command]
pub fn nav_visited(state: State<'_, AppState>, url: String, title: String, verdict: String) {
    navigation::record_visit(state.inner(), &url, &title, &verdict);
}

/// The user chose "proceed anyway" on a warn/balanced block. Logs the
/// bypass (threat_log action = 'bypassed') so the weekly summary shows it.
#[tauri::command]
pub fn nav_bypass_accepted(state: State<'_, AppState>, url: String, reason: String) {
    use nova_storage::threat_log::ThreatLogEntry;
    let host = nova_core::url_util::UrlInfo::parse(&url).map(|i| i.host).unwrap_or_default();
    let entry = ThreatLogEntry {
        id: 0,
        timestamp: chrono::Utc::now().timestamp(),
        url,
        host,
        layer: "user".into(),
        action: "bypassed".into(),
        reason,
        confidence: 1.0,
    };
    let _ = state.store.threat_log_insert(&entry);
}

// ---------------------------------------------------------------------------
// Omnibox
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn omnibox_suggest(
    state: State<'_, AppState>,
    input: String,
    limit: Option<u32>,
) -> Vec<nova_omnibox::suggest::Suggestion> {
    let cfg = state.config.get();
    nova_omnibox::suggest::suggest(&state.store, &cfg, &input, limit.unwrap_or(8))
}

#[tauri::command]
pub async fn omnibox_engine_suggest(
    state: State<'_, AppState>,
    input: String,
) -> Result<Vec<String>, String> {
    let cfg = state.config.get();
    let engine = nova_omnibox::engines::SearchEngineRegistry::from_config(&cfg)
        .default_engine()
        .cloned()
        .ok_or("no default search engine")?;
    // Engine suggest endpoints are fetched through the same privacy
    // client the whole browser uses (proxy/DoH aware).
    let client = nova_network::client::build_client(&cfg.network);
    Ok(nova_omnibox::suggest::fetch_engine_suggestions(&client, &engine, &input).await)
}

/// Classify omnibox input and produce the final navigation target.
#[tauri::command]
pub fn omnibox_resolve(state: State<'_, AppState>, input: String) -> serde_json::Value {
    use nova_omnibox::classify::{classify, InputType};
    let cfg = state.config.get();
    let registry = nova_omnibox::engines::SearchEngineRegistry::from_config(&cfg);
    match classify(&input) {
        InputType::Url(normalized) => serde_json::json!({ "kind": "url", "target": normalized }),
        InputType::Internal(page) => {
            serde_json::json!({ "kind": "internal", "target": page })
        }
        InputType::Search(q) => {
            let target = registry
                .default_engine()
                .map(|e| nova_omnibox::engines::render_search_url(e, &q))
                .unwrap_or_else(|| format!("https://duckduckgo.com/?q={}", urlencode(&q)));
            serde_json::json!({ "kind": "search", "target": target })
        }
        InputType::Empty => serde_json::json!({ "kind": "none", "target": "" }),
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// History
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn history_recent(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> Result<Vec<nova_storage::history::HistoryEntry>, String> {
    state.store.history_recent(limit.unwrap_or(50)).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn history_search(
    state: State<'_, AppState>,
    query: String,
    limit: Option<u32>,
) -> Result<Vec<nova_storage::history::HistoryEntry>, String> {
    state.store.history_search(&query, limit.unwrap_or(50)).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn history_clear(state: State<'_, AppState>) -> Result<(), String> {
    state.store.history_clear().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn history_delete(state: State<'_, AppState>, id: i64) -> Result<(), String> {
    state.store.history_delete(id).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Bookmarks
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn bookmarks_all(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let folders = state.store.bookmark_folders().map_err(|e| e.to_string())?;
    let bookmarks = state.store.bookmarks_all().map_err(|e| e.to_string())?;
    Ok(serde_json::json!({ "folders": folders, "bookmarks": bookmarks }))
}

#[tauri::command]
pub fn bookmark_add(
    state: State<'_, AppState>,
    url: String,
    title: String,
    folder: Option<String>,
    tags: Option<Vec<String>>,
) -> Result<i64, String> {
    let folder_id = match folder {
        Some(name) => {
            Some(state.store.bookmark_folder_ensure(&name, None).map_err(|e| e.to_string())?)
        }
        None => None,
    };
    state
        .store
        .bookmark_add(&url, &title, folder_id, &tags.unwrap_or_default())
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn bookmark_remove(state: State<'_, AppState>, id: i64) -> Result<(), String> {
    state.store.bookmark_remove(id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn bookmarks_search(
    state: State<'_, AppState>,
    q: String,
) -> Result<Vec<nova_storage::bookmarks::Bookmark>, String> {
    state.store.bookmarks_search(&q).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn bookmark_is_bookmarked(state: State<'_, AppState>, url: String) -> Result<bool, String> {
    Ok(state.store.bookmark_by_url(&url).map_err(|e| e.to_string())?.is_some())
}

// ---------------------------------------------------------------------------
// Read later (Discover integration)
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn read_later_save(
    state: State<'_, AppState>,
    url: String,
    title: String,
) -> Result<i64, String> {
    state.store.read_later_save(&url, &title).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn read_later_list(
    state: State<'_, AppState>,
) -> Result<Vec<nova_storage::bookmarks::Bookmark>, String> {
    state.store.read_later_list().map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Downloads (L5-guarded)
// ---------------------------------------------------------------------------

/// Start a download. The L5 guard runs first: double extensions and macro
/// documents are quarantined before any bytes hit the disk.
#[tauri::command]
pub async fn download_start(
    app: AppHandle,
    state: State<'_, AppState>,
    url: String,
    filename: String,
) -> Result<String, String> {
    let st = state.inner().clone_shared();

    // L5 pre-inspection (double extension, macro doc) — pure filename
    // analysis, no network.
    let safe_name = nova_network::downloader::sanitize_filename(&filename);
    // L5 pre-inspection: double extensions / macro documents quarantine
    // before any byte hits the disk.
    let (decision, signals) = nova_shield::download_guard::inspect(
        &safe_name,
        &url,
        nova_core::url_util::UrlInfo::parse(&url)
            .map(|i| state.store.threat_host_is_flagged(&i.host).unwrap_or(false))
            .unwrap_or(false),
    );
    if let nova_shield::download_guard::DownloadDecision::Quarantine(_q) = decision {
        let why = signals
            .first()
            .map(|s| s.evidence.clone())
            .unwrap_or_else(|| "blocked file type".into());
        return Err(format!("QUARANTINE: {why}"));
    }

    let id = st.downloads.start(&url, &safe_name, 0).await.map_err(|e| e.to_string())?;

    // Progress pump: forward ticks until the transfer finishes.
    let dl = st.downloads.clone();
    let app = app.clone();
    let id_clone = id.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            if let Some((s, received, total)) = dl.status(&id_clone) {
                let _ = app.emit(
                    events::DOWNLOAD_PROGRESS,
                    serde_json::json!({
                        "id": id_clone, "received": received,
                        "total": total, "state": format!("{s:?}").to_lowercase(),
                    }),
                );
                let running = matches!(
                    s,
                    nova_network::downloader::DownloadState::Running
                        | nova_network::downloader::DownloadState::Paused
                );
                if !running {
                    let _ = app.emit(
                        events::DOWNLOAD_DONE,
                        serde_json::json!({ "id": id_clone, "state": format!("{s:?}").to_lowercase() }),
                    );
                    break;
                }
            } else {
                break;
            }
        }
    });
    Ok(id)
}

#[tauri::command]
pub fn download_pause(state: State<'_, AppState>, id: String) -> bool {
    state.downloads.pause(&id)
}

#[tauri::command]
pub fn download_resume(state: State<'_, AppState>, id: String) -> bool {
    state.downloads.resume(&id)
}

#[tauri::command]
pub fn download_cancel(state: State<'_, AppState>, id: String) -> bool {
    state.downloads.cancel(&id)
}

#[tauri::command]
pub fn downloads_list(state: State<'_, AppState>) -> Vec<nova_storage::downloads::DownloadRecord> {
    state.downloads.list()
}

// ---------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn vault_status(state: State<'_, AppState>) -> serde_json::Value {
    serde_json::json!({
        "status": format!("{:?}", state.vault.status()),
        "backend": format!("{:?}", state.vault.backend()),
    })
}

#[tauri::command]
pub fn vault_unlock(state: State<'_, AppState>) -> Result<(), String> {
    state.vault.unlock().map_err(|e| e.to_string()).map(|_| ())
}

#[tauri::command]
pub fn vault_lock(state: State<'_, AppState>) {
    state.vault.lock();
}

#[tauri::command]
pub fn vault_save(
    state: State<'_, AppState>,
    domain: String,
    username: String,
    password: String,
) -> Result<nova_vault::vault::VaultEntry, String> {
    state.vault.save(&domain, &username, &password).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn vault_entries(
    state: State<'_, AppState>,
    domain: Option<String>,
) -> Result<Vec<nova_vault::vault::VaultEntry>, String> {
    match domain {
        Some(d) => state.vault.entries_for_domain(&d).map_err(|e| e.to_string()),
        None => state.vault.entries_all().map_err(|e| e.to_string()),
    }
}

#[tauri::command]
pub fn vault_reveal(state: State<'_, AppState>, id: String) -> Result<String, String> {
    state.vault.reveal(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn vault_delete(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state.vault.delete(&id).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn vault_reuse_scan(state: State<'_, AppState>) -> Result<Vec<Vec<String>>, String> {
    state.vault.find_reused_passwords().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn vault_export(state: State<'_, AppState>, passphrase: String) -> Result<String, String> {
    state.vault.export(&passphrase).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn vault_import(
    state: State<'_, AppState>,
    passphrase: String,
    json: String,
) -> Result<usize, String> {
    state.vault.import(&passphrase, &json).map_err(|e| e.to_string())
}

/// Password-strength meter (0-4) for the save dialog.
#[tauri::command]
pub fn vault_strength(password: String) -> u8 {
    nova_vault::strength::score(&password)
}

// ---------------------------------------------------------------------------
// Shield (monitor, reporting, mode)
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn threat_recent(
    state: State<'_, AppState>,
    limit: Option<u32>,
) -> Result<Vec<nova_storage::threat_log::ThreatLogEntry>, String> {
    state.store.threat_log_recent(limit.unwrap_or(100)).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn threat_summary(
    state: State<'_, AppState>,
    days: Option<u32>,
) -> Result<nova_storage::threat_log::ThreatSummary, String> {
    state.store.threat_summary(days.unwrap_or(7)).map_err(|e| e.to_string())
}

/// One-click report of a phishing page to public channels.
#[tauri::command]
pub async fn threat_report(
    state: State<'_, AppState>,
    url: String,
    host: String,
) -> Result<serde_json::Value, String> {
    let key = state.config.get().api_keys.phishtank.clone();
    let st = state.inner().clone_shared();
    let reporter = nova_shield::report::Reporter::new(st.store, key);
    let results = reporter.report(&url, &host).await;
    Ok(serde_json::json!({ "results": results }))
}

/// L4 content report from the injected script. Called by the JS bridge
/// (window.__nova.contentReport → invoke).
#[tauri::command]
pub async fn shield_content_report(
    app: AppHandle,
    state: State<'_, AppState>,
    report_json: String,
    page_url: String,
) -> Result<Option<nova_shield::verdict::Verdict>, String> {
    let Some(report) = nova_shield::content::ContentReport::parse(&report_json) else {
        return Ok(None); // untrusted input, drop silently
    };
    // Password-typed events go to the vault phishing correlation instead.
    if let nova_shield::content::ContentReport::PasswordTyped { page_origin, host } = &report {
        let st = state.inner().clone_shared();
        let guard = nova_vault::phishing_guard::PhishingGuard::new(st.store);
        if let Some(warning) = guard.on_password_typed(page_origin, None) {
            let _ = app.emit(
                events::VAULT_MISMATCH_WARNING,
                serde_json::json!({
                    "page_origin": page_origin, "host": host, "warning": warning,
                }),
            );
        }
        return Ok(None);
    }
    let st = state.inner().clone_shared();
    let verdict = st.shield.check_content_report(report, &page_url).await;
    if let Some(v) = &verdict {
        let _ = app.emit(events::SHIELD_CONTENT, v);
    }
    Ok(verdict)
}

/// The farbling (anti-fingerprint) script for a given origin. Injected by
/// the frontend on every page load via evaluateJavaScript.
#[tauri::command]
pub fn fingerprint_script(state: State<'_, AppState>, origin: String) -> String {
    let cfg = state.config.get();
    let policy = nova_fingerprint::policy::FingerprintPolicy::from_config(&cfg.fingerprint);
    // options_for returns None for relaxed origins or when farbling is
    // globally off — in both cases the page gets a clean no-op.
    match policy.options_for(&origin) {
        Some(opts) => nova_fingerprint::farbling::farble_script(&state.session_salt, &origin, opts),
        None => String::new(),
    }
}

// ---------------------------------------------------------------------------
// Discover (new-tab feed)
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn discover_items(
    state: State<'_, AppState>,
    category: Option<String>,
    limit: Option<u32>,
) -> Result<Vec<nova_storage::feed::FeedItem>, String> {
    let cat = category.unwrap_or_else(|| "top".into());
    state.store.feed_items_for_category(&cat, limit.unwrap_or(60)).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn discover_search(
    state: State<'_, AppState>,
    q: String,
) -> Result<Vec<nova_storage::feed::FeedItem>, String> {
    state.store.feed_items_search(&q, 40).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn discover_trending(state: State<'_, AppState>) -> Vec<nova_discover::trending::TrendingItem> {
    let now = chrono::Utc::now().timestamp();
    nova_discover::trending::compute_trending(&state.store, now, 10)
}

#[tauri::command]
pub fn discover_item_read(state: State<'_, AppState>, id: i64, read: bool) -> Result<(), String> {
    state.store.feed_item_set_read(id, read).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn discover_item_read_later(
    state: State<'_, AppState>,
    id: i64,
    rl: bool,
) -> Result<(), String> {
    state.store.feed_item_set_read_later(id, rl).map_err(|e| e.to_string())
}

/// Refresh feeds now (pull-to-refresh on the new-tab grid).
#[tauri::command]
pub async fn discover_refresh(state: State<'_, AppState>) -> Result<usize, String> {
    let st = state.inner().clone_shared();
    let agg = st.aggregator();
    let (_sources, items) = agg.refresh_all().await;
    Ok(items)
}

/// User's feed sources (registry + custom), for the manage-sources UI.
#[tauri::command]
pub fn discover_sources(_state: State<'_, AppState>) -> serde_json::Value {
    let countries = nova_discover::registry::registry_countries();
    serde_json::json!({ "countries": countries })
}

/// OPML export of the current country's registry + custom sources.
#[tauri::command]
pub fn discover_opml(_state: State<'_, AppState>, country: String) -> String {
    nova_discover::registry::export_opml(&country)
}

/// Geo country override (settings screen).
#[tauri::command]
pub fn discover_set_country(
    state: State<'_, AppState>,
    country: Option<String>,
) -> Result<(), String> {
    let mut cfg = (*state.config.get()).clone();
    match country {
        Some(c) if c.len() == 2 => {
            cfg.discover.country_override = Some(c.to_uppercase());
        }
        Some(_) => return Err("country must be a 2-letter ISO code".into()),
        None => cfg.discover.country_override = None,
    }
    state.config.update(cfg).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Settings (config hot-reload)
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn config_get(state: State<'_, AppState>) -> Result<serde_json::Value, String> {
    let cfg = state.config.get();
    serde_json::to_value(&*cfg).map_err(|e| e.to_string())
}

/// Partial config update: the frontend sends only the changed sections
/// (already merged into a full NovaConfig by the settings screen; the
/// TOML round-trip keeps it honest).
#[tauri::command]
pub fn config_set(
    app: AppHandle,
    state: State<'_, AppState>,
    config: nova_core::config::NovaConfig,
) -> Result<(), String> {
    state.config.update(config).map_err(|e| e.to_string())?;
    let _ = app.emit(events::CONFIG_CHANGED, ());
    Ok(())
}

/// Re-read the TOML file from disk (hot reload when the user edits it
/// manually).
#[tauri::command]
pub fn config_reload(state: State<'_, AppState>) -> Result<(), String> {
    state.config.refresh();
    Ok(())
}

#[tauri::command]
pub fn onboarding_status(state: State<'_, AppState>) -> bool {
    *state.onboarded.read()
}

#[tauri::command]
pub fn onboarding_done(state: State<'_, AppState>) {
    state.mark_onboarded();
}

// ---------------------------------------------------------------------------
// Userscripts
// ---------------------------------------------------------------------------

#[tauri::command]
pub fn scripts_all(state: State<'_, AppState>) -> Vec<nova_userscripts::UserScript> {
    state.scripts.all()
}

#[tauri::command]
pub fn scripts_add(state: State<'_, AppState>, script: nova_userscripts::UserScript) {
    state.scripts.add(script);
}

#[tauri::command]
pub fn scripts_remove(state: State<'_, AppState>, id: String) {
    state.scripts.remove(&id);
}

#[tauri::command]
pub fn scripts_set_enabled(state: State<'_, AppState>, id: String, enabled: bool) {
    state.scripts.set_enabled(&id, enabled);
}

/// Scripts + styles that apply to the URL being loaded (injected by the
/// frontend after page load).
#[tauri::command]
pub fn scripts_for_url(
    state: State<'_, AppState>,
    url: String,
) -> Vec<nova_userscripts::UserScript> {
    state.scripts.for_url(&url)
}

// ---------------------------------------------------------------------------
// Updater (Phase 6: signed auto-updates)
// ---------------------------------------------------------------------------

#[tauri::command]
pub async fn update_check(app: AppHandle) -> Result<serde_json::Value, String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app.updater().map_err(|e| e.to_string())?;
    match updater.check().await {
        Ok(Some(update)) => Ok(serde_json::json!({
            "available": true,
            "version": update.version,
            "notes": update.body.clone().unwrap_or_default(),
        })),
        Ok(None) => Ok(serde_json::json!({ "available": false })),
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
pub async fn update_install(app: AppHandle) -> Result<(), String> {
    use tauri_plugin_updater::UpdaterExt;
    let updater = app.updater().map_err(|e| e.to_string())?;
    let update = updater.check().await.map_err(|e| e.to_string())?.ok_or("no update available")?;
    let mut downloaded: u64 = 0;
    update
        .download_and_install(
            |chunk, _| {
                downloaded += chunk as u64;
            },
            || {
                // download finished
            },
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
pub fn app_restart(app: AppHandle) -> Result<(), String> {
    // tauri-plugin-process exposes restart as its own command; on the
    // Rust side the runtime's request_restart() is the direct route.
    app.restart();
    #[allow(unreachable_code)]
    Ok(())
}

// ---------------------------------------------------------------------------
// Command registry — one place listing every command so nova/main.rs can
// register them all with a single call.
// ---------------------------------------------------------------------------

#[macro_export]
macro_rules! nova_commands {
    () => {
        tauri::generate_handler![
            // tabs
            $crate::commands::tab_new,
            $crate::commands::tab_close,
            $crate::commands::tab_activate,
            $crate::commands::tabs_all,
            $crate::commands::tab_update,
            $crate::commands::tab_toggle_pin,
            $crate::commands::tab_toggle_mute,
            $crate::commands::tab_duplicate,
            $crate::commands::tab_move,
            $crate::commands::tab_set_group,
            $crate::commands::tab_hibernate,
            $crate::commands::tab_keep_awake,
            $crate::commands::session_restore,
            // navigation
            $crate::commands::nav_check,
            $crate::commands::nav_visited,
            $crate::commands::nav_bypass_accepted,
            // omnibox
            $crate::commands::omnibox_suggest,
            $crate::commands::omnibox_engine_suggest,
            $crate::commands::omnibox_resolve,
            // history
            $crate::commands::history_recent,
            $crate::commands::history_search,
            $crate::commands::history_clear,
            $crate::commands::history_delete,
            // bookmarks
            $crate::commands::bookmarks_all,
            $crate::commands::bookmark_add,
            $crate::commands::bookmark_remove,
            $crate::commands::bookmarks_search,
            $crate::commands::bookmark_is_bookmarked,
            $crate::commands::read_later_save,
            $crate::commands::read_later_list,
            // downloads
            $crate::commands::download_start,
            $crate::commands::download_pause,
            $crate::commands::download_resume,
            $crate::commands::download_cancel,
            $crate::commands::downloads_list,
            // vault
            $crate::commands::vault_status,
            $crate::commands::vault_unlock,
            $crate::commands::vault_lock,
            $crate::commands::vault_save,
            $crate::commands::vault_entries,
            $crate::commands::vault_reveal,
            $crate::commands::vault_delete,
            $crate::commands::vault_reuse_scan,
            $crate::commands::vault_export,
            $crate::commands::vault_import,
            $crate::commands::vault_strength,
            // shield
            $crate::commands::threat_recent,
            $crate::commands::threat_summary,
            $crate::commands::threat_report,
            $crate::commands::shield_content_report,
            $crate::commands::fingerprint_script,
            // discover
            $crate::commands::discover_items,
            $crate::commands::discover_search,
            $crate::commands::discover_trending,
            $crate::commands::discover_item_read,
            $crate::commands::discover_item_read_later,
            $crate::commands::discover_refresh,
            $crate::commands::discover_sources,
            $crate::commands::discover_opml,
            $crate::commands::discover_set_country,
            // settings
            $crate::commands::config_get,
            $crate::commands::config_set,
            $crate::commands::config_reload,
            $crate::commands::onboarding_status,
            $crate::commands::onboarding_done,
            // userscripts
            $crate::commands::scripts_all,
            $crate::commands::scripts_add,
            $crate::commands::scripts_remove,
            $crate::commands::scripts_set_enabled,
            $crate::commands::scripts_for_url,
            // updater
            $crate::commands::update_check,
            $crate::commands::update_install,
            $crate::commands::app_restart,
        ]
    };
}
