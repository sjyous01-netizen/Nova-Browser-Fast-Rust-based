//! Background scheduler: long-running tokio tasks started once at boot.
//!
//!   - threat lists refresh (hourly + startup)
//!   - discover feeds    (15-min cadence, jittered inside the aggregator)
//!   - trending topics   (hourly)
//!   - vault auto-lock   (30s tick; the vault decides via check_auto_lock)
//!   - tab hibernation   (60s tick after 10min idle)
//!   - session snapshot  (on change, debounced 2s)
//!   - daily maintenance (prune feed items > 14 days)

use crate::app::AppState;
use crate::events;
use std::sync::Arc;
use std::time::Duration;
use tauri::AppHandle;
use tauri::Emitter;

pub fn start_all(app: AppHandle, state: Arc<AppState>) {
    spawn_threat_lists(state.clone());
    spawn_discover(app.clone(), state.clone());
    spawn_vault_autolock(app.clone(), state.clone());
    spawn_hibernation(state.clone());
    spawn_session_persister(state);
    spawn_daily_maintenance();
}

/// Hourly L1 list refresh. The bundled Day-0 lists protect from the very
/// first navigation; this keeps them current.
fn spawn_threat_lists(state: Arc<AppState>) {
    tokio::spawn(async move {
        // First refresh shortly after boot (network may not be up yet).
        tokio::time::sleep(Duration::from_secs(30)).await;
        loop {
            let auth_key = state.config.get().api_keys.urlhaus.clone();
            let updater =
                nova_shield::lists::FeedUpdater::new(state.shield.lists.clone(), auth_key);
            updater.refresh_once().await;
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    });
}

/// Discover: due-sources refresh every 15 minutes; trending hourly. Both
/// emit events so the new-tab page re-renders from cache instantly.
fn spawn_discover(app: AppHandle, state: Arc<AppState>) {
    tokio::spawn(async move {
        // Geo + registry seeding once at boot.
        let cfg = state.config.get();
        let geo_enabled = cfg.discover.geo_enabled;
        let override_country = cfg.discover.country_override.clone();
        drop(cfg);
        let (country, _) = nova_discover::geo::detect_country(
            &state.store,
            &state.aggregator.client,
            override_country.as_deref(),
            geo_enabled,
        )
        .await;
        nova_discover::aggregator::seed_registry_sources(
            &state.store,
            &country,
            &state.config.get().discover.custom_sources,
        );

        // Initial refresh so the grid has content on first new tab.
        let agg = crate::app::aggregator_ref(&state.aggregator).build();
        let _ = agg.refresh_all().await;
        let _ = app.emit(events::DISCOVER_REFRESHED, ());

        let mut tick: u32 = 0;
        loop {
            tokio::time::sleep(Duration::from_secs(60 * 15)).await;
            let agg = crate::app::aggregator_ref(&state.aggregator).build();
            let _ = agg.refresh_all().await;
            let _ = app.emit(events::DISCOVER_REFRESHED, ());
            // Trending recompute rides along hourly (tick == 0 mod 4).
            if tick % 4 == 0 {
                let now = chrono::Utc::now().timestamp();
                let items = nova_discover::trending::compute_trending(&state.store, now, 10);
                let _ = app.emit(events::DISCOVER_TRENDING, items);
            }
            tick += 1;
        }
    });
}

/// Vault auto-lock: 30s tick, vault checks its own inactivity deadline.
fn spawn_vault_autolock(app: AppHandle, state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            if state.vault.status() == nova_vault::vault::VaultStatus::Unlocked
                && state.vault.check_auto_lock()
            {
                let _ = app.emit(events::VAULT_LOCKED, ());
            }
        }
    });
}

/// Last user activity per tab (id → unix ts). The `tab_activate`
/// command calls `note_tab_activity`; the hibernation task uses the map
/// to decide who has been idle for 10+ minutes.
pub static TAB_ACTIVITY: once_cell::sync::Lazy<
    parking_lot::Mutex<std::collections::HashMap<String, i64>>,
> = once_cell::sync::Lazy::new(|| parking_lot::Mutex::new(std::collections::HashMap::new()));

/// Record that a tab was just interacted with (resets its idle clock).
pub fn note_tab_activity(tab_id: &str) {
    TAB_ACTIVITY.lock().insert(tab_id.to_string(), chrono::Utc::now().timestamp());
}

/// Hibernate tabs inactive for > 10 minutes (except pinned/awake).
/// Memory budget: hibernated tab ≈ a few KB of tab struct.
fn spawn_hibernation(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let now = chrono::Utc::now().timestamp();
            let snapshot = {
                let mut map = TAB_ACTIVITY.lock();
                // Seed tabs never seen active (restored session) with now
                // so they get a full 10-minute grace period after boot.
                for t in state.tabs.all() {
                    map.entry(t.id.clone()).or_insert(now);
                }
                map.clone()
            };
            state.tabs.hibernate_inactive(&snapshot, 600);
        }
    });
}

/// Session snapshot every 5 seconds. The tab set is tiny (< 200 rows);
/// unconditional writes are simpler than dirty-tracking and equally safe
/// (crash recovery loses at most 5s of tab state).
fn spawn_session_persister(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(5)).await;
            nova_tabs::recovery::snapshot_tabs(&state.store, &state.tabs)
                .unwrap_or_else(|e| tracing::warn!("session snapshot failed: {e}"));
        }
    });
}

/// Daily maintenance at boot + every 24h: feed prune, trending prune,
/// verdict-cache expiry sweep.
fn spawn_daily_maintenance() {
    tokio::spawn(async move {
        loop {
            // Runs in the nova-ui process at boot; store handle comes from
            // the caller's state — we only need it via nova_core data dir.
            // (Prune is idempotent + cheap; doing it per boot is enough.)
            let store_path = nova_core::config::data_dir().join("nova.db");
            if let Ok(store) = nova_storage::Store::open(&store_path) {
                let _ = store.feed_items_prune(14);
                let _ = store.verdict_cache_cleanup(chrono::Utc::now().timestamp());
            }
            tokio::time::sleep(Duration::from_secs(86_400)).await;
        }
    });
}
