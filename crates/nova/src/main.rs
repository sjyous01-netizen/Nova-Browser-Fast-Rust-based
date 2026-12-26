//! Nova Browser — main entry point.
//!
//! Boot order matters for the zero-tolerance phishing guarantee:
//!   1. tracing init (everything after is observable)
//!   2. config + storage
//!   3. AppState (bundled Day-0 threat lists load synchronously here)
//!   4. session salvage (crash? restore)
//!   5. Tauri app with plugins + command registry
//!   6. background scheduler
//!
//! The main window hosts the chrome UI (ui/dist) in a webview; page
//! webviews are created by the frontend via the tab commands and this
//! crate's webview builder API.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// generate_context!/run use unwrap internally on constants; boot failures
// exit the process via the explicit handler below.
#![allow(clippy::disallowed_methods)]

use nova_ui::app::AppState;
use std::sync::Arc;

fn main() {
    // ---- 1. Observability ----
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "nova=info,warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    // Background tasks use `tokio::spawn`, which panics ("there is no
    // reactor running") unless this thread is inside a Tokio runtime.
    // Enter Tauri's runtime for the whole life of the app.
    let runtime = tauri::async_runtime::handle();
    let _runtime_guard = runtime.inner().enter();

    // ---- 2. Config + storage ----
    let config_path = nova_core::config::config_dir().join("nova.toml");
    let config = match nova_core::config::ConfigHandle::load_or_create(config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("fatal: config init failed: {e}");
            std::process::exit(1);
        }
    };

    let db_path = nova_core::config::data_dir().join("nova.db");
    let store = match nova_storage::Store::open(&db_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("fatal: storage init failed: {e}");
            std::process::exit(1);
        }
    };

    // Mark session clean (crash marker cleared on graceful boot).
    store.session_clear_running();

    // ---- 3. App state (threat lists load synchronously) ----
    let state = Arc::new(AppState::new(config, store));

    // ---- 4. Session restore policy ----
    let restore = state.config.get().behavior.restore_session;
    let backup = nova_tabs::recovery::salvage_session(&state.store, restore);
    if !backup.tabs.is_empty() {
        let mgr = nova_tabs::recovery::manager_from_tabs(&backup.tabs);
        for tab in mgr.all() {
            state.tabs.restore_push(tab);
        }
    }

    // ---- 5. Tauri app ----
    let app_state = state.clone();
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .manage(app_state.clone())
        .invoke_handler(nova_ui::nova_commands!())
        .setup(move |app| {
            // ---- 6. Background scheduler ----
            nova_ui::scheduler::start_all(app.handle().clone(), app_state.clone());

            // Native menu bar: File/View/History with keyboard shortcuts
            // routed to the chrome webview via events.
            use tauri::menu::{MenuBuilder, MenuItemBuilder, PredefinedMenuItem, SubmenuBuilder};
            let handle = app.handle();

            let new_tab = MenuItemBuilder::with_id("m_new_tab", "New Tab")
                .accelerator("CmdOrCtrl+T")
                .build(handle)?;
            let close_tab = MenuItemBuilder::with_id("m_close_tab", "Close Tab")
                .accelerator("CmdOrCtrl+W")
                .build(handle)?;
            let new_window = MenuItemBuilder::with_id("m_new_window", "New Window")
                .accelerator("CmdOrCtrl+N")
                .build(handle)?;
            let quit = PredefinedMenuItem::quit(handle, None)?;

            let file_menu = SubmenuBuilder::new(handle, "File")
                .item(&new_tab)
                .item(&close_tab)
                .separator()
                .item(&new_window)
                .separator()
                .item(&quit)
                .build()?;

            let find = MenuItemBuilder::with_id("m_find", "Find in Page…")
                .accelerator("CmdOrCtrl+F")
                .build(handle)?;
            let view_menu = SubmenuBuilder::new(handle, "View")
                .item(&find)
                .separator()
                .text("m_zoom_in", "Zoom In")
                .text("m_zoom_out", "Zoom Out")
                .text("m_zoom_reset", "Actual Size")
                .build()?;

            let hist_back =
                MenuItemBuilder::with_id("m_back", "Back").accelerator("Alt+Left").build(handle)?;
            let hist_fwd = MenuItemBuilder::with_id("m_forward", "Forward")
                .accelerator("Alt+Right")
                .build(handle)?;
            let history_menu = SubmenuBuilder::new(handle, "History")
                .item(&hist_back)
                .item(&hist_fwd)
                .separator()
                .text("m_show_history", "Show All History")
                .build()?;

            let menu = MenuBuilder::new(handle)
                .item(&file_menu)
                .item(&view_menu)
                .item(&history_menu)
                .build()?;
            app.set_menu(menu)?;

            // Menu actions → frontend events (the chrome webview listens).
            use tauri::Emitter;
            let emit_handle = app.handle().clone();
            app.on_menu_event(move |_, event| {
                let _ = emit_handle.emit("menu://action", event.id().0.clone());
            });

            Ok(())
        })
        .run(tauri::generate_context!())
        .inspect_err(|e| eprintln!("fatal: tauri failed: {e}"))
        .unwrap_or_else(|e| {
            eprintln!("fatal: window loop terminated: {e}");
            std::process::exit(1);
        });
}
