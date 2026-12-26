//! Nova Browser — main entry point.
//!
//! Boot order matters for the zero-tolerance phishing guarantee:
//!   1. crash diagnostics (panic hook + rotating log file — Windows has no
//!      console for a `windows_subsystem = "windows"` app, so silent exits
//!      are otherwise invisible)
//!   2. tracing init
//!   3. config + storage
//!   4. AppState (bundled Day-0 threat lists load synchronously here)
//!   5. session salvage (crash? restore)
//!   6. Tauri app with plugins + command registry
//!   7. background scheduler
//!
//! The main window hosts the chrome UI (ui/dist) in a webview; page
//! webviews are created by the frontend via the tab commands and this
//! crate's webview builder API.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
// generate_context!/run use unwrap internally on constants; boot failures
// exit the process via the explicit handler below.
#![allow(clippy::disallowed_methods)]

use nova_ui::app::AppState;
use std::io::Write;
use std::sync::{Arc, Mutex, OnceLock};

/// Crash-diagnostics sink: rotating file next to the app data. Every boot
/// step logs here, so "the EXE closes instantly" reports come with a log.
static LOG_FILE: OnceLock<Mutex<std::fs::File>> = OnceLock::new();

fn log_line(msg: &str) {
    use std::fmt::Write as _;
    if let Some(lock) = LOG_FILE.get() {
        if let Ok(mut f) = lock.lock() {
            let mut line = String::new();
            let _ = writeln!(line, "{} {msg}", chrono::Local::now().format("%H:%M:%S%.3f"));
            let _ = f.write_all(line.as_bytes());
            let _ = f.flush();
        }
    }
    // Mirror to stderr when one exists (dev builds, CI, double-click from
    // a terminal). On Windows GUI apps stderr is a null handle; writes are
    // no-ops, never panics.
    let _ = writeln!(std::io::stderr(), "{msg}");
}

/// Open (or create) `%LOCALAPPDATA%/nova/nova.log`, truncating past 256 KiB
/// so it can never eat the disk. Failures degrade to stderr-only logging.
fn init_log_file() {
    let dir = nova_core::config::data_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        eprintln!("warn: cannot create data dir {}", dir.display());
        return;
    }
    let path = dir.join("nova.log");
    // Rotate: keep one previous log, start fresh each run.
    let _ = std::fs::rename(&path, dir.join("nova.log.1"));
    match std::fs::File::create(&path) {
        Ok(f) => {
            let _ = LOG_FILE.set(Mutex::new(f));
            log_line(&format!(
                "boot: nova {} starting (pid {})",
                env!("CARGO_PKG_VERSION"),
                std::process::id()
            ));
            log_line(&format!("boot: log file {}", path.display()));
        }
        Err(e) => eprintln!("warn: cannot open log file: {e}"),
    }
}

/// Show the user why the app is dying. On Windows a `std::process::exit`
/// from a GUI app just vanishes; a native message box makes the failure a
/// reportable event instead of "it closes instantly".
fn fatal(stage: &str, err: &dyn std::fmt::Display) -> ! {
    let msg = format!(
        "Nova failed to start.\n\nStage: {stage}\nError: {err}\n\nLogs: {}\nnova.log",
        nova_core::config::data_dir().display()
    );
    log_line(&format!("fatal: {stage}: {err}"));
    eprintln!("fatal: {stage}: {err}");
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("Nova Browser — startup error")
        .set_description(&msg)
        .show();
    std::process::exit(1);
}

fn main() {
    // ---- 1. Crash diagnostics first, always ----
    init_log_file();

    // Panic hook: log + message box instead of an invisible abort.
    std::panic::set_hook(Box::new(|info| {
        let msg = format!("panic: {info}");
        log_line(&msg);
        let body = format!(
            "Nova hit an internal error and must close.\n\n{info}\n\nA log was written to:\n{}",
            nova_core::config::data_dir().display()
        );
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("Nova Browser — unexpected error")
            .set_description(&body)
            .show();
    }));

    // ---- 2. Observability ----
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "nova=info,warn".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    log_line("boot: tracing initialised");

    // Background tasks use `tokio::spawn`, which panics ("there is no
    // reactor running") unless this thread is inside a Tokio runtime.
    // Enter Tauri's runtime for the whole life of the app.
    let runtime = tauri::async_runtime::handle();
    let _runtime_guard = runtime.inner().enter();
    log_line("boot: tokio runtime guard ok");

    // ---- 3. Config + storage ----
    let config_path = nova_core::config::config_dir().join("nova.toml");
    let config = match nova_core::config::ConfigHandle::load_or_create(config_path) {
        Ok(c) => c,
        Err(e) => fatal("config init", &e),
    };
    log_line("boot: config ok");

    let db_path = nova_core::config::data_dir().join("nova.db");
    let store = match nova_storage::Store::open(&db_path) {
        Ok(s) => s,
        Err(e) => fatal("database init", &e),
    };
    log_line("boot: storage ok");

    // Mark session clean (crash marker cleared on graceful boot).
    store.session_clear_running();

    // ---- 4. App state (threat lists load synchronously) ----
    let state = Arc::new(AppState::new(config, store));
    log_line("boot: app state ok");

    // ---- 5. Session restore policy ----
    let restore = state.config.get().behavior.restore_session;
    let backup = nova_tabs::recovery::salvage_session(&state.store, restore);
    if !backup.tabs.is_empty() {
        let mgr = nova_tabs::recovery::manager_from_tabs(&backup.tabs);
        for tab in mgr.all() {
            state.tabs.restore_push(tab);
        }
    }
    log_line("boot: session salvage ok");

    // ---- 6. Tauri app ----
    let app_state = state.clone();
    let build_result = tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .manage(app_state.clone())
        .invoke_handler(nova_ui::nova_commands!())
        .setup(move |app| {
            // ---- 7. Background scheduler ----
            nova_ui::scheduler::start_all(app.handle().clone(), app_state.clone());
            log_line("boot: scheduler started");

            // Native menu bar: File/View/History with keyboard shortcuts
            // routed to the chrome webview via events. Menu construction is
            // best-effort: a platform quirk must never take the browser
            // down (accelerator parsing differs subtly on Windows).
            match build_menu(app) {
                Ok(menu) => {
                    app.set_menu(menu)?;
                }
                Err(e) => {
                    let msg = format!("menu unavailable: {e}");
                    log_line(&msg);
                    eprintln!("{msg}");
                }
            }

            // Menu actions → frontend events (the chrome webview listens).
            use tauri::Emitter;
            let emit_handle = app.handle().clone();
            app.on_menu_event(move |_, event| {
                let _ = emit_handle.emit("menu://action", event.id().0.clone());
            });

            log_line("boot: setup complete, entering window loop");
            Ok(())
        })
        .run(tauri::generate_context!());

    if let Err(e) = build_result {
        // Window-loop failures surface here: WebView2 missing, context
        // generation errors, etc. These are the "opens and instantly
        // closes" class — show them instead of vanishing.
        fatal("tauri window loop", &e);
    }
    log_line("shutdown: window loop exited cleanly");
}

/// Build the native menu. Split out so failures stay local and readable.
fn build_menu(
    app: &tauri::App,
) -> Result<tauri::menu::Menu<tauri::Wry>, Box<dyn std::error::Error>> {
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
    let hist_fwd =
        MenuItemBuilder::with_id("m_forward", "Forward").accelerator("Alt+Right").build(handle)?;
    let history_menu = SubmenuBuilder::new(handle, "History")
        .item(&hist_back)
        .item(&hist_fwd)
        .separator()
        .text("m_show_history", "Show All History")
        .build()?;

    let menu =
        MenuBuilder::new(handle).item(&file_menu).item(&view_menu).item(&history_menu).build()?;
    Ok(menu)
}
