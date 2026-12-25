//! AppState: one shared instance of every engine, owned by Tauri and
//! injected into every command via `State<'_, AppState>`.

use nova_core::config::ConfigHandle;
use nova_discover::aggregator::Aggregator;
use nova_network::downloader::DownloadManager;
use nova_shield::Shield;
use nova_storage::Store;
use nova_tabs::TabManager;
use nova_userscripts::UserScriptManager;
use nova_vault::Vault;
use parking_lot::RwLock;
use std::sync::Arc;

/// Everything the commands need. Constructed once in nova/src/main.rs.
pub struct AppState {
    pub config: ConfigHandle,
    pub store: Store,
    pub tabs: TabManager,
    pub shield: Arc<Shield>,
    pub downloads: Arc<DownloadManager>,
    pub vault: Vault,
    pub scripts: UserScriptManager,
    pub aggregator: Aggregator,
    /// Per-tab session salt for farbling (rotated every browser start so
    /// fingerprints can't be linked across sessions).
    pub session_salt: String,
    /// Whether the first-run onboarding has been completed.
    pub onboarded: RwLock<bool>,
    /// Single-flight navigation guard: the URL currently being shield-
    /// checked per tab, so double-activations can't race.
    pub pending_checks: RwLock<std::collections::HashSet<String>>,
}

impl AppState {
    pub fn new(config: ConfigHandle, store: Store) -> Self {
        let cfg = config.get();
        let shield = Arc::new(Shield::new(store.clone(), config.clone()));

        // Downloads dir: user override, else OS default downloads folder.
        let dl_dir = cfg
            .behavior
            .download_dir
            .clone()
            .and_then(|d| if d.is_empty() { None } else { Some(std::path::PathBuf::from(d)) })
            .or_else(dirs::download_dir)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| ".".into()));
        let downloads = Arc::new(DownloadManager::new(store.clone(), dl_dir, &cfg.network));

        let auto_lock = cfg.vault.auto_lock_minutes;
        let vault = Vault::new(store.clone(), auto_lock);

        let scripts = UserScriptManager::new(nova_core::config::data_dir().join("userscripts"));

        let http = nova_network::client::build_client(&cfg.network);
        let aggregator =
            Aggregator { client: http.clone(), store: store.clone(), shield: Some(shield.clone()) };

        // Session salt: 32 hex chars of entropy per browser start. Used by
        // the farbling engine so the same site gets different noise every
        // run (anti linkability) but stable noise within one session
        // (sites must not break).
        let session_salt = {
            use rand::RngCore;
            let mut b = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut b);
            hex::encode(b)
        };

        let onboarded = store
            .read(|c| {
                // No row ⇒ migration not run yet or fresh profile.
                let mut stmt = c
                    .prepare("SELECT value FROM meta WHERE key = 'onboarded'")
                    .map_err(|e| nova_core::NovaError::Storage(e.to_string()))?;
                let rows = stmt
                    .query_map([], |r| r.get::<_, String>(0))
                    .map_err(|e| nova_core::NovaError::Storage(e.to_string()))?;
                let mut found = false;
                for row in rows {
                    if row.map_err(|e| nova_core::NovaError::Storage(e.to_string()))? == "1" {
                        found = true;
                    }
                }
                Ok(found)
            })
            .unwrap_or(false);

        Self {
            config,
            store,
            tabs: TabManager::new(),
            shield,
            downloads,
            vault,
            scripts,
            aggregator,
            session_salt,
            onboarded: RwLock::new(onboarded),
            pending_checks: RwLock::new(std::collections::HashSet::new()),
        }
    }

    /// Persist the onboarding flag so it only ever shows once.
    pub fn mark_onboarded(&self) {
        *self.onboarded.write() = true;
        let _ = self.store.write(|c| {
            c.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('onboarded', '1')", [])
                .map(|_| ())
                .map_err(|e| nova_core::NovaError::Storage(e.to_string()))
        });
    }
}

impl AppState {
    /// Cheap Arc-free clone of the shared pieces (engines are internally
    /// Arc'd already); used to move state into async command bodies.
    pub fn clone_shared(&self) -> AppStateRef {
        AppStateRef {
            config: self.config.clone(),
            store: self.store.clone(),
            shield: self.shield.clone(),
            downloads: self.downloads.clone(),
            aggregator: aggregator_ref(&self.aggregator),
            session_salt: self.session_salt.clone(),
        }
    }
}

/// Lightweight handle used inside async commands (State<'_> can't cross
/// await points without lifetime pain).
pub struct AppStateRef {
    pub config: ConfigHandle,
    pub store: Store,
    pub shield: Arc<Shield>,
    pub downloads: Arc<DownloadManager>,
    pub aggregator: AggregatorRef,
    pub session_salt: String,
}

/// Aggregator is cheap to rebuild (client + store + shield Arc).
pub struct AggregatorRef {
    pub client: reqwest::Client,
    pub store: Store,
    pub shield: Option<Arc<Shield>>,
}

pub fn aggregator_ref(a: &Aggregator) -> AggregatorRef {
    AggregatorRef { client: a.client.clone(), store: a.store.clone(), shield: a.shield.clone() }
}

impl AppStateRef {
    pub fn aggregator(&self) -> Aggregator {
        self.aggregator.build()
    }
}

impl AggregatorRef {
    /// Rebuild the real Aggregator (it's just client+store+shield Arcs).
    pub fn build(&self) -> Aggregator {
        Aggregator {
            client: self.client.clone(),
            store: self.store.clone(),
            shield: self.shield.clone(),
        }
    }
}
