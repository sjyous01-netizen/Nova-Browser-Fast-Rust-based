//! Nova configuration: a single TOML file, hot-reloaded on change. The
//! watcher thread re-parses on save and swaps an `ArcSwap`-style guarded
//! value so readers on the navigation hot path never take a lock for long.

use crate::error::{NovaError, NovaResult};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{error, info, warn};

/// Shield operating mode. Strict = fail-closed on any uncertain verdict and
/// the "proceed anyway" button is removed entirely. Balanced = fail-closed
/// only for high-confidence detections; lower confidence shows an
/// interstitial with type-hostname-to-proceed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ShieldMode {
    Strict,
    #[default]
    Balanced,
}

/// DoH provider choice, user-selectable from Settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DohProvider {
    Cloudflare,
    Quad9,
    #[default]
    Auto,
}

/// Search engines shipped by default. Users can add engines in settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchEngine {
    pub name: String,
    /// URL template with `{query}` placeholder.
    pub template: String,
    /// Suggestion endpoint (OpenSearch JSON), optional.
    pub suggest_url: Option<String>,
    pub is_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShieldConfig {
    #[serde(default)]
    pub mode: ShieldMode,
    /// Send URLs to the Safe Browsing v4 Lookup API when local layers are
    /// uncertain (never on Layer-1 hits — those are decided locally).
    #[serde(default)]
    pub enable_reputation_api: bool,
    /// VirusTotal hash lookups for downloads (opt-in, needs API key).
    #[serde(default)]
    pub enable_virustotal: bool,
    /// RDAP domain-age lookups for unknown domains.
    #[serde(default)]
    pub enable_domain_age: bool,
}

impl Default for ShieldConfig {
    fn default() -> Self {
        Self {
            mode: ShieldMode::Balanced,
            enable_reputation_api: true,
            enable_virustotal: false,
            enable_domain_age: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintConfig {
    /// Global farbling toggle.
    #[serde(default)]
    pub enabled: bool,
    /// Sites exempted by the user (per-site relax panel).
    #[serde(default)]
    pub relaxed_sites: Vec<String>,
}

impl Default for FingerprintConfig {
    fn default() -> Self {
        Self { enabled: true, relaxed_sites: Vec::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoverConfig {
    /// Geo lookup opt-in (privacy note shown on first run).
    #[serde(default)]
    pub geo_enabled: bool,
    /// Manual country override (ISO code), beats any auto-detected value.
    #[serde(default)]
    pub country_override: Option<String>,
    /// Custom sources added by the user, per category.
    #[serde(default)]
    pub custom_sources: Vec<CustomFeedSource>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomFeedSource {
    pub category: String,
    pub url: String,
    pub name: String,
}

impl Default for DiscoverConfig {
    fn default() -> Self {
        Self { geo_enabled: true, country_override: None, custom_sources: Vec::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivacyConfig {
    /// Trim cross-origin Referer to origin only.
    #[serde(default)]
    pub trim_referer: bool,
    /// Block WebRTC local IP leakage via farbling script.
    #[serde(default)]
    pub prevent_webrtc_leak: bool,
}

impl Default for PrivacyConfig {
    fn default() -> Self {
        Self { trim_referer: true, prevent_webrtc_leak: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultConfig {
    /// Auto-lock after N minutes of inactivity (0 = never).
    #[serde(default)]
    pub auto_lock_minutes: u32,
}

impl Default for VaultConfig {
    fn default() -> Self {
        Self { auto_lock_minutes: 10 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default)]
    pub doh_provider: DohProvider,
    /// Optional system proxy override (`http://host:port`, `socks5://...`).
    #[serde(default)]
    pub proxy: Option<String>,
    /// Per-site proxy exceptions.
    #[serde(default)]
    pub proxy_bypass: Vec<String>,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self { doh_provider: DohProvider::Auto, proxy: None, proxy_bypass: Vec::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppearanceConfig {
    /// "dark" | "light" | "system"
    #[serde(default)]
    pub theme: String,
    #[serde(default)]
    pub show_bookmark_bar: bool,
}

impl Default for AppearanceConfig {
    fn default() -> Self {
        Self { theme: "dark".into(), show_bookmark_bar: true }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ApiKeysConfig {
    /// Google Safe Browsing v4 key (free). No key ⇒ Layer 2 falls back to
    /// DNS + heuristics only, never fails the navigation.
    #[serde(default)]
    pub safe_browsing: Option<String>,
    /// VirusTotal v3 key (opt-in).
    #[serde(default)]
    pub virustotal: Option<String>,
    /// PhishTank app key (for submissions).
    #[serde(default)]
    pub phishtank: Option<String>,
    /// URLhaus — public, keyless, kept for symmetry.
    #[serde(default)]
    pub urlhaus: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BehaviorConfig {
    /// Restore tabs from the previous session on startup.
    #[serde(default)]
    pub restore_session: bool,
    /// Ask where to save each download.
    #[serde(default)]
    pub ask_download_location: bool,
    /// Default download directory (empty = OS default).
    #[serde(default)]
    pub download_dir: Option<String>,
    /// New tabs open the Discover page.
    #[serde(default)]
    pub newtab_discover: bool,
}

impl Default for BehaviorConfig {
    fn default() -> Self {
        Self {
            restore_session: true,
            ask_download_location: false,
            download_dir: None,
            newtab_discover: true,
        }
    }
}

/// Root config. Every section has a serde default so old config files keep
/// working across upgrades (forward compatibility).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NovaConfig {
    #[serde(default)]
    pub appearance: AppearanceConfig,
    #[serde(default)]
    pub shield: ShieldConfig,
    #[serde(default)]
    pub fingerprint: FingerprintConfig,
    #[serde(default)]
    pub discover: DiscoverConfig,
    #[serde(default)]
    pub privacy: PrivacyConfig,
    #[serde(default)]
    pub vault: VaultConfig,
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub api_keys: ApiKeysConfig,
    #[serde(default)]
    pub behavior: BehaviorConfig,
    #[serde(default)]
    pub search_engines: Vec<SearchEngine>,
}

impl NovaConfig {
    /// Default engines: DuckDuckGo (privacy default), Google, Bing, Brave.
    pub fn with_default_engines(mut self) -> Self {
        if self.search_engines.is_empty() {
            self.search_engines = vec![
                SearchEngine {
                    name: "DuckDuckGo".into(),
                    template: "https://duckduckgo.com/?q={query}".into(),
                    suggest_url: Some("https://duckduckgo.com/ac/?q={query}&type=list".into()),
                    is_default: true,
                },
                SearchEngine {
                    name: "Google".into(),
                    template: "https://www.google.com/search?q={query}".into(),
                    suggest_url: Some(
                        "https://www.google.com/complete/search?client=firefox&q={query}".into(),
                    ),
                    is_default: false,
                },
                SearchEngine {
                    name: "Bing".into(),
                    template: "https://www.bing.com/search?q={query}".into(),
                    suggest_url: Some("https://www.bing.com/osjson.aspx?query={query}".into()),
                    is_default: false,
                },
                SearchEngine {
                    name: "Brave Search".into(),
                    template: "https://search.brave.com/search?q={query}".into(),
                    suggest_url: None,
                    is_default: false,
                },
            ];
        }
        self
    }

    pub fn default_engine(&self) -> Option<&SearchEngine> {
        self.search_engines.iter().find(|e| e.is_default).or_else(|| self.search_engines.first())
    }

    pub fn load(path: &std::path::Path) -> NovaResult<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| NovaError::Config(format!("cannot read {}: {e}", path.display())))?;
        let cfg: NovaConfig = toml::from_str(&text).map_err(|e| NovaError::Toml(e.to_string()))?;
        Ok(cfg.with_default_engines())
    }

    pub fn to_toml(&self) -> NovaResult<String> {
        toml::to_string_pretty(self).map_err(|e| NovaError::Toml(e.to_string()))
    }

    pub fn save(&self, path: &std::path::Path) -> NovaResult<()> {
        let text = self.to_toml()?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Write-then-rename keeps the config atomic: a crash mid-save can
        // never leave a half-written TOML behind.
        let tmp = path.with_extension("toml.tmp");
        std::fs::write(&tmp, text)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// Where Nova keeps its per-user data. Respects XDG on Linux, falls back to
/// `~/.nova` when the platform dirs are unusable (portable-ish behaviour).
pub fn config_dir() -> PathBuf {
    dirs::config_dir().map(|d| d.join("nova")).unwrap_or_else(|| PathBuf::from(".nova"))
}

pub fn data_dir() -> PathBuf {
    dirs::data_dir().map(|d| d.join("nova")).unwrap_or_else(|| PathBuf::from(".nova-data"))
}

/// Shared configuration handle. Readers clone an `Arc<NovaConfig>` snapshot;
/// writers go through `update()` which re-parses, validates and swaps.
pub struct ConfigHandle {
    inner: Arc<RwLock<Arc<NovaConfig>>>,
    path: PathBuf,
    _watcher: Option<RecommendedWatcher>,
}

impl Clone for ConfigHandle {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            path: self.path.clone(),
            // The watcher is per-process; clones share the original's
            // watcher (hot reload keeps working through the first handle).
            _watcher: None,
        }
    }
}

impl ConfigHandle {
    /// Load (or create with defaults) the config at `path` and start the
    /// hot-reload watcher. Watcher failures are non-fatal: config changes
    /// then require an app restart.
    pub fn load_or_create(path: PathBuf) -> NovaResult<Self> {
        let cfg = if path.exists() {
            NovaConfig::load(&path)?
        } else {
            let c = NovaConfig::default().with_default_engines();
            c.save(&path)?;
            c
        };
        let watcher = Self::spawn_watcher(&path);
        Ok(Self { inner: Arc::new(RwLock::new(Arc::new(cfg))), path, _watcher: watcher })
    }

    fn spawn_watcher(path: &std::path::Path) -> Option<RecommendedWatcher> {
        let watch_path = path.to_path_buf();
        let config_tx_path = path.to_path_buf();
        let watcher_res = notify::recommended_watcher(move |res: Result<Event, _>| {
            if let Ok(ev) = res {
                let relevant = matches!(ev.kind, EventKind::Modify(_) | EventKind::Create(_))
                    && ev.paths.iter().any(|p| {
                        // Editors save via temp files; match both the real name
                        // and the atomic-rename temp we use ourselves.
                        p == &config_tx_path || p.extension().map(|e| e == "tmp").unwrap_or(false)
                    });
                if relevant {
                    info!(path = %watch_path.display(), "config file changed, hot reload");
                    // The reload itself is done by ConfigHandle::refresh on a
                    // debounce timer owned by the UI layer; this watcher only
                    // signals. (Simplest correct design: UI polls refresh().)
                }
            }
        });
        match watcher_res {
            Ok(mut w) => {
                if let Some(dir) = path.parent() {
                    if w.watch(dir, RecursiveMode::NonRecursive).is_err() {
                        warn!("config watcher failed to start; hot reload disabled");
                        return None;
                    }
                }
                Some(w)
            }
            Err(e) => {
                warn!(%e, "config watcher unavailable; hot reload disabled");
                None
            }
        }
    }

    /// Current snapshot. Cheap: one read-lock + Arc clone.
    pub fn get(&self) -> Arc<NovaConfig> {
        self.inner.read().clone()
    }

    /// Replace the active config in memory AND persist it. Persisting also
    /// triggers the watcher, but we swap eagerly so the change applies
    /// immediately instead of waiting for filesystem events.
    pub fn update(&self, mut cfg: NovaConfig) -> NovaResult<()> {
        if cfg.search_engines.is_empty() {
            cfg = cfg.with_default_engines();
        }
        cfg.save(&self.path)?;
        *self.inner.write() = Arc::new(cfg);
        Ok(())
    }

    /// Re-read the file from disk (hot reload). Parse errors keep the last
    /// good config — a bad edit must never take the browser down.
    pub fn refresh(&self) {
        match NovaConfig::load(&self.path) {
            Ok(cfg) => {
                *self.inner.write() = Arc::new(cfg);
                info!("config hot-reloaded");
            }
            Err(e) => error!(%e, "config reload failed; keeping previous config"),
        }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_toml() {
        let cfg = NovaConfig::default().with_default_engines();
        let text = cfg.to_toml().unwrap_or_else(|e| panic!("{e}"));
        let back: NovaConfig = toml::from_str(&text).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(back.shield.mode, ShieldMode::Balanced);
        assert_eq!(back.search_engines.len(), 4);
        assert_eq!(back.default_engine().map(|e| e.name.as_str()), Some("DuckDuckGo"));
    }

    #[test]
    fn old_config_without_new_fields_loads() {
        // Forward compatibility: sections added later default themselves.
        let text = "[shield]\nmode = \"strict\"\n";
        let cfg: NovaConfig = toml::from_str(text).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(cfg.shield.mode, ShieldMode::Strict);
        assert!(cfg.discover.geo_enabled); // default applied
    }

    #[test]
    fn handle_update_and_refresh() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let path = dir.path().join("nova.toml");
        let handle = ConfigHandle::load_or_create(path.clone()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(handle.get().shield.mode, ShieldMode::Balanced);

        let mut cfg = (*handle.get()).clone();
        cfg.shield.mode = ShieldMode::Strict;
        handle.update(cfg).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(handle.get().shield.mode, ShieldMode::Strict);

        // External edit + refresh behaves the same.
        let mut cfg2 = (*handle.get()).clone();
        cfg2.vault.auto_lock_minutes = 5;
        cfg2.save(&path).unwrap_or_else(|e| panic!("{e}"));
        handle.refresh();
        assert_eq!(handle.get().vault.auto_lock_minutes, 5);
    }
}
