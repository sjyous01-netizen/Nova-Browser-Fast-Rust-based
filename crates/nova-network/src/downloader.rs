//! Downloads manager: pause/resume via HTTP ranges, .part files, progress
//! events, restart-survivable state (nova-storage records it).

use nova_core::NovaResult;
use nova_storage::downloads::DownloadRecord;
use nova_storage::Store;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DownloadState {
    Running,
    Paused,
    Completed,
    Cancelled,
    Failed,
}

/// Live handle for one download. The manager owns a map of these; UI reads
/// progress via events and commands.
pub struct DownloadHandle {
    pub id: String,
    pub url: String,
    pub filename: String,
    pub path: PathBuf,
    pub total: AtomicU64,
    pub received: AtomicU64,
    state: Mutex<DownloadState>,
    /// Set to pause; the transfer loop checks it between chunks.
    pause_flag: AtomicBool,
    cancel_flag: AtomicBool,
}

impl DownloadHandle {
    fn state(&self) -> DownloadState {
        *self.state.lock()
    }
    fn set_state(&self, s: DownloadState) {
        *self.state.lock() = s;
    }
    pub fn is_running(&self) -> bool {
        matches!(self.state(), DownloadState::Running | DownloadState::Paused)
    }
    pub fn progress(&self) -> (u64, Option<u64>) {
        let total = self.total.load(Ordering::Relaxed);
        (self.received.load(Ordering::Relaxed), (total > 0).then_some(total))
    }
}

pub struct DownloadManager {
    client: reqwest::Client,
    store: Store,
    handles: Mutex<HashMap<String, Arc<DownloadHandle>>>,
    default_dir: PathBuf,
}

impl DownloadManager {
    pub fn new(store: Store, default_dir: PathBuf, net: &nova_core::config::NetworkConfig) -> Self {
        Self {
            client: crate::client::build_client(net),
            store,
            handles: Mutex::new(HashMap::new()),
            default_dir,
        }
    }

    pub fn default_dir(&self) -> &PathBuf {
        &self.default_dir
    }

    /// Start a download. Returns the handle id immediately; the transfer
    /// runs on a spawned task. `resume_from` bytes already on disk (0 for
    /// fresh).
    pub async fn start(&self, url: &str, filename: &str, resume_from: u64) -> NovaResult<String> {
        let id = uuid::Uuid::new_v4().to_string();
        let safe_name = sanitize_filename(filename);
        let path = self.default_dir.join(format!("{safe_name}.part"));
        let handle = Arc::new(DownloadHandle {
            id: id.clone(),
            url: url.to_string(),
            filename: safe_name.clone(),
            path: path.clone(),
            total: AtomicU64::new(0),
            received: AtomicU64::new(resume_from),
            state: Mutex::new(DownloadState::Running),
            pause_flag: AtomicBool::new(false),
            cancel_flag: AtomicBool::new(false),
        });
        self.handles.lock().insert(id.clone(), handle.clone());

        self.store.download_insert(&DownloadRecord {
            id: id.clone(),
            url: url.to_string(),
            path: path.to_string_lossy().to_string(),
            filename: safe_name,
            total_bytes: 0,
            received: resume_from as i64,
            state: "running".into(),
            mime: String::new(),
            started_at: chrono::Utc::now().timestamp(),
            finished_at: None,
            quarantine_reason: String::new(),
        })?;

        let client = self.client.clone();
        let store = self.store.clone();
        let h = handle.clone();
        let id_for_task = id.clone();
        tokio::spawn(async move {
            if let Err(e) = run_transfer(client, store.clone(), h.clone()).await {
                tracing::warn!(id = %id_for_task, %e, "download failed");
                h.set_state(DownloadState::Failed);
                store.download_set_state(&id_for_task, "failed", &e.to_string()).ok();
            }
        });
        Ok(id)
    }

    pub fn pause(&self, id: &str) -> bool {
        let handles = self.handles.lock();
        if let Some(h) = handles.get(id) {
            if h.state() == DownloadState::Running {
                h.pause_flag.store(true, Ordering::Relaxed);
                h.set_state(DownloadState::Paused);
                self.store.download_set_state(id, "paused", "").ok();
                return true;
            }
        }
        false
    }

    pub fn resume(&self, id: &str) -> bool {
        let handles = self.handles.lock();
        if let Some(h) = handles.get(id) {
            if h.state() == DownloadState::Paused {
                h.pause_flag.store(false, Ordering::Relaxed);
                h.set_state(DownloadState::Running);
                self.store.download_set_state(id, "running", "").ok();
                return true;
            }
        }
        false
    }

    pub fn cancel(&self, id: &str) -> bool {
        let handles = self.handles.lock();
        if let Some(h) = handles.get(id) {
            h.cancel_flag.store(true, Ordering::Relaxed);
            h.set_state(DownloadState::Cancelled);
            self.store.download_set_state(id, "cancelled", "").ok();
            return true;
        }
        false
    }

    pub fn status(&self, id: &str) -> Option<(DownloadState, u64, Option<u64>)> {
        let handles = self.handles.lock();
        handles.get(id).map(|h| {
            let (r, t) = h.progress();
            (h.state(), r, t)
        })
    }

    pub fn list(&self) -> Vec<DownloadRecord> {
        self.store.downloads_recent(100).unwrap_or_default()
    }

    /// On startup: re-register interrupted downloads as paused handles so
    /// the user can resume them.
    pub fn adopt_interrupted(&self) -> Vec<String> {
        let interrupted = self.store.downloads_interrupted().unwrap_or_default();
        let mut ids = Vec::new();
        for rec in interrupted {
            let handle = Arc::new(DownloadHandle {
                id: rec.id.clone(),
                url: rec.url.clone(),
                filename: rec.filename.clone(),
                path: PathBuf::from(&rec.path),
                total: AtomicU64::new(rec.total_bytes.max(0) as u64),
                received: AtomicU64::new(rec.received.max(0) as u64),
                state: Mutex::new(DownloadState::Paused),
                pause_flag: AtomicBool::new(true),
                cancel_flag: AtomicBool::new(false),
            });
            self.handles.lock().insert(rec.id.clone(), handle);
            ids.push(rec.id);
        }
        ids
    }
}

/// The actual transfer task. Handles Range resume, chunked progress and the
/// pause/cancel flags between writes.
async fn run_transfer(
    client: reqwest::Client,
    store: Store,
    h: Arc<DownloadHandle>,
) -> NovaResult<()> {
    let mut req = client.get(&h.url);
    let start = h.received.load(Ordering::Relaxed);
    if start > 0 {
        req = req.header(reqwest::header::RANGE, format!("bytes={start}-"));
    }
    let resp = req.send().await.map_err(|e| nova_core::NovaError::Network(e.to_string()))?;

    let total = resp.content_length().map(|l| l + if start > 0 { start } else { 0 }).unwrap_or(0);
    h.total.store(total, Ordering::Relaxed);

    // 416 Range Not Satisfiable with an existing file means we already
    // have everything: complete immediately.
    if resp.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE && start > 0 {
        finish(&store, &h).await?;
        return Ok(());
    }
    if !resp.status().is_success() {
        return Err(nova_core::NovaError::Network(format!("status {}", resp.status())));
    }

    // Append when resuming, create otherwise.
    let mut file = if start > 0 {
        tokio::fs::OpenOptions::new()
            .append(true)
            .open(&h.path)
            .await
            .map_err(nova_core::NovaError::Io)?
    } else {
        if let Some(dir) = h.path.parent() {
            tokio::fs::create_dir_all(dir).await.map_err(nova_core::NovaError::Io)?;
        }
        tokio::fs::File::create(&h.path).await.map_err(nova_core::NovaError::Io)?
    };

    use futures::StreamExt;
    let mut stream = resp.bytes_stream();
    let mut last_db_sync = std::time::Instant::now();
    while let Some(chunk) = stream.next().await {
        if h.cancel_flag.load(Ordering::Relaxed) {
            h.set_state(DownloadState::Cancelled);
            store.download_set_state(&h.id, "cancelled", "").ok();
            return Ok(());
        }
        // Paused: park until resumed or cancelled (with cooperative yields).
        while h.pause_flag.load(Ordering::Relaxed) && !h.cancel_flag.load(Ordering::Relaxed) {
            h.set_state(DownloadState::Paused);
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        if h.cancel_flag.load(Ordering::Relaxed) {
            h.set_state(DownloadState::Cancelled);
            store.download_set_state(&h.id, "cancelled", "").ok();
            return Ok(());
        }

        let chunk = chunk.map_err(|e| nova_core::NovaError::Network(e.to_string()))?;
        file.write_all(&chunk).await.map_err(nova_core::NovaError::Io)?;
        let now_received =
            h.received.fetch_add(chunk.len() as u64, Ordering::Relaxed) + chunk.len() as u64;
        // DB sync throttled to 1/sec — SQLite doesn't need every chunk.
        if last_db_sync.elapsed() >= std::time::Duration::from_secs(1) {
            store.download_update_progress(&h.id, now_received as i64, "running").ok();
            last_db_sync = std::time::Instant::now();
        }
    }
    file.flush().await.map_err(nova_core::NovaError::Io)?;
    drop(file);

    finish(&store, &h).await
}

async fn finish(store: &Store, h: &Arc<DownloadHandle>) -> NovaResult<()> {
    // .part → final name.
    let final_path = h.path.with_extension("");
    tokio::fs::rename(&h.path, &final_path).await.map_err(nova_core::NovaError::Io)?;
    h.set_state(DownloadState::Completed);
    store.download_set_state(&h.id, "completed", "").ok();
    Ok(())
}

/// Strip path separators and control characters from a server-provided
/// filename — never trust Content-Disposition.
pub fn sanitize_filename(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    // Strip leading dots/underscores produced from path tricks so nothing
    // can smuggle a hidden or relative path component.
    let trimmed = cleaned.trim().trim_start_matches(['.', '_']);
    if trimmed.is_empty() {
        "download".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn mgr() -> DownloadManager {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("dl.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        DownloadManager::new(
            store,
            std::env::temp_dir(),
            &nova_core::config::NetworkConfig::default(),
        )
    }

    #[test]
    fn filename_sanitization() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "etc_passwd");
        assert_eq!(sanitize_filename("report<2026>.pdf"), "report_2026_.pdf");
        assert_eq!(sanitize_filename("   "), "download");
        assert_eq!(sanitize_filename("normal-file.zip"), "normal-file.zip");
    }

    #[test]
    fn adopt_interrupted_from_store() {
        let m = mgr();
        m.store
            .download_insert(&DownloadRecord {
                id: "interrupted-1".into(),
                url: "https://example.com/big.iso".into(),
                path: "/tmp/big.iso.part".into(),
                filename: "big.iso".into(),
                total_bytes: 10_000,
                received: 4_000,
                state: "running".into(),
                mime: String::new(),
                started_at: 1,
                finished_at: None,
                quarantine_reason: String::new(),
            })
            .unwrap_or_else(|e| panic!("{e}"));
        let ids = m.adopt_interrupted();
        assert_eq!(ids, vec!["interrupted-1".to_string()]);
        assert_eq!(m.status("interrupted-1"), Some((DownloadState::Paused, 4000, Some(10_000))));
    }

    #[tokio::test]
    async fn pause_cancel_flags_reflected() {
        let m = mgr();
        // A download to an unreachable host: the transfer task errors, but
        // the handle mechanics (pause/cancel) are still exercised.
        let id = m
            .start("https://192.0.2.1/never-reaches.file", "x.bin", 0)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(m.pause(&id));
        assert!(m.resume(&id));
        assert!(m.cancel(&id));
        assert_eq!(m.status(&id).map(|(s, _, _)| s), Some(DownloadState::Cancelled));
        // Pause on a cancelled download is rejected.
        assert!(!m.pause(&id));
    }
}
