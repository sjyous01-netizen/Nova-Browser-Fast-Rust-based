//! Verdict cache with TTL — positive AND negative results cached. This is
//! the piece that makes Layer 2 hit >95% and keeps shield overhead
//! imperceptible: after the first visit to a site, reputation is decided
//! from SQLite in microseconds without any network I/O.

use crate::Store;
use nova_core::NovaResult;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedVerdict {
    pub verdict: String, // allow | warn | block
    pub reason: String,
    pub confidence: f64,
    pub layer: String,
    pub created: i64,
    pub ttl_secs: i64,
}

impl Store {
    pub fn verdict_cache_get(&self, key: &str, now_ts: i64) -> NovaResult<Option<CachedVerdict>> {
        self.read(|c| {
            c.query_row(
                "SELECT verdict, reason, confidence, layer, created, ttl_secs FROM verdict_cache WHERE cache_key = ?1",
                rusqlite::params![key],
                |r| {
                    Ok(CachedVerdict {
                        verdict: r.get(0)?,
                        reason: r.get(1)?,
                        confidence: r.get(2)?,
                        layer: r.get(3)?,
                        created: r.get(4)?,
                        ttl_secs: r.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(nova_err)
            .map(|opt| opt.filter(|v| now_ts < v.created + v.ttl_secs))
        })
    }

    pub fn verdict_cache_put(
        &self,
        key: &str,
        verdict: &str,
        reason: &str,
        confidence: f64,
        layer: &str,
        ttl_secs: i64,
    ) -> NovaResult<()> {
        self.write(|c| {
            c.execute(
                "INSERT INTO verdict_cache (cache_key, verdict, reason, confidence, layer, created, ttl_secs)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(cache_key) DO UPDATE SET
                    verdict = excluded.verdict, reason = excluded.reason,
                    confidence = excluded.confidence, layer = excluded.layer,
                    created = excluded.created, ttl_secs = excluded.ttl_secs",
                rusqlite::params![key, verdict, reason, confidence, layer, now(), ttl_secs],
            )
            .map(|_| ()).map_err(nova_err)
        })
    }

    /// Drop expired rows (called from the daily maintenance task).
    pub fn verdict_cache_cleanup(&self, now_ts: i64) -> NovaResult<usize> {
        self.write(|c| {
            c.execute(
                "DELETE FROM verdict_cache WHERE created + ttl_secs < ?1",
                rusqlite::params![now_ts],
            )
            .map_err(nova_err)
        })
    }

    /// Hit-rate instrumentation (README perf numbers). Counts lookups that
    /// found a live row vs. misses, from the counters table.
    pub fn verdict_cache_stats(&self) -> NovaResult<(u64, u64)> {
        self.read(|c| {
            let hits = c
                .query_row(
                    "SELECT COALESCE((SELECT value FROM counters WHERE name = 'vc_hits'), 0)",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(nova_err)?;
            let misses = c
                .query_row(
                    "SELECT COALESCE((SELECT value FROM counters WHERE name = 'vc_misses'), 0)",
                    [],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(nova_err)?;
            Ok((hits as u64, misses as u64))
        })
    }

    pub fn verdict_cache_record_hit(&self, hit: bool) -> NovaResult<()> {
        let name = if hit { "vc_hits" } else { "vc_misses" };
        self.write(|c| {
            c.execute(
                "CREATE TABLE IF NOT EXISTS counters (name TEXT PRIMARY KEY, value INTEGER NOT NULL)",
                [],
            )
            .map(|_| ())
            .map_err(nova_err)?;
            c.execute(
                "INSERT INTO counters (name, value) VALUES (?1, 1)
                 ON CONFLICT(name) DO UPDATE SET value = value + 1",
                rusqlite::params![name],
            )
            .map(|_| ()).map_err(nova_err)
        })
    }
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn nova_err(e: rusqlite::Error) -> nova_core::NovaError {
    nova_core::NovaError::Storage(e.to_string())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn store() -> Store {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("v.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        store
    }

    #[test]
    fn ttl_expiry_and_stats() {
        let s = store();
        // put() stamps rows with the REAL clock; the test clock must sit
        // near it so "within TTL" and "beyond TTL" behave as intended.
        let t0 = chrono::Utc::now().timestamp();
        s.verdict_cache_put("rep:abc", "allow", "", 0.0, "L2-reputation", 3600)
            .unwrap_or_else(|e| panic!("{e}"));

        // Within TTL: hit.
        let v = s.verdict_cache_get("rep:abc", t0 + 100).unwrap_or_else(|e| panic!("{e}"));
        assert!(v.is_some());
        s.verdict_cache_record_hit(true).unwrap_or_else(|e| panic!("{e}"));

        // Beyond TTL: expired, treated as a miss and cleaned up.
        assert!(s
            .verdict_cache_get("rep:abc", t0 + 7200)
            .unwrap_or_else(|e| panic!("{e}"))
            .is_none());
        s.verdict_cache_record_hit(false).unwrap_or_else(|e| panic!("{e}"));

        let removed = s.verdict_cache_cleanup(t0 + 14_400).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(removed, 1);

        let (hits, misses) = s.verdict_cache_stats().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((hits, misses), (1, 1));
    }
}
