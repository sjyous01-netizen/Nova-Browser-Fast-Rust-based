//! Append-only threat log. Every shield decision lands here within
//! milliseconds of being made; the Threat Monitor dashboard reads it live
//! and the weekly summary is computed from the same table.

use crate::Store;
use nova_core::NovaResult;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatLogEntry {
    pub id: i64,
    pub timestamp: i64,
    pub url: String,
    pub host: String,
    pub layer: String,
    pub action: String,
    pub reason: String,
    pub confidence: f64,
}

/// Aggregated numbers for the weekly summary screen.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ThreatSummary {
    pub total_events: i64,
    pub blocked: i64,
    pub warned: i64,
    pub reported: i64,
    pub top_threat_hosts: Vec<(String, i64)>,
    pub by_layer: std::collections::BTreeMap<String, i64>,
}

impl Store {
    pub fn threat_log_insert(&self, entry: &ThreatLogEntry) -> NovaResult<()> {
        self.write(|c| {
            c.execute(
                "INSERT INTO threat_log (timestamp, url, host, layer, action, reason, confidence)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    entry.timestamp,
                    entry.url,
                    entry.host,
                    entry.layer,
                    entry.action,
                    entry.reason,
                    entry.confidence
                ],
            )
            .map(|_| ())
            .map_err(nova_err)
        })
    }

    pub fn threat_log_recent(&self, limit: u32) -> NovaResult<Vec<ThreatLogEntry>> {
        self.read(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT id, timestamp, url, host, layer, action, reason, confidence
                     FROM threat_log ORDER BY id DESC LIMIT ?1",
                )
                .map_err(nova_err)?;
            let rows = stmt
                .query_map(rusqlite::params![limit], |r| {
                    Ok(ThreatLogEntry {
                        id: r.get(0)?,
                        timestamp: r.get(1)?,
                        url: r.get(2)?,
                        host: r.get(3)?,
                        layer: r.get(4)?,
                        action: r.get(5)?,
                        reason: r.get(6)?,
                        confidence: r.get(7)?,
                    })
                })
                .map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    /// Events for one URL (block page "history for this site").
    pub fn threat_log_for_host(&self, host: &str, limit: u32) -> NovaResult<Vec<ThreatLogEntry>> {
        self.read(|c| {
            let mut stmt = c
                .prepare(
                    "SELECT id, timestamp, url, host, layer, action, reason, confidence
                     FROM threat_log WHERE host = ?1 ORDER BY id DESC LIMIT ?2",
                )
                .map_err(nova_err)?;
            let rows = stmt
                .query_map(rusqlite::params![host, limit], |r| {
                    Ok(ThreatLogEntry {
                        id: r.get(0)?,
                        timestamp: r.get(1)?,
                        url: r.get(2)?,
                        host: r.get(3)?,
                        layer: r.get(4)?,
                        action: r.get(5)?,
                        reason: r.get(6)?,
                        confidence: r.get(7)?,
                    })
                })
                .map_err(nova_err)?;
            rows.collect::<Result<Vec<_>, _>>().map_err(nova_err)
        })
    }

    /// Blocked/warned events within the last `days` days, aggregated for
    /// the weekly summary.
    pub fn threat_summary(&self, days: u32) -> NovaResult<ThreatSummary> {
        let since = now() - (days as i64) * 86_400;
        self.read(|c| {
            // Single-row aggregate: one query instead of four.
            let (total, blocked, warned, reported) = c
                .query_row(
                    "SELECT
                        COUNT(*) FILTER (WHERE action IN ('block','warn','reported')),
                        COUNT(*) FILTER (WHERE action = 'block'),
                        COUNT(*) FILTER (WHERE action = 'warn'),
                        COUNT(*) FILTER (WHERE action = 'reported')
                     FROM threat_log WHERE timestamp >= ?1",
                    rusqlite::params![since],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .map_err(nova_err)?;
            let mut summary = ThreatSummary {
                total_events: total,
                blocked,
                warned,
                reported,
                ..ThreatSummary::default()
            };

            let mut stmt = c
                .prepare(
                    "SELECT host, COUNT(*) AS n FROM threat_log
                     WHERE timestamp >= ?1 AND action IN ('block','warn')
                     GROUP BY host ORDER BY n DESC LIMIT 10",
                )
                .map_err(nova_err)?;
            let rows = stmt
                .query_map(rusqlite::params![since], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .map_err(nova_err)?;
            for row in rows {
                let row = row.map_err(nova_err)?;
                summary.top_threat_hosts.push(row);
            }

            let mut stmt = c
                .prepare(
                    "SELECT layer, COUNT(*) FROM threat_log
                     WHERE timestamp >= ?1 AND action IN ('block','warn') GROUP BY layer",
                )
                .map_err(nova_err)?;
            let rows = stmt
                .query_map(rusqlite::params![since], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .map_err(nova_err)?;
            for row in rows {
                let (layer, n) = row.map_err(nova_err)?;
                summary.by_layer.insert(layer, n);
            }
            Ok(summary)
        })
    }

    /// Is this host already flagged recently? Used by the vault to refuse
    /// autofill on repeat-offender domains without re-running the pipeline.
    pub fn threat_host_is_flagged(&self, host: &str) -> NovaResult<bool> {
        self.read(|c| {
            let n = c
                .query_row(
                    "SELECT COUNT(*) FROM threat_log
                     WHERE host = ?1 AND action = 'block' AND timestamp >= ?2",
                    rusqlite::params![host, now() - 7 * 86_400],
                    |r| r.get::<_, i64>(0),
                )
                .map_err(nova_err)?;
            Ok(n > 0)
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
        let store = Store::open(&dir.path().join("t.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        store
    }

    fn entry(host: &str, action: &str, layer: &str) -> ThreatLogEntry {
        ThreatLogEntry {
            id: 0,
            timestamp: now(),
            url: format!("https://{host}/login"),
            host: host.into(),
            layer: layer.into(),
            action: action.into(),
            reason: "test".into(),
            confidence: 0.9,
        }
    }

    #[test]
    fn log_recent_summary_flagged() {
        let s = store();
        s.threat_log_insert(&entry("evil.top", "block", "L1-list"))
            .unwrap_or_else(|e| panic!("{e}"));
        s.threat_log_insert(&entry("evil.top", "warn", "L3-heuristic"))
            .unwrap_or_else(|e| panic!("{e}"));
        s.threat_log_insert(&entry("ok.com", "allow", "L2-reputation"))
            .unwrap_or_else(|e| panic!("{e}"));

        let recent = s.threat_log_recent(10).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(recent.len(), 3);

        let sum = s.threat_summary(7).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(sum.total_events, 2); // allow not counted
        assert_eq!(sum.blocked, 1);
        assert_eq!(sum.warned, 1);
        assert_eq!(sum.top_threat_hosts[0].0, "evil.top");
        assert_eq!(sum.by_layer.get("L1-list"), Some(&1));

        assert!(s.threat_host_is_flagged("evil.top").unwrap_or_else(|e| panic!("{e}")));
        assert!(!s.threat_host_is_flagged("ok.com").unwrap_or_else(|e| panic!("{e}")));
    }
}
