//! Geo cache: ONE IP-geolocation call per 7 days, ever. No continuous
//! tracking, no repeated pings — the spec is explicit about this and so is
//! the Settings > Discover privacy note.

use crate::Store;
use nova_core::NovaResult;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

pub const GEO_TTL_SECS: i64 = 7 * 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoResult {
    pub country: String, // ISO-3166 alpha-2, uppercase
    pub fetched_at: i64,
    pub source: String,
}

impl Store {
    pub fn geo_get(&self, now_ts: i64) -> NovaResult<Option<GeoResult>> {
        self.read(|c| {
            c.query_row("SELECT country, fetched_at, source FROM geo_cache LIMIT 1", [], |r| {
                Ok(GeoResult { country: r.get(0)?, fetched_at: r.get(1)?, source: r.get(2)? })
            })
            .optional()
            .map_err(nova_err)
            .map(|opt| opt.filter(|g| now_ts - g.fetched_at < GEO_TTL_SECS))
        })
    }

    pub fn geo_set(&self, country: &str, source: &str) -> NovaResult<()> {
        let country = country.trim().to_uppercase();
        if country.len() != 2 {
            return Err(nova_core::NovaError::InvalidInput("country must be ISO alpha-2".into()));
        }
        self.write(|c| {
            c.execute("DELETE FROM geo_cache", []).map_err(nova_err)?;
            c.execute(
                "INSERT INTO geo_cache (country, fetched_at, source) VALUES (?1, ?2, ?3)",
                rusqlite::params![country, now(), source],
            )
            .map(|_| ())
            .map_err(nova_err)
        })
    }

    pub fn geo_clear(&self) -> NovaResult<()> {
        self.write(|c| c.execute("DELETE FROM geo_cache", []).map(|_| ()).map_err(nova_err))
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

    #[test]
    fn geo_ttl_roundtrip() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let s = Store::open(&dir.path().join("geo.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);

        let now = chrono::Utc::now().timestamp();
        assert!(s.geo_get(now).unwrap_or_else(|e| panic!("{e}")).is_none());
        s.geo_set("in", "ipwho.is").unwrap_or_else(|e| panic!("{e}"));
        let g =
            s.geo_get(now).unwrap_or_else(|e| panic!("{e}")).unwrap_or_else(|| panic!("missing"));
        assert_eq!(g.country, "IN");
        assert_eq!(g.source, "ipwho.is");

        // Expired after 7 days: query with a clock 7d+10s past the write.
        let future = chrono::Utc::now().timestamp() + GEO_TTL_SECS + 10;
        assert!(s.geo_get(future).unwrap_or_else(|e| panic!("{e}")).is_none());

        // Invalid input rejected.
        assert!(s.geo_set("INDIA", "x").is_err());

        s.geo_clear().unwrap_or_else(|e| panic!("{e}"));
        assert!(s.geo_get(now).unwrap_or_else(|e| panic!("{e}")).is_none());
    }
}
