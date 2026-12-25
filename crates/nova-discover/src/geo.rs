//! Geo country detection: ONE call to ipwho.is, cached 7 days. Manual
//! override in settings always wins. No repeated tracking.

use nova_storage::Store;
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoSource {
    Cache,
    ManualOverride,
    Lookup,
}

#[derive(Debug, Deserialize)]
struct IpWhoResponse {
    success: bool,
    #[serde(default)]
    country_code: String,
}

/// Resolve the effective country: override > fresh cache > lookup.
/// Lookup failures return "GLOBAL" (English/global feeds) — never an error
/// that blocks the feed.
pub async fn detect_country(
    store: &Store,
    client: &reqwest::Client,
    override_country: Option<&str>,
    geo_enabled: bool,
) -> (String, GeoSource) {
    if let Some(code) = override_country.filter(|c| c.len() == 2) {
        return (code.to_uppercase(), GeoSource::ManualOverride);
    }
    let now = chrono::Utc::now().timestamp();
    if let Ok(Some(cached)) = store.geo_get(now) {
        return (cached.country, GeoSource::Cache);
    }
    if !geo_enabled {
        return ("GLOBAL".into(), GeoSource::Cache);
    }
    // ONE lookup, 3s budget.
    let country = match tokio::time::timeout(std::time::Duration::from_secs(3), async {
        let resp = client.get("https://ipwho.is/").send().await.ok()?;
        let json: IpWhoResponse = resp.json().await.ok()?;
        json.success.then_some(json.country_code)
    })
    .await
    {
        Ok(Some(code)) if code.len() == 2 => code.to_uppercase(),
        _ => "GLOBAL".to_string(),
    };
    if country != "GLOBAL" {
        store.geo_set(&country, "ipwho.is").ok();
    }
    (country, GeoSource::Lookup)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn override_wins_and_no_lookup() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("g.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        let client = reqwest::Client::new();
        let (c, src) = detect_country(&store, &client, Some("in"), true).await;
        assert_eq!(c, "IN");
        assert_eq!(src, GeoSource::ManualOverride);
    }

    #[tokio::test]
    async fn geo_disabled_defaults_global() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("g2.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        let client = reqwest::Client::new();
        let (c, _) = detect_country(&store, &client, None, false).await;
        assert_eq!(c, "GLOBAL");
    }
}
