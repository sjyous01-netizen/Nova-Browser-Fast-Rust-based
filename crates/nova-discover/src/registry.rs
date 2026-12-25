//! Feed registry: ISO country → 7 categories → RSS URLs. 20+ countries
//! curated + GLOBAL fallback. User custom sources merge on top.

use include_dir::{include_dir, Dir};
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub static REGISTRY_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/registry");

pub const CATEGORIES: &[(&str, &str)] = &[
    ("top", "Top News"),
    ("tech", "Technology"),
    ("business", "Business & Finance"),
    ("sports", "Sports"),
    ("entertainment", "Entertainment"),
    ("science", "Science & Space"),
    ("health", "Health & Fitness"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedDef {
    pub name: String,
    pub url: String,
    #[serde(default = "default_country")]
    pub country: String,
    pub category: String,
}
fn default_country() -> String {
    "GLOBAL".into()
}

static REGISTRY: Lazy<HashMap<String, Vec<FeedDef>>> = Lazy::new(|| {
    let mut map: HashMap<String, Vec<FeedDef>> = HashMap::new();
    for f in REGISTRY_DIR.files() {
        if f.path().extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        if let Ok(text) = std::str::from_utf8(f.contents()) {
            if let Ok(feeds) = serde_json::from_str::<Vec<FeedDef>>(text) {
                for feed in feeds {
                    let key = feed.country.to_uppercase();
                    map.entry(key).or_default().push(feed);
                }
            }
        }
    }
    map
});

/// Feeds for a country: country feeds first, then GLOBAL fallback, plus
/// the user's custom sources for that country code.
pub fn feeds_for_country(
    country: &str,
    custom: &[nova_core::config::CustomFeedSource],
) -> Vec<FeedDef> {
    let country = country.to_uppercase();
    let mut out: Vec<FeedDef> = REGISTRY.get(&country).cloned().unwrap_or_default();
    out.extend(REGISTRY.get("GLOBAL").cloned().unwrap_or_default());
    for c in custom {
        out.push(FeedDef {
            name: c.name.clone(),
            url: c.url.clone(),
            country: country.clone(),
            category: c.category.clone(),
        });
    }
    out
}

pub fn registry_countries() -> Vec<String> {
    let mut c: Vec<String> = REGISTRY.keys().filter(|k| k.as_str() != "GLOBAL").cloned().collect();
    c.sort();
    c
}

pub fn feed_count(country: &str) -> usize {
    REGISTRY.get(&country.to_uppercase()).map_or(0, |v| v.len())
}

/// OPML export of every source for a country (incl. GLOBAL).
pub fn export_opml(country: &str) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<opml version=\"2.0\">\n<body>\n",
    );
    for (id, label) in CATEGORIES {
        out.push_str(&format!("  <outline text=\"{label}\">\n"));
        for f in feeds_for_country(country, &[]) {
            if f.category == *id {
                out.push_str(&format!(
                    "    <outline type=\"rss\" text=\"{}\" xmlUrl=\"{}\"/>\n",
                    f.name, f.url
                ));
            }
        }
        out.push_str("  </outline>\n");
    }
    out.push_str("</body>\n</opml>\n");
    out
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn registry_has_20plus_countries() {
        let countries = registry_countries();
        assert!(countries.len() >= 20, "got {} countries", countries.len());
        for expected in [
            "IN", "US", "GB", "DE", "FR", "BR", "JP", "KR", "AE", "SA", "AU", "CA", "NG", "ZA",
            "ID", "PH", "PK", "BD", "MX", "RU",
        ] {
            assert!(countries.contains(&expected.to_string()), "missing {expected}");
        }
    }

    #[test]
    fn every_country_has_all_categories() {
        for c in registry_countries() {
            let feeds = feeds_for_country(&c, &[]);
            let cats: std::collections::HashSet<&str> =
                feeds.iter().map(|f| f.category.as_str()).collect();
            for (id, _) in CATEGORIES {
                assert!(cats.contains(id), "{c} missing category {id}");
            }
        }
    }

    #[test]
    fn global_fallback_for_unknown_country() {
        let feeds = feeds_for_country("XX", &[]);
        assert!(!feeds.is_empty(), "GLOBAL fallback must cover unknown countries");
    }

    #[test]
    fn custom_sources_merge() {
        let custom = vec![nova_core::config::CustomFeedSource {
            category: "tech".into(),
            url: "https://my.blog/rss".into(),
            name: "My Blog".into(),
        }];
        let feeds = feeds_for_country("IN", &custom);
        assert!(feeds.iter().any(|f| f.url == "https://my.blog/rss"));
    }

    #[test]
    fn opml_is_wellformed() {
        let opml = export_opml("IN");
        assert!(opml.starts_with("<?xml"));
        assert!(opml.contains("xmlUrl="));
        assert!(opml.ends_with("</opml>\n"));
    }
}
