//! Suggestion pipeline: history + bookmarks + internal pages + search.
//! Search-engine network suggestions are fetched by nova-ui (async) and
//! merged last; this module owns the synchronous core so the dropdown
//! renders instantly from local data.

use crate::classify::{classify, InputType};
use nova_core::config::{NovaConfig, SearchEngine};
use nova_storage::Store;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum SuggestionKind {
    History { visit_count: i64, last_visit: i64 },
    Bookmark { folder: Option<String> },
    Search { engine: String },
    Internal { description: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Suggestion {
    /// What to show as the primary line.
    pub title: String,
    /// Secondary line (URL or detail).
    pub detail: String,
    /// What navigating this suggestion loads.
    pub target: String,
    pub kind: SuggestionKind,
}

/// Internal pages offered by the omnibox.
const INTERNAL_PAGES: &[(&str, &str)] = &[
    ("nova://newtab", "Discover & Feeds"),
    ("nova://settings", "Settings"),
    ("nova://threat-monitor", "Threat Monitor"),
    ("nova://vault", "Password Vault"),
    ("nova://downloads", "Downloads"),
    ("nova://history", "History"),
    ("nova://bookmarks", "Bookmarks"),
];

/// Build suggestions for the current input. `limit` caps the total; history
/// and bookmarks dominate because they are what users actually revisit.
pub fn suggest(store: &Store, cfg: &NovaConfig, input: &str, limit: u32) -> Vec<Suggestion> {
    let mut out = Vec::new();
    let query = input.trim();
    if query.is_empty() || limit == 0 {
        return out;
    }

    // 1) History matches (FTS when available).
    if let Ok(hits) = store.history_search(query, limit) {
        for h in hits {
            out.push(Suggestion {
                title: if h.title.is_empty() { h.url.clone() } else { h.title.clone() },
                detail: h.url.clone(),
                target: h.url.clone(),
                kind: SuggestionKind::History {
                    visit_count: h.visit_count,
                    last_visit: h.last_visit,
                },
            });
        }
    }

    // 2) Bookmark matches.
    if let Ok(bms) = store.bookmarks_search(query) {
        for b in bms {
            // Skip when the same URL is already suggested from history.
            if out.iter().any(|s| s.target == b.url) {
                continue;
            }
            out.push(Suggestion {
                title: b.title.clone(),
                detail: b.url.clone(),
                target: b.url.clone(),
                kind: SuggestionKind::Bookmark { folder: None },
            });
        }
    }

    // 3) Internal pages (prefix match on path or description).
    let lower = query.to_lowercase();
    for (path, desc) in INTERNAL_PAGES {
        if path.to_lowercase().contains(&lower) || desc.to_lowercase().contains(&lower) {
            out.push(Suggestion {
                title: (*path).to_string(),
                detail: (*desc).to_string(),
                target: (*path).to_string(),
                kind: SuggestionKind::Internal { description: (*desc).to_string() },
            });
        }
    }

    // 4) Search fallback — first for plain searches, last for URL-ish text.
    let search_suggestion = |engines: &[SearchEngine]| -> Option<Suggestion> {
        engines.iter().find(|e| e.is_default).or_else(|| engines.first()).map(|e| Suggestion {
            title: format!("Search \"{query}\""),
            detail: e.name.clone(),
            target: crate::engines::render_search_url(e, query),
            kind: SuggestionKind::Search { engine: e.name.clone() },
        })
    };
    match classify(query) {
        InputType::Search(_) => {
            if let Some(s) = search_suggestion(&cfg.search_engines) {
                out.insert(0, s);
            }
        }
        _ => {
            if let Some(s) = search_suggestion(&cfg.search_engines) {
                out.push(s);
            }
        }
    }

    out.truncate(limit as usize);
    out
}

/// Fetch OpenSearch-style JSON suggestions from an engine (network, async).
/// Returns decoded strings; failures produce an empty vec — suggestions are
/// always best-effort.
pub async fn fetch_engine_suggestions(
    client: &reqwest::Client,
    engine: &SearchEngine,
    query: &str,
) -> Vec<String> {
    let Some(url_tpl) = &engine.suggest_url else {
        return Vec::new();
    };
    let url = url_tpl.replace("{query}", &query.replace(' ', "+"));
    let Ok(resp) = client.get(&url).send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    // Common formats: ["query", ["s1", "s2"]] (Google/Bing/DDG list form)
    // or Firefox's richer form. Parse defensively.
    let Ok(text) = resp.text().await else {
        return Vec::new();
    };
    let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
        return Vec::new();
    };
    json.as_array()
        .and_then(|arr| arr.get(1))
        .and_then(|v| v.as_array())
        .map(|items| items.iter().filter_map(|i| i.as_str().map(str::to_string)).collect())
        .unwrap_or_default()
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn setup() -> (Store, NovaConfig) {
        let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("{e}"));
        let store = Store::open(&dir.path().join("sugg.db")).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(dir);
        store
            .history_add("https://rust-lang.org/learn", "rust-lang.org", "Learn Rust", "allow")
            .unwrap_or_else(|e| panic!("{e}"));
        store
            .history_add(
                "https://news.ycombinator.com/",
                "news.ycombinator.com",
                "Hacker News",
                "allow",
            )
            .unwrap_or_else(|e| panic!("{e}"));
        store
            .bookmark_add("https://doc.rust-lang.org/std/", "Rust std docs", None, &[])
            .unwrap_or_else(|e| panic!("{e}"));
        let cfg = NovaConfig::default().with_default_engines();
        (store, cfg)
    }

    #[test]
    fn history_and_bookmark_suggestions() {
        let (store, cfg) = setup();
        let sugg = suggest(&store, &cfg, "rust", 10);
        let targets: Vec<&str> = sugg.iter().map(|s| s.target.as_str()).collect();
        assert!(targets.contains(&"https://rust-lang.org/learn"), "{sugg:?}");
        assert!(targets.contains(&"https://doc.rust-lang.org/std/"), "{sugg:?}");
        assert!(
            sugg.iter().any(|s| matches!(s.kind, SuggestionKind::History { .. })),
            "history kind missing"
        );
    }

    #[test]
    fn search_first_for_plain_query() {
        let (store, cfg) = setup();
        let sugg = suggest(&store, &cfg, "how to boil eggs", 10);
        assert!(!sugg.is_empty());
        assert!(matches!(sugg[0].kind, SuggestionKind::Search { .. }), "{sugg:?}");
    }

    #[test]
    fn internal_page_match() {
        let (store, cfg) = setup();
        let sugg = suggest(&store, &cfg, "settings", 10);
        assert!(
            sugg.iter().any(|s| s.target == "nova://settings"
                && matches!(s.kind, SuggestionKind::Internal { .. })),
            "{sugg:?}"
        );
    }

    #[test]
    fn empty_input_no_suggestions() {
        let (store, cfg) = setup();
        assert!(suggest(&store, &cfg, "", 10).is_empty());
    }
}
