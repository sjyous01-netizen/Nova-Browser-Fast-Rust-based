//! nova-omnibox: unified URL/search classification + suggestions.
//!
//! The omnibox must decide, in microseconds and with zero network on the
//! classification path, whether typed text is a URL, a search, or an
//! internal page. Suggestions then blend history hits, bookmarks,
//! search-engine suggestions (async) and internal pages.

pub mod classify;
pub mod engines;
pub mod suggest;

pub use classify::{classify, InputType};
pub use engines::{render_search_url, SearchEngineRegistry};
pub use suggest::{suggest, Suggestion, SuggestionKind};
