//! nova-discover: the Discover feed engine.
//! Geo (1 call/7 days, cached) → registry lookup → aggregate (15min
//! jittered, ETag, ≤6 concurrent) → dedup → trending (Trends RSS + local
//! Jaccard virality) → cached items for instant new-tab render.

pub mod aggregator;
pub mod geo;
pub mod registry;
pub mod trending;

pub use aggregator::{refresh_all, Aggregator};
pub use geo::{detect_country, GeoSource};
pub use registry::{feeds_for_country, CATEGORIES};
pub use trending::{compute_trending, TrendingItem};
