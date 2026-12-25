//! nova-network: browser networking that is NOT the webview traffic itself.
//!
//! The webview handles page loads; this crate owns everything Nova does
//! with sockets directly: DNS-over-HTTPS resolution (with blocklist
//! checking), the downloads manager (pause/resume/ranges), and a shared
//! reqwest client factory that applies proxy + DoH + UA policy so every
//! Nova-originated request behaves consistently.

pub mod client;
pub mod doh;
pub mod downloader;

pub use client::build_client;
pub use doh::{DohResolver, DohStatus};
pub use downloader::{DownloadHandle, DownloadManager, DownloadState};
