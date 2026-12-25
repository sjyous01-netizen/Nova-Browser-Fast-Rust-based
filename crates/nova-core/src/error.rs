//! Error taxonomy for the whole workspace. Library crates use thiserror
//! enums; `anyhow` is allowed only in the `nova` binary crate.

use thiserror::Error;

/// Top-level error enum shared across crates. Each variant carries enough
/// context to be logged usefully and rendered as a user-facing message in the
/// UI without string matching.
#[derive(Debug, Error)]
pub enum NovaError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("storage error: {0}")]
    Storage(String),

    #[error("network error: {0}")]
    Network(String),

    #[error("shield error: {0}")]
    Shield(String),

    #[error("vault error: {0}")]
    Vault(String),

    #[error("download error: {0}")]
    Download(String),

    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    #[error("invalid input: {0}")]
    InvalidInput(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("toml parse error: {0}")]
    Toml(String),

    #[error("url parse error: {0}")]
    UrlParse(#[from] url::ParseError),
}

pub type NovaResult<T> = Result<T, NovaError>;

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    #[test]
    fn error_display_is_stable() {
        let e = NovaError::InvalidUrl("bad host".into());
        assert_eq!(e.to_string(), "invalid URL: bad host");
    }
}
