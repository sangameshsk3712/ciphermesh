use thiserror::Error;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("storage error: {0}")]
    Storage(#[from] rusqlite::Error),

    #[error("encryption error: {0}")]
    Crypto(String),

    #[error("invalid loopback socket address: {0}")]
    InvalidAddress(#[from] std::net::AddrParseError),

    #[error("network I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}
