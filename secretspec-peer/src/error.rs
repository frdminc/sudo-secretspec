use thiserror::Error;

/// Library errors for Phase 1. Protocol error kinds are mapped in Phase 2.
#[derive(Debug, Error)]
pub enum Error {
    #[error("{0}")]
    Message(String),

    #[error("conflict on item {item}: {heads} heads")]
    Conflict { item: String, heads: usize },

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("policy conflict: concurrent policy_set heads; resolve before read/write grants")]
    PolicyConflict,

    #[error("invalid envelope: {0}")]
    InvalidEnvelope(String),

    #[error("unknown format version {0}")]
    UnknownFormat(u8),

    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("crypto: {0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn msg(message: impl Into<String>) -> Self {
        Self::Message(message.into())
    }

    pub fn envelope(message: impl Into<String>) -> Self {
        Self::InvalidEnvelope(message.into())
    }

    pub fn crypto(message: impl Into<String>) -> Self {
        Self::Crypto(message.into())
    }
}
