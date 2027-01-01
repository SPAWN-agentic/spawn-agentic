use thiserror::Error;

#[derive(Debug, Error)]
pub enum WraithError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("tamper detected: {0}")]
    Tamper(String),
    #[error("action refused: {0}")]
    Refused(String),
    #[error("Run as administrator for this.")]
    AdminRequired,
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("validation error: {0}")]
    Validation(String),
    #[error("signature error: {0}")]
    Signature(String),
    #[error("ai error: {0}")]
    Ai(String),
}

pub type Result<T> = std::result::Result<T, WraithError>;
