//! Unified error type for OxSSH.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, OxError>;

#[derive(Debug, Error)]
pub enum OxError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("frame exceeds maximum allowed size ({actual} > {max})")]
    FrameTooLarge { actual: usize, max: usize },

    #[error("cryptography error: {0}")]
    Crypto(String),

    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("host key verification failed: {0}")]
    HostKeyMismatch(String),

    #[error("replay detected or expired 0-RTT token: {0}")]
    ReplayRejected(String),

    #[error("duplicate redundant handshake attempt (benign)")]
    DuplicateHandshake,

    #[error("rate limited or penalized peer: {0}")]
    RateLimited(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("permission denied: {0}")]
    PermissionDenied(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("unsupported on this platform or mode: {0}")]
    Unsupported(String),

    #[error("session not found or expired: {0}")]
    SessionNotFound(String),

    #[error("actor closed: {0}")]
    ActorClosed(String),

    #[error("timeout: {0}")]
    Timeout(String),
}
