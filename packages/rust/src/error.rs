use thiserror::Error;

/// Canonical protocol errors for CALCK v1.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CalckError {
    #[error("INVALID_TOKEN_FORMAT: {0}")]
    InvalidTokenFormat(String),

    #[error("INVALID_SIGNATURE")]
    InvalidSignature,

    #[error("REPLAY_DETECTED: seq {0} already seen")]
    ReplayDetected(u64),

    #[error("OUT_OF_WINDOW: seq {0} is outside sliding window")]
    OutOfWindow(u64),

    #[error("EPOCH_MISMATCH: expected {expected}, got {got}")]
    EpochMismatch { expected: u64, got: u64 },

    #[error("BODY_HASH_MISMATCH")]
    BodyHashMismatch,

    #[error("TIMESTAMP_EXPIRED")]
    TimestampExpired,
}

impl CalckError {
    /// Returns the canonical error code string defined in ERRORS.md.
    pub fn code(&self) -> &'static str {
        match self {
            CalckError::InvalidTokenFormat(_) => "INVALID_TOKEN_FORMAT",
            CalckError::InvalidSignature => "INVALID_SIGNATURE",
            CalckError::ReplayDetected(_) => "REPLAY_DETECTED",
            CalckError::OutOfWindow(_) => "OUT_OF_WINDOW",
            CalckError::EpochMismatch { .. } => "EPOCH_MISMATCH",
            CalckError::BodyHashMismatch => "BODY_HASH_MISMATCH",
            CalckError::TimestampExpired => "TIMESTAMP_EXPIRED",
        }
    }
}
