//! Error types for `oxssh-rich`.

use thiserror::Error;

/// Convenience result alias for `oxssh-rich`.
pub type Result<T> = std::result::Result<T, RichError>;

/// Errors produced by `OxAppTransport v1` framing, object spooling, ordered
/// splicing, and local IPC sessions.
#[derive(Debug, Error)]
pub enum RichError {
    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Unexpected EOF while reading a frame or completing a handshake.
    #[error("unexpected EOF on rich transport stream")]
    UnexpectedEof,

    /// Protocol version mismatch in frame header or handshake.
    #[error("unsupported OxAppTransport version {got} (expected {expected})")]
    UnsupportedVersion { got: u8, expected: u8 },

    /// Unknown binary record type tag.
    #[error("unknown rich record type tag: 0x{0:02x}")]
    UnknownRecordType(u8),

    /// Frame body exceeded [`crate::protocol::MAX_RICH_RECORD_BYTES`].
    #[error("rich record size {len} exceeds maximum {max} bytes")]
    RecordTooLarge { len: usize, max: usize },

    /// Frame body was shorter than required for its header or fields.
    #[error("truncated rich record: expected at least {expected} bytes, got {actual}")]
    TruncatedFrame { expected: usize, actual: usize },

    /// Frame contained unparsed trailing bytes after the payload.
    #[error("rich record contained {count} unexpected trailing bytes")]
    TrailingBytes { count: usize },

    /// String field was not valid UTF-8 or exceeded length limits.
    #[error("invalid UTF-8 string in rich record: {0}")]
    InvalidUtf8(String),

    /// Invalid discriminant tag for an enum or boolean/option field.
    #[error("invalid {kind} tag: 0x{tag:02x}")]
    InvalidEnumTag { kind: &'static str, tag: u8 },

    /// Dependency violated the strict acyclic DAG invariant (`dep < obj_id`).
    #[error("invalid DAG dependency for object {obj_id}: dependency {dep} must be < {obj_id}")]
    InvalidDagDependency { obj_id: u64, dep: u64 },

    /// Dependency list exceeded [`crate::protocol::MAX_OBJECT_DEPS`].
    #[error("dependency list length {count} exceeds maximum {max}")]
    TooManyDependencies { count: usize, max: usize },

    /// Feature list exceeded [`crate::protocol::MAX_ACCEPT_FEATURES`].
    #[error("feature list length {count} exceeds maximum {max}")]
    TooManyFeatures { count: usize, max: usize },

    /// Invalid record field or arithmetic overflow.
    #[error("invalid field value: {0}")]
    InvalidField(String),

    /// Referenced object does not exist in the spool or splice table.
    #[error("object {0} not found")]
    ObjectNotFound(u64),

    /// Attempted to open an object ID that already exists.
    #[error("object {0} already exists")]
    ObjectAlreadyExists(u64),

    /// Attempted to mutate an object that has already been finalized.
    #[error("object {0} is already finalized")]
    ObjectAlreadyFinalized(u64),

    /// Referenced object was explicitly aborted.
    #[error("object {obj_id} aborted: {reason}")]
    ObjectAborted { obj_id: u64, reason: String },

    /// RAM + disk spool quota would be exceeded by the requested write.
    #[error("spool quota exceeded: requested {requested} bytes, available {available} of {quota}")]
    SpoolQuotaExceeded {
        requested: u64,
        available: u64,
        quota: u64,
    },

    /// Streaming Zstd decompression failed or frame was truncated.
    #[error("decompression failed: {0}")]
    DecompressionFailed(String),

    /// Decompressed output breached max byte limit or expansion ratio limit.
    #[error(
        "decompression bomb rejected: decompressed {decompressed} bytes from {compressed} compressed bytes (limits: max_bytes={max_bytes}, max_ratio={max_ratio}x)"
    )]
    DecompressionBomb {
        decompressed: u64,
        compressed: u64,
        max_bytes: u64,
        max_ratio: u32,
    },

    /// Final BLAKE3 digest did not match the declared digest.
    #[error("BLAKE3 integrity mismatch for object {obj_id}")]
    IntegrityMismatch {
        obj_id: u64,
        expected: [u8; 32],
        actual: [u8; 32],
    },

    /// Final byte length did not match the declared `total_len`.
    #[error("length mismatch for object {obj_id}: expected {expected} bytes, got {actual}")]
    LengthMismatch {
        obj_id: u64,
        expected: u64,
        actual: u64,
    },

    /// Requested byte range lies outside the object's verified bounds.
    #[error(
        "range [{offset}..+{len}) out of bounds for object {obj_id} (available length {available})"
    )]
    RangeOutOfBounds {
        obj_id: u64,
        offset: u64,
        len: u64,
        available: u64,
    },

    /// Object is missing bytes in the requested or required range.
    #[error("object {obj_id} is missing bytes in range [{offset}..+{len})")]
    MissingObjectRange { obj_id: u64, offset: u64, len: u64 },

    /// Peer declined the rich transport handshake.
    #[error("rich transport handshake declined: {reason}")]
    HandshakeDeclined { reason: String },

    /// First record on the IPC stream was neither `Accept` nor `Decline`.
    #[error("unexpected handshake record: {got}")]
    UnexpectedHandshakeRecord { got: &'static str },

    /// Attempted to consume more TX credit than currently available.
    #[error("insufficient TX credit: requested {requested} bytes, available {available}")]
    InsufficientCredit { requested: u64, available: u64 },

    /// Local IPC session or internal actor channel closed.
    #[error("rich IPC session closed")]
    ChannelClosed,

    /// Peer credentials or socket directory permissions failed verification.
    #[error("permission denied: {0}")]
    PermissionDenied(String),

    /// Protocol state machine violation.
    #[error("protocol violation: {0}")]
    ProtocolViolation(String),
}
