//! Generic, tool-agnostic `OxAppTransport v1` local IPC protocol, Mode 1 ordered
//! `SPLICE` reassembler, Mode 2 `Deliver` record framing, and quota-bounded
//! RAM-to-disk object spool.
//!
//! Architectural invariants:
//! - `#![forbid(unsafe_code)]` across every module.
//! - Zero locks (single-owner Tokio actors and lock-free channels only).
//! - Completely agnostic to the calling CLI tool (`nix`, `rsync`, `tar`, `sftp`,
//!   `borg`, or any custom pipeline).

#![forbid(unsafe_code)]

pub mod bridge;
pub mod error;
pub mod ipc;
pub mod protocol;
pub mod splice;
pub mod spool;

pub use error::{Result, RichError};
#[cfg(unix)]
pub use ipc::{
    PrivateUnixListener, bind_private_unix_socket, connect_unix_socket, unix_socketpair,
};
pub use ipc::{
    AcceptInfo, CreditGate, CreditSnapshot, ObjectCommit, RichIpcConfig, RichIpcReceiver,
    RichIpcSender, RichIpcSession, SessionStats,
};
pub use protocol::{
    APP_TRANSPORT_VERSION, MAX_ACCEPT_FEATURES, MAX_OBJECT_DEPS, MAX_RICH_PAYLOAD_BYTES,
    MAX_RICH_RECORD_BYTES, MAX_STRING_BYTES, MAX_ZSTD_FRAME_SIZE, ObjectCodec, ObjectDeliveryMode,
    RICH_CAPABILITY_QUERY_LINE, RICH_ENV_DISABLE, RICH_ENV_FD, RICH_ENV_SOCK,
    RICH_FRAME_HEADER_BYTES, RICH_FRAME_PREFIX_BYTES, RichFrame, RichRecord, decode_rich_frame,
    decode_rich_frame_with_prefix, encode_rich_frame, encode_rich_frame_into,
    parse_capability_query_line, read_rich_record, validate_dag_deps, validate_record_wire_size,
    write_rich_frame, write_rich_record,
};
pub use splice::SpliceEngine;
pub use spool::{BoundedObjectSpool, ObjectSummary, SpoolConfig, SpoolStats, compress_zstd_frames};
