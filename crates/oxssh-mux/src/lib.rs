//! OpenSSH-compatible `ControlMaster` / `ControlPath` / `ControlPersist`
//! connection multiplexer built as a pure zero-lock Tokio actor.
//!
//! - Zero locks (`Mutex` / `RwLock` are never used anywhere in this crate).
//! - `#![forbid(unsafe_code)]` across every module.
//! - Cross-platform IPC: Unix domain sockets with `0700` parent directories,
//!   `0600` socket mode, stale socket cleanup, and `peer_cred` UID verification
//!   on Unix; local-only named pipes on Windows.

#![forbid(unsafe_code)]

mod ipc;

pub mod client;
pub mod master;
pub mod protocol;

pub use client::{
    ControlClient, ControlPathParams, MasterCheckInfo, MuxSessionReader, MuxSessionStream,
    MuxSessionWriter, OpenSessionRequest, resolve_control_path, resolve_control_path_full,
};
pub use master::{
    BackendCmd, BackendSessionIo, ChannelMuxBackend, ControlMasterActor, ControlMasterConfig,
    ControlMasterHandle, ControlPersist, MasterExitReason, MasterStatus, MuxBackend,
    SessionInputEvent, SessionOpenParams, SessionOutputEvent,
};
pub use protocol::{
    ActiveForwardInfo, FRAME_HEADER_LEN, ForwardId, MuxClientFrame, MuxRequest, MuxResponse,
    MuxServerFrame, PtySpec,
};
