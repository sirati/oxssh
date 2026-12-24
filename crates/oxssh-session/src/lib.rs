//! Persistent detached sessions, byte-offset replay ring buffers, reconnectable
//! forward stream buffers, and built-in pure-Rust SFTP v3 server for OxSSH.
//!
//! - [`ring`]: Byte-offset-indexed [`OutputRingBuffer`] and zip-bomb-bounded
//!   zstd compression helpers.
//! - [`holder`]: Single-owner [`SessionHolder`] actor (PTY or piped child +
//!   ring buffer + `seq`-deduplicated input + idle timeout + cross-platform
//!   local IPC server) and lock-free [`SessionRegistryActor`] /
//!   [`SessionRegistryHandle`] with surviving-session discovery across daemon
//!   restarts.
//! - [`forward_buf`]: Sequence-numbered, byte-offset-acked
//!   [`ReconnectableStreamBuffer`] and zero-lock actor handle for TCP/Unix/Agent
//!   forwarding (`-L`, `-R`, `-D`, `-A`).
//! - [`sftp`]: Pure-Rust async [`InternalSftpServer`] speaking SFTP v3 with
//!   optional `read_only`, `umask`, `start_dir`, and lexical + symlink-safe
//!   `root_jail` confinement.
//!
//! Zero locks (`Mutex`/`RwLock`), zero `unsafe` code.

#![forbid(unsafe_code)]

pub mod forward_buf;
pub mod holder;
pub mod ring;
pub mod sftp;

pub use forward_buf::{
    DEFAULT_FORWARD_BUFFER_BYTES, DEFAULT_FORWARD_IDLE_TIMEOUT_SECS, InboundDelivery,
    ReconnectableStreamBuffer, ReconnectableStreamHandle, StreamBufferConfig, StreamBufferSnapshot,
    StreamChunk, StreamFrame, StreamResumeState,
};
pub use holder::{
    AttachAuth, BoundNestedSocket, DirectSurvivalEndpoint, MAX_NESTED_IPC_FRAME_BYTES,
    MAX_SESSION_DATA_CHUNK, NestedHopEntry, ScreenDiffChunk, SessionAttachment, SessionCommand,
    SessionConfig, SessionDataChunk, SessionEvent, SessionHolder, SessionHolderHandle, SessionInfo,
    SessionProcess, SessionRegistryActor, SessionRegistryHandle, apply_linux_user_runtime_env,
    bind_nested_socket, default_sessions_dir, generate_resume_secret, generate_session_id,
    parse_session_id_hex, prepare_nested_sock_path, session_ipc_path,
};
#[cfg(target_os = "linux")]
pub use holder::apply_linux_user_runtime_env_with_base;
pub use oxssh_platform::ForegroundProcessInfo;
pub use oxssh_term::ScreenSnapshot;
pub use ring::{
    DEFAULT_MAX_DECOMPRESSED_BYTES, DEFAULT_ZSTD_LEVEL, OutputRingBuffer, compress_output,
    compress_output_with_level, decompress_output, maybe_compress_output,
};
pub use sftp::{
    DEFAULT_MAX_OPEN_HANDLES, DEFAULT_MAX_READ_LEN, FileAttrs, InternalSftpServer,
    MAX_PIPELINED_OPS, MAX_SFTP_READ_LEN, SFTP_BULK_OP_ACQUIRE, SFTP_BULK_OP_RELEASE,
    SFTP_BULK_TOKEN_LEN, SFTP_EXT_FSYNC, SFTP_EXT_OXSSH_BULK, SFTP_EXT_POSIX_RENAME,
    SFTP_PROTOCOL_VERSION, SftpBulkDirection, SftpBulkExtRequest, SftpBulkLeaseEvent,
    SftpBulkLeaseHook, SftpBulkLeaseReply, SftpBulkLeaseRequest, SftpBulkRevokeReason, SftpConfig,
    SftpErr,
};
