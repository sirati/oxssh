//! Built-in pure-Rust async SFTP v3 server (`InternalSftpServer`).
//!
//! Speaks standard SFTP v3 (`draft-ietf-secsh-filexfer-02` + OpenSSH
//! `posix-rename@openssh.com` extension) over any `AsyncRead + AsyncWrite`
//! stream (or split reader/writer pair), with optional:
//! - `read_only`: rejects all mutating operations with `SSH_FX_PERMISSION_DENIED`,
//! - `umask`: enforces permission masks on newly created files and directories,
//! - `start_dir`: starting directory returned by `REALPATH "."` / `""`,
//! - `root_jail`: descriptor-based Linux confinement that
//!   strictly rejects `..` traversals and symlink escapes outside the jail.
//!
//! Zero locks, zero `unsafe` code.

pub mod bulk;
#[cfg(target_os = "linux")]
mod jail;

use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, BytesMut};
use oxssh_core::{MAX_FRAME_BYTES, OxError, Result};
use rand::TryRngCore;
use tokio::fs::{OpenOptions, ReadDir};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

// ---------------------------------------------------------------------------
// SFTP v3 Wire Constants (`draft-ietf-secsh-filexfer-02`)
// ---------------------------------------------------------------------------

pub const SFTP_PROTOCOL_VERSION: u32 = 3;

pub const SSH_FXP_INIT: u8 = 1;
pub const SSH_FXP_VERSION: u8 = 2;
pub const SSH_FXP_OPEN: u8 = 3;
pub const SSH_FXP_CLOSE: u8 = 4;
pub const SSH_FXP_READ: u8 = 5;
pub const SSH_FXP_WRITE: u8 = 6;
pub const SSH_FXP_LSTAT: u8 = 7;
pub const SSH_FXP_FSTAT: u8 = 8;
pub const SSH_FXP_SETSTAT: u8 = 9;
pub const SSH_FXP_FSETSTAT: u8 = 10;
pub const SSH_FXP_OPENDIR: u8 = 11;
pub const SSH_FXP_READDIR: u8 = 12;
pub const SSH_FXP_REMOVE: u8 = 13;
pub const SSH_FXP_MKDIR: u8 = 14;
pub const SSH_FXP_RMDIR: u8 = 15;
pub const SSH_FXP_REALPATH: u8 = 16;
pub const SSH_FXP_STAT: u8 = 17;
pub const SSH_FXP_RENAME: u8 = 18;
pub const SSH_FXP_READLINK: u8 = 19;
pub const SSH_FXP_SYMLINK: u8 = 20;

pub const SSH_FXP_STATUS: u8 = 101;
pub const SSH_FXP_HANDLE: u8 = 102;
pub const SSH_FXP_DATA: u8 = 103;
pub const SSH_FXP_NAME: u8 = 104;
pub const SSH_FXP_ATTRS: u8 = 105;

pub const SSH_FXP_EXTENDED: u8 = 200;
pub const SSH_FXP_EXTENDED_REPLY: u8 = 201;

// Status codes
pub const SSH_FX_OK: u32 = 0;
pub const SSH_FX_EOF: u32 = 1;
pub const SSH_FX_NO_SUCH_FILE: u32 = 2;
pub const SSH_FX_PERMISSION_DENIED: u32 = 3;
pub const SSH_FX_FAILURE: u32 = 4;
pub const SSH_FX_BAD_MESSAGE: u32 = 5;
pub const SSH_FX_NO_CONNECTION: u32 = 6;
pub const SSH_FX_CONNECTION_LOST: u32 = 7;
pub const SSH_FX_OP_UNSUPPORTED: u32 = 8;

// Open flags
pub const SSH_FXF_READ: u32 = 0x0000_0001;
pub const SSH_FXF_WRITE: u32 = 0x0000_0002;
pub const SSH_FXF_APPEND: u32 = 0x0000_0004;
pub const SSH_FXF_CREAT: u32 = 0x0000_0008;
pub const SSH_FXF_TRUNC: u32 = 0x0000_0010;
pub const SSH_FXF_EXCL: u32 = 0x0000_0020;

// File attribute flags
pub const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
pub const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0000_0002;
pub const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;
pub const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0000_0008;
pub const SSH_FILEXFER_ATTR_EXTENDED: u32 = 0x8000_0000;

/// Default maximum open file + directory handles per SFTP session.
pub const DEFAULT_MAX_OPEN_HANDLES: usize = 256;

/// Maximum bytes returned in a single `SSH_FXP_READ` response (1 MiB).
pub const MAX_SFTP_READ_LEN: usize = 1024 * 1024;

/// Default maximum bytes returned in a single `SSH_FXP_READ` response (1 MiB).
pub const DEFAULT_MAX_READ_LEN: usize = MAX_SFTP_READ_LEN;

/// Maximum number of concurrent pipelined `SSH_FXP_READ` / `SSH_FXP_WRITE` operations per session.
pub const MAX_PIPELINED_OPS: usize = 32;

/// SFTP v3 extension name for OpenSSH atomic overwrite rename.
pub const SFTP_EXT_POSIX_RENAME: &str = "posix-rename@openssh.com";

/// SFTP v3 extension name for OpenSSH file sync.
pub const SFTP_EXT_FSYNC: &str = "fsync@openssh.com";

/// SFTP v3 extension name for OxSSH bulk sidecar handle leasing.
pub const SFTP_EXT_OXSSH_BULK: &str = "oxssh-bulk@oxssh.dev";

/// Open a file and try to acquire a unidirectional lease in one request.
pub(super) const OPEN_V3: &str = "oxssh-open-lease@oxssh.dev";

/// Sub-operation byte for `oxssh-bulk@oxssh.dev`: acquire an exclusive bulk lease.
pub const SFTP_BULK_OP_ACQUIRE: u8 = 1;

/// Sub-operation byte for `oxssh-bulk@oxssh.dev`: release an active bulk lease.
pub const SFTP_BULK_OP_RELEASE: u8 = 2;

/// Fixed byte length of a bulk transfer lease token.
pub const SFTP_BULK_TOKEN_LEN: usize = 16;

/// Maximum directory entries returned per `SSH_FXP_READDIR` response.
const READDIR_BATCH_SIZE: usize = 64;

/// Maximum incoming SFTP packet size (capped to `MAX_FRAME_BYTES` = 4 MiB).
const MAX_SFTP_PACKET_BYTES: usize = MAX_FRAME_BYTES;

/// Direction of an `oxssh-bulk@oxssh.dev` sidecar file transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SftpBulkDirection {
    /// Client downloads file bytes from server (`SSH_FXF_READ` required).
    Download = 0,
    /// Client uploads file bytes to server (`SSH_FXF_WRITE` required, blocked in `read_only` mode).
    Upload = 1,
}

impl SftpBulkDirection {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> std::result::Result<Self, SftpErr> {
        match v {
            0 => Ok(Self::Download),
            1 => Ok(Self::Upload),
            other => Err(SftpErr::bad_message(format!(
                "invalid oxssh-bulk direction byte {other}"
            ))),
        }
    }
}

/// Wire request body for `SSH_FXP_EXTENDED("oxssh-bulk@oxssh.dev")` (following `ext_name`).
#[derive(Clone, PartialEq, Eq)]
pub enum SftpBulkExtRequest {
    /// Acquire an exclusive bulk lease for an open `handle` and/or `path`.
    Acquire {
        /// Existing open SFTP file handle, or empty string to open + lease `path` directly.
        handle: String,
        /// Optional target path (if non-empty, validated through `resolve_path` and matched to `handle`).
        path: String,
        direction: SftpBulkDirection,
        expected_size: u64,
    },
    /// Release a previously acquired bulk lease so normal SFTP I/O can resume on `handle`.
    Release {
        handle: String,
        transfer_token: [u8; SFTP_BULK_TOKEN_LEN],
    },
}

impl std::fmt::Debug for SftpBulkExtRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Acquire {
                handle,
                path,
                direction,
                expected_size,
            } => f
                .debug_struct("Acquire")
                .field("handle", handle)
                .field("path", path)
                .field("direction", direction)
                .field("expected_size", expected_size)
                .finish(),
            Self::Release { handle, .. } => f
                .debug_struct("Release")
                .field("handle", handle)
                .finish_non_exhaustive(),
        }
    }
}

impl SftpBulkExtRequest {
    /// Encode the extension payload (after `id` and `"oxssh-bulk@oxssh.dev"`).
    pub fn encode(&self, out: &mut BytesMut) {
        match self {
            Self::Acquire {
                handle,
                path,
                direction,
                expected_size,
            } => {
                out.put_u8(SFTP_BULK_OP_ACQUIRE);
                put_bytes(out, handle.as_bytes());
                put_bytes(out, path.as_bytes());
                out.put_u8(direction.as_u8());
                out.put_u64(*expected_size);
            }
            Self::Release {
                handle,
                transfer_token,
            } => {
                out.put_u8(SFTP_BULK_OP_RELEASE);
                put_bytes(out, handle.as_bytes());
                put_bytes(out, transfer_token);
            }
        }
    }

    /// Decode the extension payload (after `id` and `"oxssh-bulk@oxssh.dev"`).
    pub fn decode(cur: &mut WireReader<'_>) -> std::result::Result<Self, SftpErr> {
        let op = cur.read_u8()?;
        match op {
            SFTP_BULK_OP_ACQUIRE => {
                let handle = cur.read_string()?;
                let path = cur.read_string()?;
                let direction = SftpBulkDirection::from_u8(cur.read_u8()?)?;
                let expected_size = cur.read_u64()?;
                Ok(Self::Acquire {
                    handle,
                    path,
                    direction,
                    expected_size,
                })
            }
            SFTP_BULK_OP_RELEASE => {
                let handle = cur.read_string()?;
                let token_slice = cur.read_bytes()?;
                if token_slice.len() != SFTP_BULK_TOKEN_LEN {
                    return Err(SftpErr::bad_message(format!(
                        "invalid bulk transfer token length {} (expected {SFTP_BULK_TOKEN_LEN})",
                        token_slice.len()
                    )));
                }
                let mut transfer_token = [0u8; SFTP_BULK_TOKEN_LEN];
                transfer_token.copy_from_slice(token_slice);
                Ok(Self::Release {
                    handle,
                    transfer_token,
                })
            }
            other => Err(SftpErr::bad_message(format!(
                "unknown oxssh-bulk operation {other}"
            ))),
        }
    }
}

/// Serialized reply returned inside `SSH_FXP_EXTENDED_REPLY` for an `oxssh-bulk@oxssh.dev` acquire.
#[derive(Clone, PartialEq, Eq)]
pub struct SftpBulkLeaseReply {
    pub transfer_token: [u8; SFTP_BULK_TOKEN_LEN],
    pub handle: String,
    /// Validated canonical path (virtual jailed path when `root_jail` is configured, never leaking host paths).
    pub canonical_path: String,
    pub file_size: u64,
    pub direction: SftpBulkDirection,
}

impl std::fmt::Debug for SftpBulkLeaseReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SftpBulkLeaseReply")
            .field("handle", &self.handle)
            .field("canonical_path", &self.canonical_path)
            .field("file_size", &self.file_size)
            .field("direction", &self.direction)
            .finish_non_exhaustive()
    }
}

impl SftpBulkLeaseReply {
    pub fn encode(&self, out: &mut BytesMut) {
        put_bytes(out, &self.transfer_token);
        put_bytes(out, self.handle.as_bytes());
        put_bytes(out, self.canonical_path.as_bytes());
        out.put_u64(self.file_size);
        out.put_u8(self.direction.as_u8());
    }

    pub fn decode(cur: &mut WireReader<'_>) -> std::result::Result<Self, SftpErr> {
        let token_slice = cur.read_bytes()?;
        if token_slice.len() != SFTP_BULK_TOKEN_LEN {
            return Err(SftpErr::bad_message(format!(
                "invalid bulk lease token length {} (expected {SFTP_BULK_TOKEN_LEN})",
                token_slice.len()
            )));
        }
        let mut transfer_token = [0u8; SFTP_BULK_TOKEN_LEN];
        transfer_token.copy_from_slice(token_slice);
        let handle = cur.read_string()?;
        let canonical_path = cur.read_string()?;
        let file_size = cur.read_u64()?;
        let direction = SftpBulkDirection::from_u8(cur.read_u8()?)?;
        Ok(Self {
            transfer_token,
            handle,
            canonical_path,
            file_size,
            direction,
        })
    }
}

/// Reason an exclusive SFTP bulk handle lease was revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SftpBulkRevokeReason {
    /// Client explicitly released the lease via `oxssh-bulk@oxssh.dev`.
    Released,
    /// Client closed the file handle via `SSH_FXP_CLOSE`.
    HandleClosed,
    /// The SFTP session disconnected while the lease was active.
    SessionDisconnected,
}

/// Validated bulk lease request delivered to an external bulk sidecar coordinator via [`SftpBulkLeaseHook`].
#[derive(Debug, Clone)]
pub struct SftpBulkLeaseRequest {
    pub handle: String,
    /// Perform I/O on this descriptor, never by reopening the name.
    pub file: Arc<std::fs::File>,
    /// Informational name only. The directory entry may already have changed.
    pub canonical_path: PathBuf,
    /// Client-facing validated virtual path (safe to send back over the wire).
    pub virtual_path: String,
    pub file_size: u64,
    pub expected_size: u64,
    pub direction: SftpBulkDirection,
    /// Lock-free cancellation watch that flips to `true` immediately when the lease is revoked.
    pub revoked_rx: watch::Receiver<bool>,
}

/// Event sent to a registered [`SftpBulkLeaseHook`] actor.
pub enum SftpBulkLeaseEvent {
    /// Acquire a bulk transfer token for a validated, exclusively leased handle.
    Acquire {
        request: SftpBulkLeaseRequest,
        reply: oneshot::Sender<std::result::Result<[u8; SFTP_BULK_TOKEN_LEN], SftpErr>>,
    },
    /// Notification that an active bulk lease was revoked on release, `SSH_FXP_CLOSE`, or disconnect.
    Revoke {
        transfer_token: [u8; SFTP_BULK_TOKEN_LEN],
        handle: String,
        canonical_path: PathBuf,
        reason: SftpBulkRevokeReason,
    },
}

impl std::fmt::Debug for SftpBulkLeaseEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Acquire { request, .. } => f.debug_tuple("Acquire").field(request).finish(),
            Self::Revoke {
                handle,
                canonical_path,
                reason,
                ..
            } => f
                .debug_struct("Revoke")
                .field("handle", handle)
                .field("canonical_path", canonical_path)
                .field("reason", reason)
                .finish_non_exhaustive(),
        }
    }
}

/// Optional lock-free hook connecting [`InternalSftpServer`] to a session's bulk sidecar actor.
#[derive(Debug, Clone)]
pub struct SftpBulkLeaseHook {
    tx: mpsc::Sender<SftpBulkLeaseEvent>,
}

impl SftpBulkLeaseHook {
    pub fn new(tx: mpsc::Sender<SftpBulkLeaseEvent>) -> Self {
        Self { tx }
    }

    pub fn channel(capacity: usize) -> (Self, mpsc::Receiver<SftpBulkLeaseEvent>) {
        let (tx, rx) = mpsc::channel(capacity.max(8));
        (Self { tx }, rx)
    }

    pub fn sender(&self) -> &mpsc::Sender<SftpBulkLeaseEvent> {
        &self.tx
    }
}

/// SFTP v3 `ATTRS` structure.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileAttrs {
    pub size: Option<u64>,
    pub uid_gid: Option<(u32, u32)>,
    pub permissions: Option<u32>,
    pub atime_mtime: Option<(u32, u32)>,
    pub extended: Vec<(String, Vec<u8>)>,
}

impl FileAttrs {
    pub fn from_metadata(meta: &std::fs::Metadata) -> Self {
        let size = Some(meta.len());

        #[cfg(unix)]
        let (uid_gid, permissions) = {
            use std::os::unix::fs::MetadataExt;
            (Some((meta.uid(), meta.gid())), Some(meta.mode()))
        };

        #[cfg(not(unix))]
        let (uid_gid, permissions) = {
            let mode = if meta.is_dir() {
                0o040_755
            } else if meta.file_type().is_symlink() {
                0o120_777
            } else if meta.permissions().readonly() {
                0o100_444
            } else {
                0o100_644
            };
            (Some((0, 0)), Some(mode))
        };

        let atime = meta
            .accessed()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
            .unwrap_or(0);
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
            .unwrap_or(0);

        Self {
            size,
            uid_gid,
            permissions,
            atime_mtime: Some((atime, mtime)),
            extended: Vec::new(),
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        let mut flags = 0u32;
        if self.size.is_some() {
            flags |= SSH_FILEXFER_ATTR_SIZE;
        }
        if self.uid_gid.is_some() {
            flags |= SSH_FILEXFER_ATTR_UIDGID;
        }
        if self.permissions.is_some() {
            flags |= SSH_FILEXFER_ATTR_PERMISSIONS;
        }
        if self.atime_mtime.is_some() {
            flags |= SSH_FILEXFER_ATTR_ACMODTIME;
        }
        if !self.extended.is_empty() {
            flags |= SSH_FILEXFER_ATTR_EXTENDED;
        }

        out.put_u32(flags);
        if let Some(size) = self.size {
            out.put_u64(size);
        }
        if let Some((uid, gid)) = self.uid_gid {
            out.put_u32(uid);
            out.put_u32(gid);
        }
        if let Some(perm) = self.permissions {
            out.put_u32(perm);
        }
        if let Some((atime, mtime)) = self.atime_mtime {
            out.put_u32(atime);
            out.put_u32(mtime);
        }
        if !self.extended.is_empty() {
            out.put_u32(self.extended.len() as u32);
            for (k, v) in &self.extended {
                put_bytes(out, k.as_bytes());
                put_bytes(out, v);
            }
        }
    }

    pub fn decode(cur: &mut WireReader<'_>) -> std::result::Result<Self, SftpErr> {
        let flags = cur.read_u32()?;
        let size = if flags & SSH_FILEXFER_ATTR_SIZE != 0 {
            Some(cur.read_u64()?)
        } else {
            None
        };
        let uid_gid = if flags & SSH_FILEXFER_ATTR_UIDGID != 0 {
            let uid = cur.read_u32()?;
            let gid = cur.read_u32()?;
            Some((uid, gid))
        } else {
            None
        };
        let permissions = if flags & SSH_FILEXFER_ATTR_PERMISSIONS != 0 {
            Some(cur.read_u32()?)
        } else {
            None
        };
        let atime_mtime = if flags & SSH_FILEXFER_ATTR_ACMODTIME != 0 {
            let atime = cur.read_u32()?;
            let mtime = cur.read_u32()?;
            Some((atime, mtime))
        } else {
            None
        };
        let mut extended = Vec::new();
        if flags & SSH_FILEXFER_ATTR_EXTENDED != 0 {
            let count = cur.read_u32()? as usize;
            if count > 256 {
                return Err(SftpErr::bad_message("too many extended attributes"));
            }
            for _ in 0..count {
                let k = cur.read_string()?;
                let v = cur.read_bytes()?.to_vec();
                extended.push((k, v));
            }
        }
        Ok(Self {
            size,
            uid_gid,
            permissions,
            atime_mtime,
            extended,
        })
    }
}

/// Configuration for [`InternalSftpServer`].
#[derive(Debug, Clone)]
pub struct SftpConfig {
    /// Initial working directory returned for `REALPATH ""` / `"."`.
    pub start_dir: PathBuf,
    /// Optional descriptor-based confinement. Requires Linux openat2 and
    /// trusted procfs at /proc/self/fd. Other platforms reject this option. Every
    /// path operation is strictly confined inside `root_jail` and any `..` or
    /// symlink escape attempt fails with `SSH_FX_PERMISSION_DENIED`.
    pub root_jail: Option<PathBuf>,
    /// When `true`, rejects all write/create/delete/rename/mkdir/rmdir/setstat/symlink operations.
    pub read_only: bool,
    /// Optional permission mask applied to newly created files and directories (e.g. `Some(0o027)`).
    pub umask: Option<u32>,
    /// Maximum concurrently open file/directory handles per SFTP session.
    pub max_open_handles: usize,
    /// Maximum bytes returned per `SSH_FXP_READ` response.
    pub max_read_len: usize,
    /// Optional lock-free hook invoked when a client requests an `oxssh-bulk@oxssh.dev` handle lease.
    pub bulk_lease_hook: Option<SftpBulkLeaseHook>,
}

impl SftpConfig {
    pub fn new(start_dir: impl Into<PathBuf>) -> Self {
        Self {
            start_dir: start_dir.into(),
            root_jail: None,
            read_only: false,
            umask: None,
            max_open_handles: DEFAULT_MAX_OPEN_HANDLES,
            max_read_len: DEFAULT_MAX_READ_LEN,
            bulk_lease_hook: None,
        }
    }

    pub fn with_root_jail(mut self, jail: impl Into<PathBuf>) -> Self {
        self.root_jail = Some(jail.into());
        self
    }

    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    pub fn with_umask(mut self, umask: u32) -> Self {
        self.umask = Some(umask);
        self
    }

    pub fn with_bulk_lease_hook(mut self, hook: SftpBulkLeaseHook) -> Self {
        self.bulk_lease_hook = Some(hook);
        self
    }
}

/// Pure-Rust async SFTP v3 subsystem server.
///
/// Immutable configuration after construction — spawn/serve any number of
/// SFTP streams with zero shared locks.
#[derive(Debug, Clone)]
pub struct InternalSftpServer {
    canonical_start_dir: PathBuf,
    canonical_jail: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    jail: Option<Arc<jail::Jail>>,
    /// Components of `canonical_start_dir` relative to `canonical_jail` when jailed.
    jailed_start_rel: Vec<String>,
    read_only: bool,
    #[cfg_attr(not(unix), allow(dead_code))]
    umask: Option<u32>,
    max_open_handles: usize,
    max_read_len: usize,
    bulk_lease_hook: Option<SftpBulkLeaseHook>,
}

impl InternalSftpServer {
    /// Construct and validate a new [`InternalSftpServer`].
    pub fn new(config: SftpConfig) -> Result<Self> {
        let canonical_jail = match config.root_jail {
            Some(ref jail) => {
                let canon = std::fs::canonicalize(jail)?;
                if !canon.is_dir() {
                    return Err(OxError::Config(format!(
                        "SFTP root_jail {} is not a directory",
                        canon.display()
                    )));
                }
                Some(canon)
            }
            None => None,
        };

        let canonical_start_dir = if let Some(ref jail) = canonical_jail {
            let start = std::fs::canonicalize(&config.start_dir).unwrap_or_else(|_| jail.clone());
            if start.starts_with(jail) && start.is_dir() {
                start
            } else {
                jail.clone()
            }
        } else {
            let start = std::fs::canonicalize(&config.start_dir)?;
            if !start.is_dir() {
                return Err(OxError::Config(format!(
                    "SFTP start_dir {} is not a directory",
                    start.display()
                )));
            }
            start
        };

        let jailed_start_rel = if let Some(ref jail) = canonical_jail {
            canonical_start_dir
                .strip_prefix(jail)
                .unwrap_or_else(|_| Path::new(""))
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect()
        } else {
            Vec::new()
        };

        #[cfg(not(target_os = "linux"))]
        if canonical_jail.is_some() {
            return Err(OxError::Config(
                "SFTP root_jail requires Linux openat2".into(),
            ));
        }
        Ok(Self {
            canonical_start_dir,
            #[cfg(target_os = "linux")]
            jail: canonical_jail
                .as_deref()
                .zip(config.root_jail.as_deref())
                .map(|(name, configured)| jail::Jail::new(configured, name))
                .transpose()?
                .map(Arc::new),
            canonical_jail,
            jailed_start_rel,
            read_only: config.read_only,
            umask: config.umask,
            max_open_handles: config.max_open_handles.max(1),
            max_read_len: config.max_read_len.clamp(1024, MAX_SFTP_PACKET_BYTES - 64),
            bulk_lease_hook: config.bulk_lease_hook,
        })
    }

    /// Serve a complete SFTP v3 session over any combined `AsyncRead + AsyncWrite` stream.
    pub async fn serve<S>(&self, stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (reader, writer) = tokio::io::split(stream);
        self.serve_split(reader, writer).await
    }

    /// Serve an SFTP v3 session over a split `(AsyncRead, AsyncWrite)` pair
    /// (e.g., QUIC `(RecvStream, SendStream)`) with pipelined concurrent `READ`/`WRITE`
    /// execution (up to [`MAX_PIPELINED_OPS`] = 32 in-flight operations) and zero locks.
    pub async fn serve_split<R, W>(&self, reader: R, writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        self.serve_with_driver(reader, writer, None).await
    }

    async fn serve_with_driver<R, W>(
        &self,
        mut reader: R,
        mut writer: W,
        driver: Option<&quinn_bulk::BulkSidecarDriver>,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut state = SftpSessionState::new(self);
        state.driver = driver;
        let mut pkt_reader = PacketReader::new();
        let mut pkt_writer = PacketWriter::new();

        let Some((pkt_type, payload)) = pkt_reader.read_next(&mut reader).await? else {
            return Ok(());
        };
        if pkt_type != SSH_FXP_INIT {
            return Err(OxError::Protocol(format!(
                "expected SSH_FXP_INIT (1), got packet type {pkt_type}"
            )));
        }
        let mut cur = WireReader::new(&payload);
        let _client_version = cur
            .read_u32()
            .map_err(|e| OxError::Protocol(format!("malformed SSH_FXP_INIT: {}", e.message)))?;

        // Reply with `SSH_FXP_VERSION` (3) + advertised extensions.
        let mut version_body = build_version_response();
        if let Some(driver) = driver {
            put_bytes(&mut version_body, bulk::RANGES.as_bytes());
            put_bytes(&mut version_body, bulk::RANGES_VERSION);
            if bulk::pipeline_depth(driver) > 1 {
                put_bytes(&mut version_body, bulk::RANGES_V3.as_bytes());
                put_bytes(&mut version_body, b"3");
                if let Ok((_, cwd)) = self.resolve_path(".", true) {
                    put_bytes(&mut version_body, bulk::CWD_V3);
                    put_bytes(&mut version_body, cwd.as_bytes());
                }
                put_bytes(&mut version_body, OPEN_V3.as_bytes());
                put_bytes(&mut version_body, b"1");
                state.open_lease_enabled = true;
            }
        }
        pkt_writer.enqueue(SSH_FXP_VERSION, &version_body)?;
        pkt_writer.flush_all(&mut writer).await?;

        let mut pipeline = bulk::RangePipeline::default();
        let mut in_flight: JoinSet<InFlightResult> = JoinSet::new();
        let mut pending_barrier: Option<(u8, Vec<u8>)> = None;
        let mut reader_eof = false;

        loop {
            // The extension reply and the download must start together. Waiting
            // for CommitAck before returning the reply adds a full RTT per burst.
            if let Some((id, data)) = state.pending_download.take() {
                pkt_writer.flush_all(&mut writer).await?;
                let driver =
                    driver.ok_or_else(|| OxError::Protocol("missing SFTP sidecar".into()))?;
                bulk::send_download(driver, id, data).await?;
            }
            if in_flight.is_empty()
                && let Some((pkt_type, payload)) = pending_barrier.as_ref()
            {
                if pipeline.dispatch(&mut state, *pkt_type, payload, &mut pkt_writer)? {
                    pending_barrier = None;
                    continue;
                }
                if pipeline.is_empty() {
                    let (resp_type, resp_body) = state.dispatch_barrier(*pkt_type, payload).await;
                    pending_barrier = None;
                    pkt_writer.enqueue(resp_type, &resp_body)?;
                    continue;
                }
            }

            if reader_eof
                && pending_barrier.is_none()
                && in_flight.is_empty()
                && pipeline.is_empty()
                && pkt_writer.is_empty()
            {
                break;
            }

            let can_read = !reader_eof
                && pending_barrier.is_none()
                && pipeline.has_capacity()
                && in_flight.len() < MAX_PIPELINED_OPS
                && pkt_writer.pending_packets() < MAX_PIPELINED_OPS * 2;

            tokio::select! {
                biased;

                completed = pipeline.complete(), if !pipeline.is_empty() => {
                    if let Some(body) = completed? {
                        pkt_writer.enqueue(SSH_FXP_EXTENDED_REPLY, &body)?;
                    }
                }

                Some(join_res) = in_flight.join_next(), if !in_flight.is_empty() => {
                    let completed = join_res
                        .map_err(|e| OxError::Protocol(format!("SFTP I/O task panicked: {e}")))?;
                    state.finish_in_flight_op(completed.op_id);
                    pkt_writer.enqueue(completed.resp_type, &completed.resp_body)?;
                }

                write_res = pkt_writer.drive_write(&mut writer), if !pkt_writer.is_empty() => {
                    write_res?;
                }

                read_res = pkt_reader.read_next(&mut reader), if can_read => {
                    match read_res? {
                        Some(packet) if !pipeline.is_empty() => {
                            // Only another disjoint v3 range may bypass active
                            // work. CLOSE, RELEASE, fsync and ordinary I/O wait.
                            pending_barrier = Some(packet);
                        }
                        Some((pkt_type, payload)) => {
                            match state.try_start_pipelined(pkt_type, &payload, &mut in_flight) {
                                DispatchOutcome::Spawned => {}
                                DispatchOutcome::Immediate(resp_type, resp_body) => {
                                    pkt_writer.enqueue(resp_type, &resp_body)?;
                                }
                                DispatchOutcome::NeedsBarrier => {
                                    pending_barrier = Some((pkt_type, payload));
                                }
                            }
                        }
                        None => {
                            reader_eof = true;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// The returned host name is informational and must never authorize I/O.
    /// Resolve a client-supplied SFTP path into a host path and client-facing
    /// virtual display path, strictly enforcing `root_jail` against both `..`
    /// traversal and symlink escapes.
    pub fn resolve_path(
        &self,
        raw_path: &str,
        follow_final_symlink: bool,
    ) -> std::result::Result<(PathBuf, String), SftpErr> {
        if raw_path.contains('\0') {
            return Err(SftpErr::permission_denied("path contains NUL byte"));
        }

        if let Some(ref jail) = self.canonical_jail {
            self.resolve_jailed_path(jail, raw_path, follow_final_symlink)
        } else {
            self.resolve_unjailed_path(raw_path, follow_final_symlink)
        }
    }

    fn resolve_jailed_path(
        &self,
        jail: &Path,
        raw_path: &str,
        follow_final_symlink: bool,
    ) -> std::result::Result<(PathBuf, String), SftpErr> {
        let components = self.lexical_jailed_components(raw_path, &self.jailed_start_rel)?;
        let real = self.resolve_components(jail, &components, follow_final_symlink)?;
        let virtual_path = host_to_virtual_path(jail, &real)?;
        Ok((real, virtual_path))
    }

    #[cfg(target_os = "linux")]
    fn resolve_components(
        &self,
        jail: &Path,
        components: &[String],
        follow: bool,
    ) -> std::result::Result<PathBuf, SftpErr> {
        let root = self
            .jail
            .as_ref()
            .ok_or_else(|| SftpErr::permission_denied("missing jail"))?;
        if file_id(&std::fs::symlink_metadata(jail).map_err(SftpErr::from_io)?)
            != root.identity().map_err(SftpErr::from_io)?
        {
            return Err(SftpErr::permission_denied("root jail changed"));
        }
        root.resolve(components, follow)
    }
    #[cfg(not(target_os = "linux"))]
    fn resolve_components(
        &self,
        _: &Path,
        _: &[String],
        _: bool,
    ) -> std::result::Result<PathBuf, SftpErr> {
        Err(SftpErr::unsupported("root jail unavailable"))
    }

    async fn metadata(&self, path: &Path, follow: bool) -> std::io::Result<std::fs::Metadata> {
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.jail {
            return root.pin(path, follow)?.metadata();
        }
        if follow {
            tokio::fs::metadata(path).await
        } else {
            tokio::fs::symlink_metadata(path).await
        }
    }

    fn handle_path(&self, path: PathBuf) -> PathBuf {
        if self.canonical_jail.is_some() {
            path
        } else {
            std::fs::canonicalize(&path).unwrap_or(path)
        }
    }

    fn lexical_jailed_components(
        &self,
        raw_path: &str,
        base_rel: &[String],
    ) -> std::result::Result<Vec<String>, SftpErr> {
        let mut stack: Vec<String> = if raw_path.is_empty() || raw_path == "." {
            return Ok(base_rel.to_vec());
        } else if raw_path.starts_with('/') || raw_path.starts_with('\\') {
            Vec::new()
        } else {
            base_rel.to_vec()
        };

        // Split on both `/` and `\` to prevent backslash traversal tricks.
        for seg in raw_path.split(['/', '\\']) {
            match seg {
                "" | "." => {}
                ".." => {
                    if stack.pop().is_none() {
                        return Err(SftpErr::permission_denied(
                            "path traversal outside root jail rejected",
                        ));
                    }
                }
                normal => stack.push(normal.to_owned()),
            }
        }
        Ok(stack)
    }

    fn resolve_unjailed_path(
        &self,
        raw_path: &str,
        follow_final_symlink: bool,
    ) -> std::result::Result<(PathBuf, String), SftpErr> {
        let combined = if raw_path.is_empty() || raw_path == "." {
            self.canonical_start_dir.clone()
        } else {
            let p = Path::new(raw_path);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                self.canonical_start_dir.join(p)
            }
        };

        let normalized = lexical_normalize(&combined);
        let final_path = if follow_final_symlink {
            std::fs::canonicalize(&normalized).unwrap_or(normalized)
        } else if let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name()) {
            match std::fs::canonicalize(parent) {
                Ok(canon_parent) => canon_parent.join(name),
                Err(_) => normalized,
            }
        } else {
            normalized
        };

        let display = path_to_sftp_string(&final_path);
        Ok((final_path, display))
    }
}

fn host_to_virtual_path(jail: &Path, real: &Path) -> std::result::Result<String, SftpErr> {
    let rel = real
        .strip_prefix(jail)
        .map_err(|_| SftpErr::permission_denied("path outside root jail"))?;
    let mut parts = Vec::new();
    for c in rel.components() {
        if let Component::Normal(s) = c {
            parts.push(s.to_string_lossy().into_owned());
        }
    }
    if parts.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

fn path_to_sftp_string(path: &Path) -> String {
    #[cfg(unix)]
    {
        path.to_string_lossy().into_owned()
    }
    #[cfg(windows)]
    {
        path.to_string_lossy().replace('\\', "/")
    }
}

// ---------------------------------------------------------------------------
// Per-session mutable handle table & pipelined I/O (single-owner, zero locks)
// ---------------------------------------------------------------------------

fn build_version_response() -> BytesMut {
    let mut resp = BytesMut::with_capacity(128);
    resp.put_u32(SFTP_PROTOCOL_VERSION);
    put_bytes(&mut resp, SFTP_EXT_POSIX_RENAME.as_bytes());
    put_bytes(&mut resp, b"1");
    put_bytes(&mut resp, SFTP_EXT_FSYNC.as_bytes());
    put_bytes(&mut resp, b"1");
    put_bytes(&mut resp, SFTP_EXT_OXSSH_BULK.as_bytes());
    put_bytes(&mut resp, b"1");
    resp
}

#[cfg(unix)]
fn read_at_portable(file: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;
    loop {
        match file.read_at(buf, offset) {
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            other => return other,
        }
    }
}

#[cfg(windows)]
fn read_at_portable(file: &std::fs::File, buf: &mut [u8], offset: u64) -> std::io::Result<usize> {
    use std::os::windows::fs::FileExt;
    file.seek_read(buf, offset)
}

#[cfg(unix)]
fn write_all_at_portable(
    file: &std::fs::File,
    mut data: &[u8],
    mut offset: u64,
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    while !data.is_empty() {
        match file.write_at(data, offset) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "write_at returned 0 bytes",
                ));
            }
            Ok(n) => {
                data = &data[n..];
                offset = offset.saturating_add(n as u64);
            }
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(windows)]
fn write_all_at_portable(
    file: &std::fs::File,
    mut data: &[u8],
    mut offset: u64,
) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !data.is_empty() {
        match file.seek_write(data, offset) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "seek_write returned 0 bytes",
                ));
            }
            Ok(n) => {
                data = &data[n..];
                offset = offset.saturating_add(n as u64);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn token_matches(expected: &[u8; SFTP_BULK_TOKEN_LEN], supplied: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(expected, supplied).is_ok()
}

#[cfg(unix)]
fn file_id(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

struct ActiveBulkLease {
    direction: SftpBulkDirection,
    expected_size: u64,
    transfer_token: [u8; SFTP_BULK_TOKEN_LEN],
    revoke_tx: watch::Sender<bool>,
}

enum OpenHandle {
    File {
        #[cfg(unix)]
        identity: (u64, u64),
        file: Arc<std::fs::File>,
        canonical_path: PathBuf,
        virtual_path: String,
        readable: bool,
        writable: bool,
        append: bool,
        bulk_lease: Option<ActiveBulkLease>,
    },
    Dir {
        reader: DirectoryReader,
    },
}

enum DirectoryReader {
    Ambient(ReadDir),
    #[cfg(target_os = "linux")]
    Jailed(rustix::fs::Dir),
}

impl DirectoryReader {
    async fn next(&mut self) -> std::io::Result<Option<(String, std::fs::Metadata)>> {
        loop {
            match self {
                Self::Ambient(reader) => {
                    let Some(entry) = reader.next_entry().await? else {
                        return Ok(None);
                    };
                    if let Ok(meta) = entry.metadata().await {
                        return Ok(Some((
                            entry.file_name().to_string_lossy().into_owned(),
                            meta,
                        )));
                    }
                }
                #[cfg(target_os = "linux")]
                Self::Jailed(reader) => {
                    use rustix::fs::{Mode, OFlags, openat};
                    let Some(entry) = reader.read().transpose()? else {
                        return Ok(None);
                    };
                    let name = entry.file_name();
                    if matches!(name.to_bytes(), b"." | b"..") {
                        continue;
                    }
                    // The kernel supplies a single component. Never follow a listed symlink.
                    if let Ok(fd) = openat(
                        reader.fd()?,
                        name,
                        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        return Ok(Some((
                            name.to_string_lossy().into_owned(),
                            std::fs::File::from(fd).metadata()?,
                        )));
                    }
                }
            }
        }
    }
}

struct InFlightResult {
    op_id: u64,
    resp_type: u8,
    resp_body: BytesMut,
}

struct InFlightWrite {
    op_id: u64,
    handle: String,
    start: u64,
    end: u64,
}

enum DispatchOutcome {
    Spawned,
    Immediate(u8, BytesMut),
    NeedsBarrier,
}

struct SftpSessionState<'a> {
    driver: Option<&'a quinn_bulk::BulkSidecarDriver>,
    open_lease_enabled: bool,
    pending_download: Option<(u32, Vec<u8>)>,
    server: &'a InternalSftpServer,
    handles: HashMap<String, OpenHandle>,
    next_handle_id: u64,
    next_op_id: u64,
    in_flight_writes: Vec<InFlightWrite>,
}

impl<'a> SftpSessionState<'a> {
    fn new(server: &'a InternalSftpServer) -> Self {
        Self {
            server,
            driver: None,
            open_lease_enabled: false,
            pending_download: None,
            handles: HashMap::new(),
            next_handle_id: 1,
            next_op_id: 1,
            in_flight_writes: Vec::new(),
        }
    }

    fn alloc_op_id(&mut self) -> u64 {
        let id = self.next_op_id;
        self.next_op_id = self.next_op_id.wrapping_add(1);
        id
    }

    fn finish_in_flight_op(&mut self, op_id: u64) {
        if let Some(pos) = self.in_flight_writes.iter().position(|w| w.op_id == op_id) {
            self.in_flight_writes.swap_remove(pos);
        }
    }

    fn has_in_flight_write_on(&self, handle: &str) -> bool {
        self.in_flight_writes.iter().any(|w| w.handle == handle)
    }

    fn has_overlapping_in_flight_write(&self, handle: &str, start: u64, end: u64) -> bool {
        self.in_flight_writes
            .iter()
            .any(|w| w.handle == handle && start < w.end && w.start < end)
    }

    fn alloc_handle(&mut self, handle: OpenHandle) -> std::result::Result<String, SftpErr> {
        if self.handles.len() >= self.server.max_open_handles {
            return Err(SftpErr::failure("too many open SFTP handles"));
        }
        let id = self.next_handle_id;
        self.next_handle_id = self.next_handle_id.wrapping_add(1);
        let key = format!("h{id:08x}");
        self.handles.insert(key.clone(), handle);
        Ok(key)
    }

    fn check_writable(&self) -> std::result::Result<(), SftpErr> {
        if self.server.read_only {
            return Err(SftpErr::permission_denied("SFTP server is read-only"));
        }
        Ok(())
    }

    fn notify_lease_revoked(
        &self,
        lease: ActiveBulkLease,
        handle: String,
        canonical_path: PathBuf,
        reason: SftpBulkRevokeReason,
    ) {
        let _ = lease.revoke_tx.send(true);
        if let Some(ref hook) = self.server.bulk_lease_hook {
            let _ = hook.tx.try_send(SftpBulkLeaseEvent::Revoke {
                transfer_token: lease.transfer_token,
                handle,
                canonical_path,
                reason,
            });
        }
    }

    /// Attempt to launch a pipelined concurrent `SSH_FXP_READ` or `SSH_FXP_WRITE` operation
    /// directly onto `in_flight`, preserving lock-free handle ownership and range safety.
    fn try_start_pipelined(
        &mut self,
        pkt_type: u8,
        payload: &[u8],
        in_flight: &mut JoinSet<InFlightResult>,
    ) -> DispatchOutcome {
        match pkt_type {
            SSH_FXP_READ => {
                let mut cur = WireReader::new(payload);
                let id = match cur.read_u32() {
                    Ok(id) => id,
                    Err(err) => {
                        return DispatchOutcome::Immediate(
                            SSH_FXP_STATUS,
                            status_reply(0, err.code, &err.message).1,
                        );
                    }
                };
                let (handle, offset, req_len) = match (|| {
                    let handle = cur.read_string()?;
                    let offset = cur.read_u64()?;
                    let req_len = (cur.read_u32()? as usize).min(self.server.max_read_len);
                    Ok::<_, SftpErr>((handle, offset, req_len))
                })() {
                    Ok(v) => v,
                    Err(err) => {
                        let (rt, rb) = status_reply(id, err.code, &err.message);
                        return DispatchOutcome::Immediate(rt, rb);
                    }
                };

                // Wait for any pending pipelined writes to the same handle before reading.
                if self.has_in_flight_write_on(&handle) {
                    return DispatchOutcome::NeedsBarrier;
                }

                let Some(entry) = self.handles.get(&handle) else {
                    let (rt, rb) = status_reply(id, SSH_FX_FAILURE, "invalid SFTP handle");
                    return DispatchOutcome::Immediate(rt, rb);
                };
                let OpenHandle::File {
                    file,
                    readable,
                    bulk_lease,
                    ..
                } = entry
                else {
                    let (rt, rb) = status_reply(id, SSH_FX_FAILURE, "handle is not a file");
                    return DispatchOutcome::Immediate(rt, rb);
                };
                if bulk_lease.is_some() {
                    let (rt, rb) = status_reply(
                        id,
                        SSH_FX_PERMISSION_DENIED,
                        "file handle is exclusively leased for bulk transfer",
                    );
                    return DispatchOutcome::Immediate(rt, rb);
                }
                if !*readable {
                    let (rt, rb) = status_reply(
                        id,
                        SSH_FX_PERMISSION_DENIED,
                        "file handle not opened for reading",
                    );
                    return DispatchOutcome::Immediate(rt, rb);
                }

                let file = Arc::clone(file);
                let op_id = self.alloc_op_id();
                in_flight.spawn_blocking(move || {
                    let mut buf = vec![0u8; req_len];
                    let n = match read_at_portable(&file, &mut buf, offset) {
                        Ok(n) => n,
                        Err(err) => {
                            let se = SftpErr::from_io(err);
                            let (resp_type, resp_body) = status_reply(id, se.code, &se.message);
                            return InFlightResult {
                                op_id,
                                resp_type,
                                resp_body,
                            };
                        }
                    };
                    if n == 0 {
                        let (resp_type, resp_body) = status_reply(id, SSH_FX_EOF, "EOF");
                        return InFlightResult {
                            op_id,
                            resp_type,
                            resp_body,
                        };
                    }
                    let mut out = BytesMut::with_capacity(8 + n);
                    out.put_u32(id);
                    put_bytes(&mut out, &buf[..n]);
                    InFlightResult {
                        op_id,
                        resp_type: SSH_FXP_DATA,
                        resp_body: out,
                    }
                });
                DispatchOutcome::Spawned
            }
            SSH_FXP_WRITE => {
                let mut cur = WireReader::new(payload);
                let id = match cur.read_u32() {
                    Ok(id) => id,
                    Err(err) => {
                        let (rt, rb) = status_reply(0, err.code, &err.message);
                        return DispatchOutcome::Immediate(rt, rb);
                    }
                };
                if let Err(err) = self.check_writable() {
                    let (rt, rb) = status_reply(id, err.code, &err.message);
                    return DispatchOutcome::Immediate(rt, rb);
                }
                let (handle, offset, data) = match (|| {
                    let handle = cur.read_string()?;
                    let offset = cur.read_u64()?;
                    let data = cur.read_bytes()?;
                    Ok::<_, SftpErr>((handle, offset, data))
                })() {
                    Ok(v) => v,
                    Err(err) => {
                        let (rt, rb) = status_reply(id, err.code, &err.message);
                        return DispatchOutcome::Immediate(rt, rb);
                    }
                };

                let Some(entry) = self.handles.get(&handle) else {
                    let (rt, rb) = status_reply(id, SSH_FX_FAILURE, "invalid SFTP handle");
                    return DispatchOutcome::Immediate(rt, rb);
                };
                let OpenHandle::File {
                    file,
                    writable,
                    append,
                    bulk_lease,
                    ..
                } = entry
                else {
                    let (rt, rb) = status_reply(id, SSH_FX_FAILURE, "handle is not a file");
                    return DispatchOutcome::Immediate(rt, rb);
                };
                if bulk_lease.is_some() {
                    let (rt, rb) = status_reply(
                        id,
                        SSH_FX_PERMISSION_DENIED,
                        "file handle is exclusively leased for bulk transfer",
                    );
                    return DispatchOutcome::Immediate(rt, rb);
                }
                if !*writable {
                    let (rt, rb) = status_reply(
                        id,
                        SSH_FX_PERMISSION_DENIED,
                        "file handle not opened for writing",
                    );
                    return DispatchOutcome::Immediate(rt, rb);
                }
                if *append {
                    // Append writes run serially at a barrier for deterministic EOF ordering.
                    return DispatchOutcome::NeedsBarrier;
                }

                let end = offset.saturating_add(data.len() as u64);
                if self.has_overlapping_in_flight_write(&handle, offset, end) {
                    return DispatchOutcome::NeedsBarrier;
                }

                let file = Arc::clone(file);
                let owned_data = data.to_vec();
                let op_id = self.alloc_op_id();
                self.in_flight_writes.push(InFlightWrite {
                    op_id,
                    handle,
                    start: offset,
                    end,
                });
                // Note: no per-write flush() here — flushing happens only on SSH_FXP_CLOSE
                // and fsync@openssh.com to sustain full high-BDP SFTP throughput.
                in_flight.spawn_blocking(move || {
                    match write_all_at_portable(&file, &owned_data, offset) {
                        Ok(()) => {
                            let (resp_type, resp_body) = status_reply(id, SSH_FX_OK, "ok");
                            InFlightResult {
                                op_id,
                                resp_type,
                                resp_body,
                            }
                        }
                        Err(err) => {
                            let se = SftpErr::from_io(err);
                            let (resp_type, resp_body) = status_reply(id, se.code, &se.message);
                            InFlightResult {
                                op_id,
                                resp_type,
                                resp_body,
                            }
                        }
                    }
                });
                DispatchOutcome::Spawned
            }
            _ => DispatchOutcome::NeedsBarrier,
        }
    }

    async fn dispatch_barrier(&mut self, pkt_type: u8, payload: &[u8]) -> (u8, BytesMut) {
        let mut cur = WireReader::new(payload);
        let id = match cur.read_u32() {
            Ok(id) => id,
            Err(err) => return status_reply(0, err.code, &err.message),
        };

        let result = match pkt_type {
            SSH_FXP_OPEN => self.handle_open(id, &mut cur, false).await,
            SSH_FXP_CLOSE => self.handle_close(id, &mut cur).await,
            SSH_FXP_READ => self.handle_read_sync(id, &mut cur).await,
            SSH_FXP_WRITE => self.handle_write_sync(id, &mut cur).await,
            SSH_FXP_LSTAT => self.handle_stat(id, &mut cur, false).await,
            SSH_FXP_STAT => self.handle_stat(id, &mut cur, true).await,
            SSH_FXP_FSTAT => self.handle_fstat(id, &mut cur).await,
            SSH_FXP_SETSTAT => self.handle_setstat(id, &mut cur).await,
            SSH_FXP_FSETSTAT => self.handle_fsetstat(id, &mut cur).await,
            SSH_FXP_OPENDIR => self.handle_opendir(id, &mut cur).await,
            SSH_FXP_READDIR => self.handle_readdir(id, &mut cur).await,
            SSH_FXP_REMOVE => self.handle_remove(id, &mut cur).await,
            SSH_FXP_MKDIR => self.handle_mkdir(id, &mut cur).await,
            SSH_FXP_RMDIR => self.handle_rmdir(id, &mut cur).await,
            SSH_FXP_REALPATH => self.handle_realpath(id, &mut cur).await,
            SSH_FXP_RENAME => self.handle_rename(id, &mut cur, false).await,
            SSH_FXP_READLINK => self.handle_readlink(id, &mut cur).await,
            SSH_FXP_SYMLINK => self.handle_symlink(id, &mut cur).await,
            SSH_FXP_EXTENDED => self.handle_extended(id, &mut cur).await,
            _ => Err(SftpErr::unsupported(format!(
                "unsupported SFTP packet type {pkt_type}"
            ))),
        };

        match result {
            Ok(resp) => resp,
            Err(err) => status_reply(id, err.code, &err.message),
        }
    }

    async fn open_file(
        &self,
        real_path: &Path,
        pflags: u32,
        attrs: &FileAttrs,
        bulk: bool,
    ) -> std::result::Result<Arc<std::fs::File>, SftpErr> {
        let readable = (pflags & SSH_FXF_READ) != 0;
        let append = (pflags & SSH_FXF_APPEND) != 0;
        let writable = (pflags & SSH_FXF_WRITE) != 0 || append;
        let creat = (pflags & SSH_FXF_CREAT) != 0;
        let trunc = (pflags & SSH_FXF_TRUNC) != 0;
        let excl = (pflags & SSH_FXF_EXCL) != 0;

        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            if !writable && !excl && (creat || trunc) {
                return Err(SftpErr::failure("write access required"));
            }
            let mode = attrs.permissions.unwrap_or(0o666) & 0o777 & !self.server.umask.unwrap_or(0);
            let file = root.open(
                real_path,
                readable || !writable,
                writable,
                creat.then_some(mode),
                excl,
                self.server.umask.is_some() || attrs.permissions.is_some(),
            )?;
            let identity = file_id(&file.metadata().map_err(SftpErr::from_io)?);
            for entry in self.handles.values() {
                if let OpenHandle::File {
                    identity: other,
                    bulk_lease,
                    ..
                } = entry
                    && (bulk || bulk_lease.is_some())
                    && *other == identity
                {
                    return Err(SftpErr::permission_denied("conflicting bulk lease"));
                }
            }
            if trunc && !excl {
                file.set_len(0).map_err(SftpErr::from_io)?;
            }
            return Ok(Arc::new(file));
        }
        let existed_before = match tokio::fs::metadata(real_path).await {
            Ok(meta) => {
                if meta.is_dir() {
                    return Err(SftpErr::failure("cannot open directory with SSH_FXP_OPEN"));
                }
                if bulk && !meta.is_file() {
                    return Err(SftpErr::unsupported(
                        "bulk transfer requires a regular file",
                    ));
                }
                true
            }
            Err(err) if err.kind() == ErrorKind::NotFound => false,
            Err(err) => return Err(SftpErr::from_io(err)),
        };

        let mut opts = OpenOptions::new();
        opts.read(readable || !writable);
        opts.write(writable);
        if creat && excl {
            opts.create_new(true);
            opts.write(true);
        } else if creat {
            opts.create(true);
        }
        if trunc && !excl {
            opts.truncate(true);
        }

        #[cfg(unix)]
        let desired_new_mode = if creat {
            let base = attrs.permissions.map(|m| m & 0o777).unwrap_or(0o666);
            let mode = match self.server.umask {
                Some(mask) => base & !(mask & 0o777),
                None => base,
            };
            opts.mode(mode);
            Some(mode)
        } else {
            None
        };

        let file = opts.open(real_path).await.map_err(SftpErr::from_io)?;

        #[cfg(unix)]
        if let Some(mode) = desired_new_mode
            && !existed_before
            && (self.server.umask.is_some() || attrs.permissions.is_some())
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file
                .set_permissions(std::fs::Permissions::from_mode(mode))
                .await;
        }
        #[cfg(not(unix))]
        let _ = (existed_before, &attrs);

        if bulk && !file.metadata().await.map_err(SftpErr::from_io)?.is_file() {
            return Err(SftpErr::unsupported(
                "bulk transfer requires a regular file",
            ));
        }
        Ok(Arc::new(file.into_std().await))
    }

    async fn handle_open(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
        try_lease: bool,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let pflags = cur.read_u32()?;
        let attrs = FileAttrs::decode(cur)?;
        if try_lease && cur.remaining() != 0 {
            return Err(SftpErr::bad_message("trailing OPEN lease bytes"));
        }

        let readable = (pflags & SSH_FXF_READ) != 0;
        let append = (pflags & SSH_FXF_APPEND) != 0;
        let writable = (pflags & SSH_FXF_WRITE) != 0 || append;
        let creat = (pflags & SSH_FXF_CREAT) != 0;
        let trunc = (pflags & SSH_FXF_TRUNC) != 0;
        let excl = (pflags & SSH_FXF_EXCL) != 0;

        if writable || creat || trunc || excl {
            self.check_writable()?;
        }

        let (real_path, virtual_path) = self.server.resolve_path(&raw_path, true)?;

        self.check_lease_conflict(&real_path, None, false).await?;
        let std_file = self.open_file(&real_path, pflags, &attrs, false).await?;
        let canonical_path = self.server.handle_path(real_path);

        let handle_id = self.alloc_handle(OpenHandle::File {
            #[cfg(unix)]
            identity: file_id(&std_file.metadata().map_err(SftpErr::from_io)?),
            file: std_file,
            canonical_path,
            virtual_path,
            readable: readable || !writable,
            writable,
            append,
            bulk_lease: None,
        })?;

        // OPEN may already have created or truncated the file. On lease
        // denial return the original handle so the client never replays OPEN.
        if try_lease {
            let direction = match (readable, writable) {
                (true, false) => Some(SftpBulkDirection::Download),
                (false, true) if pflags & SSH_FXF_WRITE != 0 => Some(SftpBulkDirection::Upload),
                _ => None,
            };
            if let Some(direction) = direction
                && let Ok(reply) = self
                    .handle_bulk_acquire(id, handle_id.clone(), String::new(), direction, 0)
                    .await
            {
                return Ok(reply);
            }
        }
        let mut out = BytesMut::with_capacity(16 + handle_id.len());
        out.put_u32(id);
        put_bytes(&mut out, handle_id.as_bytes());
        Ok((SSH_FXP_HANDLE, out))
    }

    async fn handle_close(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let handle = cur.read_string()?;
        let Some(entry) = self.handles.remove(&handle) else {
            return Err(SftpErr::failure("invalid SFTP handle"));
        };
        if let OpenHandle::File {
            file,
            canonical_path,
            writable,
            bulk_lease,
            ..
        } = entry
        {
            if let Some(lease) = bulk_lease {
                self.notify_lease_revoked(
                    lease,
                    handle,
                    canonical_path,
                    SftpBulkRevokeReason::HandleClosed,
                );
            }
            if writable {
                tokio::task::spawn_blocking(move || {
                    use std::io::Write;
                    (&*file).flush()
                })
                .await
                .map_err(|e| SftpErr::failure(format!("flush task failed: {e}")))?
                .map_err(SftpErr::from_io)?;
            }
        }
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    async fn handle_read_sync(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let handle = cur.read_string()?;
        let offset = cur.read_u64()?;
        let req_len = (cur.read_u32()? as usize).min(self.server.max_read_len);

        let entry = self
            .handles
            .get(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File {
            file,
            readable,
            bulk_lease,
            ..
        } = entry
        else {
            return Err(SftpErr::failure("handle is not a file"));
        };
        if bulk_lease.is_some() {
            return Err(SftpErr::permission_denied(
                "file handle is exclusively leased for bulk transfer",
            ));
        }
        if !*readable {
            return Err(SftpErr::permission_denied(
                "file handle not opened for reading",
            ));
        }

        let file = Arc::clone(file);
        let buf = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; req_len];
            let n = read_at_portable(&file, &mut buf, offset)?;
            buf.truncate(n);
            Ok::<_, std::io::Error>(buf)
        })
        .await
        .map_err(|e| SftpErr::failure(format!("read task failed: {e}")))?
        .map_err(SftpErr::from_io)?;

        if buf.is_empty() {
            return Err(SftpErr::eof());
        }

        let mut out = BytesMut::with_capacity(8 + buf.len());
        out.put_u32(id);
        put_bytes(&mut out, &buf);
        Ok((SSH_FXP_DATA, out))
    }

    async fn handle_write_sync(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let handle = cur.read_string()?;
        let offset = cur.read_u64()?;
        let data = cur.read_bytes()?.to_vec();

        let entry = self
            .handles
            .get(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File {
            file,
            writable,
            append,
            bulk_lease,
            ..
        } = entry
        else {
            return Err(SftpErr::failure("handle is not a file"));
        };
        if bulk_lease.is_some() {
            return Err(SftpErr::permission_denied(
                "file handle is exclusively leased for bulk transfer",
            ));
        }
        if !*writable {
            return Err(SftpErr::permission_denied(
                "file handle not opened for writing",
            ));
        }

        let file = Arc::clone(file);
        let append = *append;
        tokio::task::spawn_blocking(move || {
            let write_offset = if append {
                file.metadata()?.len()
            } else {
                offset
            };
            write_all_at_portable(&file, &data, write_offset)
        })
        .await
        .map_err(|e| SftpErr::failure(format!("write task failed: {e}")))?
        .map_err(SftpErr::from_io)?;

        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    async fn handle_stat(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
        follow_symlinks: bool,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let (real_path, _) = self.server.resolve_path(&raw_path, follow_symlinks)?;
        let meta = self
            .server
            .metadata(&real_path, follow_symlinks)
            .await
            .map_err(SftpErr::from_io)?;

        let attrs = FileAttrs::from_metadata(&meta);
        let mut out = BytesMut::with_capacity(64);
        out.put_u32(id);
        attrs.encode(&mut out);
        Ok((SSH_FXP_ATTRS, out))
    }

    async fn handle_fstat(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let handle = cur.read_string()?;
        let entry = self
            .handles
            .get(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File { file, .. } = entry else {
            return Err(SftpErr::failure("handle is not a file"));
        };
        let file = Arc::clone(file);
        let meta = tokio::task::spawn_blocking(move || file.metadata())
            .await
            .map_err(|e| SftpErr::failure(format!("fstat task failed: {e}")))?
            .map_err(SftpErr::from_io)?;
        let attrs = FileAttrs::from_metadata(&meta);
        let mut out = BytesMut::with_capacity(64);
        out.put_u32(id);
        attrs.encode(&mut out);
        Ok((SSH_FXP_ATTRS, out))
    }

    async fn handle_setstat(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let raw_path = cur.read_string()?;
        let attrs = FileAttrs::decode(cur)?;
        let (real_path, _) = self.server.resolve_path(&raw_path, true)?;

        self.check_lease_conflict(&real_path, None, false).await?;
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            let pin = root.pin(&real_path, true).map_err(SftpErr::from_io)?;
            let meta = pin.metadata().map_err(SftpErr::from_io)?;
            if !meta.is_file() && !meta.is_dir() {
                return Err(SftpErr::unsupported("special file attributes"));
            }
            if self.handles.values().any(|entry| matches!(entry,OpenHandle::File{identity,bulk_lease:Some(_),..} if *identity==file_id(&meta))) {
                return Err(SftpErr::permission_denied("conflicting bulk lease"));
            }
            tokio::task::spawn_blocking(move || jail::set_attrs(pin, attrs))
                .await
                .map_err(|e| SftpErr::failure(format!("setstat task failed: {e}")))??;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        apply_attrs_to_path(&real_path, &attrs).await?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    async fn handle_fsetstat(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let handle = cur.read_string()?;
        let attrs = FileAttrs::decode(cur)?;
        let entry = self
            .handles
            .get(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File {
            file, bulk_lease, ..
        } = entry
        else {
            return Err(SftpErr::failure("handle is not a file"));
        };
        if bulk_lease.is_some() {
            return Err(SftpErr::permission_denied(
                "file handle is exclusively leased for bulk transfer",
            ));
        }

        apply_attrs_to_std_file(Arc::clone(file), attrs).await?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    async fn handle_opendir(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let (real_path, _) = self.server.resolve_path(&raw_path, true)?;
        let reader = match &self.server.canonical_jail {
            #[cfg(target_os = "linux")]
            Some(_) => DirectoryReader::Jailed(
                self.server
                    .jail
                    .as_ref()
                    .unwrap()
                    .read_dir(&real_path)
                    .map_err(SftpErr::from_io)?,
            ),
            _ => DirectoryReader::Ambient(
                tokio::fs::read_dir(&real_path)
                    .await
                    .map_err(SftpErr::from_io)?,
            ),
        };
        let handle_id = self.alloc_handle(OpenHandle::Dir { reader })?;

        let mut out = BytesMut::with_capacity(16 + handle_id.len());
        out.put_u32(id);
        put_bytes(&mut out, handle_id.as_bytes());
        Ok((SSH_FXP_HANDLE, out))
    }

    async fn handle_readdir(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let handle = cur.read_string()?;
        let entry = self
            .handles
            .get_mut(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::Dir { reader } = entry else {
            return Err(SftpErr::failure("handle is not a directory"));
        };

        let mut items: Vec<(String, String, FileAttrs)> = Vec::new();
        while items.len() < READDIR_BATCH_SIZE {
            match reader.next().await.map_err(SftpErr::from_io)? {
                Some((name, meta)) => {
                    let longname = format_longname(&name, &meta);
                    let attrs = FileAttrs::from_metadata(&meta);
                    items.push((name, longname, attrs));
                }
                None => break,
            }
        }

        if items.is_empty() {
            return Err(SftpErr::eof());
        }

        let mut out = BytesMut::with_capacity(items.len() * 96);
        out.put_u32(id);
        out.put_u32(items.len() as u32);
        for (name, longname, attrs) in items {
            put_bytes(&mut out, name.as_bytes());
            put_bytes(&mut out, longname.as_bytes());
            attrs.encode(&mut out);
        }
        Ok((SSH_FXP_NAME, out))
    }

    async fn handle_remove(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let raw_path = cur.read_string()?;
        let (real_path, _) = self.server.resolve_path(&raw_path, false)?;
        if self.server.canonical_jail.as_deref() == Some(real_path.as_path()) {
            return Err(SftpErr::permission_denied("cannot remove root jail"));
        }
        self.check_lease_conflict(&real_path, None, false).await?;
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.remove(&real_path, false).map_err(SftpErr::from_io)?;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        tokio::fs::remove_file(&real_path)
            .await
            .map_err(SftpErr::from_io)?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    async fn handle_mkdir(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let raw_path = cur.read_string()?;
        let attrs = FileAttrs::decode(cur)?;
        let (real_path, _) = self.server.resolve_path(&raw_path, true)?;

        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.mkdir(
                &real_path,
                attrs.permissions.unwrap_or(0o777) & 0o777 & !self.server.umask.unwrap_or(0),
            )
            .map_err(SftpErr::from_io)?;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        tokio::fs::create_dir(&real_path)
            .await
            .map_err(SftpErr::from_io)?;

        #[cfg(unix)]
        if self.server.umask.is_some() || attrs.permissions.is_some() {
            use std::os::unix::fs::PermissionsExt;
            let base = attrs.permissions.map(|m| m & 0o777).unwrap_or(0o777);
            let mode = match self.server.umask {
                Some(mask) => base & !(mask & 0o777),
                None => base,
            };
            tokio::fs::set_permissions(&real_path, std::fs::Permissions::from_mode(mode))
                .await
                .map_err(SftpErr::from_io)?;
        }
        #[cfg(not(unix))]
        let _ = &attrs;

        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    async fn handle_rmdir(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let raw_path = cur.read_string()?;
        let (real_path, _) = self.server.resolve_path(&raw_path, false)?;
        if self.server.canonical_jail.as_deref() == Some(real_path.as_path()) {
            return Err(SftpErr::permission_denied("cannot remove root jail"));
        }
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.remove(&real_path, true).map_err(SftpErr::from_io)?;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        tokio::fs::remove_dir(&real_path)
            .await
            .map_err(SftpErr::from_io)?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    async fn handle_realpath(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let (_real_path, virtual_path) = self.server.resolve_path(&raw_path, true)?;

        let mut out = BytesMut::with_capacity(32 + virtual_path.len() * 2);
        out.put_u32(id);
        out.put_u32(1); // single name entry
        put_bytes(&mut out, virtual_path.as_bytes());
        put_bytes(&mut out, virtual_path.as_bytes());
        FileAttrs::default().encode(&mut out);
        Ok((SSH_FXP_NAME, out))
    }

    async fn handle_rename(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
        allow_overwrite: bool,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let old_raw = cur.read_string()?;
        let new_raw = cur.read_string()?;
        let (old_real, _) = self.server.resolve_path(&old_raw, false)?;
        let (new_real, _) = self.server.resolve_path(&new_raw, false)?;

        if self.server.canonical_jail.as_deref() == Some(old_real.as_path())
            || self.server.canonical_jail.as_deref() == Some(new_real.as_path())
        {
            return Err(SftpErr::permission_denied("cannot rename root jail"));
        }

        self.check_lease_conflict(&old_real, None, false).await?;
        self.check_lease_conflict(&new_real, None, false).await?;
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.rename(&old_real, &new_real, allow_overwrite)
                .map_err(SftpErr::from_io)?;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        if !allow_overwrite && tokio::fs::symlink_metadata(&new_real).await.is_ok() {
            return Err(SftpErr::failure("rename target already exists"));
        }

        tokio::fs::rename(&old_real, &new_real)
            .await
            .map_err(SftpErr::from_io)?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    async fn handle_readlink(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let (real_path, _) = self.server.resolve_path(&raw_path, false)?;
        let target = match &self.server.canonical_jail {
            #[cfg(target_os = "linux")]
            Some(_) => self.server.jail.as_ref().unwrap().read_link(&real_path),
            _ => tokio::fs::read_link(&real_path).await,
        }
        .map_err(SftpErr::from_io)?;

        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.validate_target(&real_path, &target)?;
        }

        let display_target = if let Some(ref jail) = self.server.canonical_jail {
            if target.is_absolute() {
                if !target.starts_with(jail) {
                    return Err(SftpErr::permission_denied(
                        "symlink target points outside root jail",
                    ));
                }
                host_to_virtual_path(jail, &target)?
            } else {
                let parent = real_path.parent().unwrap_or(jail);
                let resolved = lexical_normalize(&parent.join(&target));
                if !resolved.starts_with(jail) {
                    return Err(SftpErr::permission_denied(
                        "symlink target escapes root jail",
                    ));
                }
                path_to_sftp_string(&target)
            }
        } else {
            path_to_sftp_string(&target)
        };

        let mut out = BytesMut::with_capacity(32 + display_target.len() * 2);
        out.put_u32(id);
        out.put_u32(1);
        put_bytes(&mut out, display_target.as_bytes());
        put_bytes(&mut out, display_target.as_bytes());
        FileAttrs::default().encode(&mut out);
        Ok((SSH_FXP_NAME, out))
    }

    /// Handle `SSH_FXP_SYMLINK`.
    ///
    /// Follows OpenSSH `PROTOCOL` section 4.1 argument order (`targetpath`,
    /// `linkpath`) used by OpenSSH `sftp`, `russh-sftp`, and all mainstream
    /// SFTP v3 clients.
    async fn handle_symlink(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let raw_target = cur.read_string()?;
        let raw_link = cur.read_string()?;

        if raw_target.contains('\0') {
            return Err(SftpErr::permission_denied(
                "symlink target contains NUL byte",
            ));
        }

        let (link_real, _) = self.server.resolve_path(&raw_link, false)?;
        if self.server.canonical_jail.as_deref() == Some(link_real.as_path()) {
            return Err(SftpErr::permission_denied("cannot overwrite root jail"));
        }

        let target_to_create: PathBuf = if let Some(ref jail) = self.server.canonical_jail {
            let link_parent = link_real.parent().unwrap_or(jail);
            let parent_rel: Vec<String> = link_parent
                .strip_prefix(jail)
                .map_err(|_| SftpErr::permission_denied("symlink parent outside root jail"))?
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect();

            // Validate target cannot traverse above jail root.
            let target_comps = self
                .server
                .lexical_jailed_components(&raw_target, &parent_rel)?;

            if raw_target.starts_with('/') || raw_target.starts_with('\\') {
                // Absolute virtual target inside jail maps onto canonical jail prefix.
                let mut host_target = jail.clone();
                for c in target_comps {
                    host_target.push(c);
                }
                host_target
            } else {
                // Unix treats backslashes as filename bytes, while the
                // virtual path parser counts them as directory separators.
                #[cfg(unix)]
                if raw_target.contains('\\') {
                    return Err(SftpErr::permission_denied("ambiguous symlink target"));
                }
                PathBuf::from(&raw_target)
            }
        } else {
            PathBuf::from(&raw_target)
        };

        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.validate_target(&link_real, &target_to_create)?;
            root.symlink(&target_to_create, &link_real)
                .map_err(SftpErr::from_io)?;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        #[cfg(unix)]
        {
            tokio::fs::symlink(&target_to_create, &link_real)
                .await
                .map_err(SftpErr::from_io)?;
            Ok(status_reply(id, SSH_FX_OK, "ok"))
        }

        #[cfg(windows)]
        {
            let res = if target_to_create.is_dir() {
                tokio::fs::symlink_dir(&target_to_create, &link_real).await
            } else {
                tokio::fs::symlink_file(&target_to_create, &link_real).await
            };
            res.map_err(SftpErr::from_io)?;
            Ok(status_reply(id, SSH_FX_OK, "ok"))
        }
    }

    async fn handle_extended(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let ext_name = cur.read_string()?;
        match ext_name.as_str() {
            SFTP_EXT_POSIX_RENAME => self.handle_rename(id, cur, true).await,
            SFTP_EXT_FSYNC => self.handle_fsync(id, cur).await,
            SFTP_EXT_OXSSH_BULK => self.handle_bulk_ext(id, cur).await,
            OPEN_V3 if self.open_lease_enabled => self.handle_open(id, cur, true).await,
            bulk::RANGES => self.handle_bulk_ranges(id, cur).await,
            _ => Err(SftpErr::unsupported(format!(
                "unsupported SFTP extension '{ext_name}'"
            ))),
        }
    }

    async fn handle_fsync(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let handle = cur.read_string()?;
        let entry = self
            .handles
            .get(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File {
            file, bulk_lease, ..
        } = entry
        else {
            return Err(SftpErr::failure("handle is not a file"));
        };
        if bulk_lease.is_some() {
            return Err(SftpErr::permission_denied(
                "file handle is exclusively leased for bulk transfer",
            ));
        }
        let file = Arc::clone(file);
        tokio::task::spawn_blocking(move || file.sync_all())
            .await
            .map_err(|e| SftpErr::failure(format!("fsync task failed: {e}")))?
            .map_err(SftpErr::from_io)?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    async fn handle_bulk_ext(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let req = SftpBulkExtRequest::decode(cur)?;
        match req {
            SftpBulkExtRequest::Acquire {
                handle,
                path,
                direction,
                expected_size,
            } => {
                self.handle_bulk_acquire(id, handle, path, direction, expected_size)
                    .await
            }
            SftpBulkExtRequest::Release {
                handle,
                transfer_token,
            } => self.handle_bulk_release(id, handle, transfer_token),
        }
    }

    async fn handle_bulk_acquire(
        &mut self,
        id: u32,
        handle: String,
        path: String,
        direction: SftpBulkDirection,
        expected_size: u64,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        if direction == SftpBulkDirection::Upload {
            self.check_writable()?;
        }

        let (target_handle, newly_opened, canonical_path, virtual_path, file_size) =
            if handle.is_empty() {
                if path.is_empty() {
                    return Err(SftpErr::bad_message(
                        "oxssh-bulk acquire requires a handle or path",
                    ));
                }
                let (real_path, virtual_path) = self.server.resolve_path(&path, true)?;
                self.check_lease_conflict(&real_path, None, true).await?;
                let flags = match direction {
                    SftpBulkDirection::Download => SSH_FXF_READ,
                    SftpBulkDirection::Upload => SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT,
                };
                let std_file = self
                    .open_file(&real_path, flags, &FileAttrs::default(), true)
                    .await?;
                let canonical_path = self.server.handle_path(real_path);
                let meta = std_file.metadata().map_err(SftpErr::from_io)?;
                let file_size = meta.len();

                let new_handle = self.alloc_handle(OpenHandle::File {
                    #[cfg(unix)]
                    identity: file_id(&meta),
                    file: std_file,
                    canonical_path: canonical_path.clone(),
                    virtual_path: virtual_path.clone(),
                    readable: true,
                    writable: direction == SftpBulkDirection::Upload,
                    append: false,
                    bulk_lease: None,
                })?;
                (new_handle, true, canonical_path, virtual_path, file_size)
            } else {
                let resolved_override = if !path.is_empty() {
                    let (real, _) = self.server.resolve_path(&path, true)?;
                    Some(self.server.handle_path(real))
                } else {
                    None
                };

                let (file, canonical_path, virtual_path) = {
                    let entry = self
                        .handles
                        .get(&handle)
                        .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
                    let OpenHandle::File {
                        file,
                        canonical_path,
                        virtual_path,
                        readable,
                        writable,
                        bulk_lease,
                        ..
                    } = entry
                    else {
                        return Err(SftpErr::failure("handle is not a file"));
                    };
                    if bulk_lease.is_some() {
                        return Err(SftpErr::permission_denied(
                            "file handle is already leased for bulk transfer",
                        ));
                    }
                    match direction {
                        SftpBulkDirection::Download if !*readable => {
                            return Err(SftpErr::permission_denied(
                                "file handle not opened for reading",
                            ));
                        }
                        SftpBulkDirection::Upload if !*writable => {
                            return Err(SftpErr::permission_denied(
                                "file handle not opened for writing",
                            ));
                        }
                        _ => {}
                    }
                    if let Some(ref jail) = self.server.canonical_jail
                        && !canonical_path.starts_with(jail)
                    {
                        return Err(SftpErr::permission_denied(
                            "file handle path escapes root jail",
                        ));
                    }
                    if let Some(ref expected) = resolved_override
                        && expected != canonical_path
                    {
                        return Err(SftpErr::permission_denied(
                            "bulk lease path does not match open handle",
                        ));
                    }
                    (
                        Arc::clone(file),
                        canonical_path.clone(),
                        virtual_path.clone(),
                    )
                };

                let meta = tokio::task::spawn_blocking(move || file.metadata())
                    .await
                    .map_err(|e| SftpErr::failure(format!("metadata task failed: {e}")))?
                    .map_err(SftpErr::from_io)?;
                if !meta.is_file() {
                    return Err(SftpErr::unsupported(
                        "bulk transfer requires a regular file",
                    ));
                }
                let current = self.server.handle_path(canonical_path.clone());
                if current != canonical_path {
                    return Err(SftpErr::permission_denied("bulk handle path changed"));
                }
                #[cfg(unix)]
                if file_id(
                    &self
                        .server
                        .metadata(&current, false)
                        .await
                        .map_err(SftpErr::from_io)?,
                ) != file_id(&meta)
                {
                    return Err(SftpErr::permission_denied("bulk handle file changed"));
                }
                self.check_lease_conflict(&current, Some(&handle), true)
                    .await?;
                (handle, false, canonical_path, virtual_path, meta.len())
            };

        let (revoke_tx, revoked_rx) = watch::channel(false);
        let token_res: std::result::Result<[u8; SFTP_BULK_TOKEN_LEN], SftpErr> =
            if let Some(ref hook) = self.server.bulk_lease_hook {
                let (reply_tx, reply_rx) = oneshot::channel();
                let event = SftpBulkLeaseEvent::Acquire {
                    request: SftpBulkLeaseRequest {
                        file: match self.handles.get(&target_handle) {
                            Some(OpenHandle::File { file, .. }) => Arc::clone(file),
                            _ => return Err(SftpErr::failure("missing bulk file")),
                        },
                        handle: target_handle.clone(),
                        canonical_path: canonical_path.clone(),
                        virtual_path: virtual_path.clone(),
                        file_size,
                        expected_size,
                        direction,
                        revoked_rx,
                    },
                    reply: reply_tx,
                };
                if hook.tx.send(event).await.is_err() {
                    Err(SftpErr::unsupported("bulk transfer lease hook unavailable"))
                } else {
                    match reply_rx.await {
                        Ok(res) => res,
                        Err(_) => Err(SftpErr::failure("bulk lease hook dropped reply")),
                    }
                }
            } else {
                let mut token = [0u8; SFTP_BULK_TOKEN_LEN];
                rand::rngs::OsRng.try_fill_bytes(&mut token).map_err(|e| {
                    SftpErr::failure(format!("random token generation failed: {e}"))
                })?;
                Ok(token)
            };

        let transfer_token = match token_res {
            Ok(tok) => tok,
            Err(err) => {
                if newly_opened {
                    self.handles.remove(&target_handle);
                }
                return Err(err);
            }
        };

        if let Some(OpenHandle::File { bulk_lease, .. }) = self.handles.get_mut(&target_handle) {
            *bulk_lease = Some(ActiveBulkLease {
                direction,
                expected_size,
                transfer_token,
                revoke_tx,
            });
        }

        let reply = SftpBulkLeaseReply {
            transfer_token,
            handle: target_handle,
            canonical_path: virtual_path,
            file_size,
            direction,
        };
        let mut out = BytesMut::with_capacity(64 + reply.canonical_path.len() + reply.handle.len());
        out.put_u32(id);
        reply.encode(&mut out);
        Ok((SSH_FXP_EXTENDED_REPLY, out))
    }

    fn handle_bulk_release(
        &mut self,
        id: u32,
        handle: String,
        transfer_token: [u8; SFTP_BULK_TOKEN_LEN],
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let (lease, canonical_path) = {
            let entry = self
                .handles
                .get_mut(&handle)
                .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
            let OpenHandle::File {
                canonical_path,
                bulk_lease,
                ..
            } = entry
            else {
                return Err(SftpErr::failure("handle is not a file"));
            };
            let matches = bulk_lease
                .as_ref()
                .is_some_and(|l| token_matches(&l.transfer_token, &transfer_token));
            if !matches {
                return Err(SftpErr::permission_denied(
                    "invalid or mismatched bulk lease token",
                ));
            }
            (bulk_lease.take().unwrap(), canonical_path.clone())
        };

        self.notify_lease_revoked(
            lease,
            handle,
            canonical_path,
            SftpBulkRevokeReason::Released,
        );
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    // A new exclusive lease must also exclude existing ordinary handles.
    // Check before OPEN can truncate, including aliases through Unix hard links.
    async fn check_lease_conflict(
        &self,
        path: &Path,
        own_handle: Option<&str>,
        acquiring: bool,
    ) -> std::result::Result<(), SftpErr> {
        #[cfg(unix)]
        let mut target = None;
        for (key, entry) in &self.handles {
            let OpenHandle::File {
                canonical_path,
                bulk_lease,
                #[cfg(unix)]
                identity,
                ..
            } = entry
            else {
                continue;
            };
            if Some(key.as_str()) == own_handle || (!acquiring && bulk_lease.is_none()) {
                continue;
            }
            if canonical_path.starts_with(path) {
                return Err(SftpErr::permission_denied("conflicting bulk lease"));
            }
            #[cfg(unix)]
            {
                if target.is_none() {
                    target = Some(match self.server.metadata(path, false).await {
                        Ok(meta) => Some(file_id(&meta)),
                        Err(err) if err.kind() == ErrorKind::NotFound => None,
                        Err(err) => return Err(SftpErr::from_io(err)),
                    });
                }
                if target == Some(Some(*identity)) {
                    return Err(SftpErr::permission_denied("conflicting bulk lease"));
                }
            }
        }
        Ok(())
    }
}

impl Drop for SftpSessionState<'_> {
    fn drop(&mut self) {
        let drained: Vec<(String, OpenHandle)> = self.handles.drain().collect();
        for (handle, entry) in drained {
            if let OpenHandle::File {
                canonical_path,
                bulk_lease: Some(lease),
                ..
            } = entry
            {
                let _ = lease.revoke_tx.send(true);
                if let Some(ref hook) = self.server.bulk_lease_hook {
                    let _ = hook.tx.try_send(SftpBulkLeaseEvent::Revoke {
                        transfer_token: lease.transfer_token,
                        handle,
                        canonical_path,
                        reason: SftpBulkRevokeReason::SessionDisconnected,
                    });
                }
            }
        }
    }
}

async fn apply_attrs_to_path(path: &Path, attrs: &FileAttrs) -> std::result::Result<(), SftpErr> {
    if let Some(size) = attrs.size {
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .await
            .map_err(SftpErr::from_io)?;
        file.set_len(size).await.map_err(SftpErr::from_io)?;
    }

    #[cfg(unix)]
    if let Some(perm) = attrs.permissions {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(perm & 0o7777))
            .await
            .map_err(SftpErr::from_io)?;
    }

    if let Some((atime, mtime)) = attrs.atime_mtime {
        let std_file = match std::fs::OpenOptions::new().write(true).open(path) {
            Ok(f) => f,
            Err(_) => std::fs::File::open(path).map_err(SftpErr::from_io)?,
        };
        let times = std::fs::FileTimes::new()
            .set_accessed(UNIX_EPOCH + Duration::from_secs(u64::from(atime)))
            .set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(mtime)));
        std_file.set_times(times).map_err(SftpErr::from_io)?;
    }

    if let Some((req_uid, req_gid)) = attrs.uid_gid {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = tokio::fs::metadata(path).await.map_err(SftpErr::from_io)?;
            if meta.uid() != req_uid || meta.gid() != req_gid {
                return Err(SftpErr::unsupported(
                    "changing file uid/gid is not supported by internal SFTP",
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = (req_uid, req_gid);
    }

    Ok(())
}

async fn apply_attrs_to_std_file(
    file: Arc<std::fs::File>,
    attrs: FileAttrs,
) -> std::result::Result<(), SftpErr> {
    tokio::task::spawn_blocking(move || {
        if let Some(size) = attrs.size {
            file.set_len(size).map_err(SftpErr::from_io)?;
        }

        #[cfg(unix)]
        if let Some(perm) = attrs.permissions {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(perm & 0o7777))
                .map_err(SftpErr::from_io)?;
        }

        if let Some((atime, mtime)) = attrs.atime_mtime {
            let times = std::fs::FileTimes::new()
                .set_accessed(UNIX_EPOCH + Duration::from_secs(u64::from(atime)))
                .set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(mtime)));
            file.set_times(times).map_err(SftpErr::from_io)?;
        }

        if let Some((req_uid, req_gid)) = attrs.uid_gid {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let meta = file.metadata().map_err(SftpErr::from_io)?;
                if meta.uid() != req_uid || meta.gid() != req_gid {
                    return Err(SftpErr::unsupported(
                        "changing file uid/gid is not supported by internal SFTP",
                    ));
                }
            }
            #[cfg(not(unix))]
            let _ = (req_uid, req_gid);
        }

        Ok(())
    })
    .await
    .map_err(|e| SftpErr::failure(format!("fsetstat task failed: {e}")))?
}

fn format_longname(name: &str, meta: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    let (mode, nlink, uid, gid) = {
        use std::os::unix::fs::MetadataExt;
        (meta.mode(), meta.nlink(), meta.uid(), meta.gid())
    };
    #[cfg(not(unix))]
    let (mode, nlink, uid, gid) = {
        let m = if meta.is_dir() {
            0o040_755u32
        } else if meta.file_type().is_symlink() {
            0o120_777u32
        } else if meta.permissions().readonly() {
            0o100_444u32
        } else {
            0o100_644u32
        };
        (m, 1u64, 0u32, 0u32)
    };

    let ftype = if meta.is_dir() {
        'd'
    } else if meta.file_type().is_symlink() {
        'l'
    } else {
        '-'
    };
    let perm_char = |bit: u32, ch: char| if mode & bit != 0 { ch } else { '-' };
    let perms = format!(
        "{ftype}{}{}{}{}{}{}{}{}{}",
        perm_char(0o400, 'r'),
        perm_char(0o200, 'w'),
        perm_char(0o100, 'x'),
        perm_char(0o040, 'r'),
        perm_char(0o020, 'w'),
        perm_char(0o010, 'x'),
        perm_char(0o004, 'r'),
        perm_char(0o002, 'w'),
        perm_char(0o001, 'x'),
    );

    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let secs = mtime
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Compact POSIX-style date placeholder with monotonic seconds for deterministic formatting.
    let days_since_epoch = secs / 86_400;
    let time_of_day = secs % 86_400;
    let hour = time_of_day / 3600;
    let min = (time_of_day % 3600) / 60;
    let day = (days_since_epoch % 28) + 1;

    format!(
        "{perms} {nlink:>3} {uid:<8} {gid:<8} {:>8} Jan {day:>2} {hour:02}:{min:02} {name}",
        meta.len()
    )
}

// ---------------------------------------------------------------------------
// Wire framing helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SftpErr {
    pub code: u32,
    pub message: String,
}

impl SftpErr {
    fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn eof() -> Self {
        Self::new(SSH_FX_EOF, "EOF")
    }

    fn permission_denied(msg: impl Into<String>) -> Self {
        Self::new(SSH_FX_PERMISSION_DENIED, msg)
    }

    fn failure(msg: impl Into<String>) -> Self {
        Self::new(SSH_FX_FAILURE, msg)
    }

    fn bad_message(msg: impl Into<String>) -> Self {
        Self::new(SSH_FX_BAD_MESSAGE, msg)
    }

    fn unsupported(msg: impl Into<String>) -> Self {
        Self::new(SSH_FX_OP_UNSUPPORTED, msg)
    }

    fn from_io(err: std::io::Error) -> Self {
        let code = match err.kind() {
            ErrorKind::NotFound => SSH_FX_NO_SUCH_FILE,
            ErrorKind::PermissionDenied => SSH_FX_PERMISSION_DENIED,
            _ => SSH_FX_FAILURE,
        };
        Self::new(code, err.to_string())
    }
}

pub struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> std::result::Result<&'a [u8], SftpErr> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| SftpErr::bad_message("wire length overflow"))?;
        if end > self.buf.len() {
            return Err(SftpErr::bad_message("unexpected EOF in SFTP packet"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> std::result::Result<u8, SftpErr> {
        let b = self.take(1)?;
        Ok(b[0])
    }

    pub fn read_u32(&mut self) -> std::result::Result<u32, SftpErr> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64(&mut self) -> std::result::Result<u64, SftpErr> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_bytes(&mut self) -> std::result::Result<&'a [u8], SftpErr> {
        let len = self.read_u32()? as usize;
        if len > MAX_SFTP_PACKET_BYTES {
            return Err(SftpErr::bad_message("wire string exceeds maximum size"));
        }
        self.take(len)
    }

    pub fn read_string(&mut self) -> std::result::Result<String, SftpErr> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes)
            .map(ToOwned::to_owned)
            .map_err(|_| SftpErr::bad_message("invalid UTF-8 string in SFTP packet"))
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
}

/// Cancel-safe incremental SFTP packet reader for multiplexed `tokio::select!` loops.
struct PacketReader {
    hdr: [u8; 4],
    hdr_filled: usize,
    body: Vec<u8>,
    body_filled: usize,
}

impl PacketReader {
    fn new() -> Self {
        Self {
            hdr: [0u8; 4],
            hdr_filled: 0,
            body: Vec::new(),
            body_filled: 0,
        }
    }

    async fn read_next<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<(u8, Vec<u8>)>> {
        use tokio::io::AsyncReadExt;

        while self.hdr_filled < 4 {
            let n = reader.read(&mut self.hdr[self.hdr_filled..]).await?;
            if n == 0 {
                if self.hdr_filled == 0 {
                    return Ok(None);
                }
                return Err(OxError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated SFTP packet length header",
                )));
            }
            self.hdr_filled += n;
        }

        if self.body.is_empty() {
            let len = u32::from_be_bytes(self.hdr) as usize;
            if len == 0 || len > MAX_SFTP_PACKET_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: len,
                    max: MAX_SFTP_PACKET_BYTES,
                });
            }
            self.body = vec![0u8; len];
            self.body_filled = 0;
        }

        while self.body_filled < self.body.len() {
            let n = reader.read(&mut self.body[self.body_filled..]).await?;
            if n == 0 {
                return Err(OxError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated SFTP packet body",
                )));
            }
            self.body_filled += n;
        }

        let body = std::mem::take(&mut self.body);
        self.hdr_filled = 0;
        self.body_filled = 0;
        let pkt_type = body[0];
        let payload = body[1..].to_vec();
        Ok(Some((pkt_type, payload)))
    }
}

/// Cancel-safe queued SFTP packet writer for multiplexed `tokio::select!` loops.
struct PacketWriter {
    queue: VecDeque<Vec<u8>>,
    front_offset: usize,
    needs_flush: bool,
}

impl PacketWriter {
    fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            front_offset: 0,
            needs_flush: false,
        }
    }

    fn is_empty(&self) -> bool {
        self.queue.is_empty() && !self.needs_flush
    }

    fn pending_packets(&self) -> usize {
        self.queue.len()
    }

    fn enqueue(&mut self, pkt_type: u8, payload: &[u8]) -> Result<()> {
        let total_len = payload
            .len()
            .checked_add(1)
            .ok_or_else(|| OxError::Protocol("SFTP response length overflow".to_owned()))?;
        if total_len > MAX_SFTP_PACKET_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: total_len,
                max: MAX_SFTP_PACKET_BYTES,
            });
        }
        let mut frame = Vec::with_capacity(5 + payload.len());
        frame.extend_from_slice(&(total_len as u32).to_be_bytes());
        frame.push(pkt_type);
        frame.extend_from_slice(payload);
        self.queue.push_back(frame);
        Ok(())
    }

    async fn drive_write<W: AsyncWrite + Unpin>(&mut self, writer: &mut W) -> Result<()> {
        while let Some(front) = self.queue.front() {
            let n = writer.write(&front[self.front_offset..]).await?;
            if n == 0 {
                return Err(OxError::Io(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "SFTP response write returned 0 bytes",
                )));
            }
            self.front_offset += n;
            self.needs_flush = true;
            if self.front_offset >= front.len() {
                self.queue.pop_front();
                self.front_offset = 0;
            }
        }
        if self.needs_flush {
            writer.flush().await?;
            self.needs_flush = false;
        }
        Ok(())
    }

    async fn flush_all<W: AsyncWrite + Unpin>(&mut self, writer: &mut W) -> Result<()> {
        while !self.is_empty() {
            self.drive_write(writer).await?;
        }
        Ok(())
    }
}

fn put_bytes(out: &mut BytesMut, data: &[u8]) {
    out.put_u32(data.len() as u32);
    out.put_slice(data);
}

fn status_reply(id: u32, code: u32, message: &str) -> (u8, BytesMut) {
    let mut out = BytesMut::with_capacity(20 + message.len());
    out.put_u32(id);
    out.put_u32(code);
    put_bytes(&mut out, message.as_bytes());
    put_bytes(&mut out, b""); // language tag
    (SSH_FXP_STATUS, out)
}

#[cfg(test)]
async fn read_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<(u8, Vec<u8>)>> {
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(OxError::Io(err)),
    }

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_SFTP_PACKET_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: len,
            max: MAX_SFTP_PACKET_BYTES,
        });
    }

    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).await?;
    let pkt_type = body[0];
    let payload = body[1..].to_vec();
    Ok(Some((pkt_type, payload)))
}

#[cfg(test)]
async fn write_packet<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pkt_type: u8,
    payload: &[u8],
) -> Result<()> {
    let total_len = payload
        .len()
        .checked_add(1)
        .ok_or_else(|| OxError::Protocol("SFTP response length overflow".to_owned()))?;
    if total_len > MAX_SFTP_PACKET_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: total_len,
            max: MAX_SFTP_PACKET_BYTES,
        });
    }
    let mut hdr = [0u8; 5];
    hdr[..4].copy_from_slice(&(total_len as u32).to_be_bytes());
    hdr[4] = pkt_type;
    writer.write_all(&hdr).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn send_pkt<W: AsyncWrite + Unpin>(w: &mut W, pkt_type: u8, body: &[u8]) {
        write_packet(w, pkt_type, body).await.expect("write_packet");
    }

    async fn recv_pkt<R: AsyncRead + Unpin>(r: &mut R) -> (u8, Vec<u8>) {
        read_packet(r)
            .await
            .expect("read_packet")
            .expect("expected SFTP reply packet")
    }

    fn test_config(root: &Path) -> SftpConfig {
        let config = SftpConfig::new(root);
        #[cfg(target_os = "linux")]
        let config = config.with_root_jail(root);
        config
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn unavailable_jail_is_rejected() {
        let dir = std::env::temp_dir();
        assert!(InternalSftpServer::new(SftpConfig::new(&dir).with_root_jail(&dir)).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn configured_jail_cannot_be_redirected_by_symlink() {
        let dir = make_temp_dir("oxssh-jail-config");
        let alias = dir.join("alias");
        std::os::unix::fs::symlink(&dir, &alias).unwrap();
        assert!(InternalSftpServer::new(SftpConfig::new(&dir).with_root_jail(alias)).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let mut rnd = [0u8; 6];
        rand::rngs::OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sftp_v3_full_lifecycle_and_jail_traversal_rejection() {
        let root = make_temp_dir("oxssh-sftp-jail");
        let outside_dir = make_temp_dir("oxssh-sftp-outside");
        let outside_secret = outside_dir.join("secret.txt");
        std::fs::write(&outside_secret, b"TOP_SECRET_OUTSIDE_JAIL").expect("write outside");

        #[cfg(unix)]
        {
            // Plant a symlink inside the jail pointing outside to test symlink-escape blocking!
            std::os::unix::fs::symlink(&outside_secret, root.join("escape_link"))
                .expect("plant symlink");
            std::os::unix::fs::symlink(&outside_dir, root.join("escape_dir_link"))
                .expect("plant dir symlink");
        }

        let server = InternalSftpServer::new(
            SftpConfig::new(&root)
                .with_root_jail(&root)
                .with_umask(0o027),
        )
        .expect("create InternalSftpServer");

        let (mut client, server_stream) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move { server.serve(server_stream).await });

        // 1. SSH_FXP_INIT -> SSH_FXP_VERSION(3)
        let mut init = BytesMut::new();
        init.put_u32(3);
        send_pkt(&mut client, SSH_FXP_INIT, &init).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_VERSION);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 3);

        // 2. REALPATH "." -> "/" (jailed root, never leaking host path!)
        let mut rp = BytesMut::new();
        rp.put_u32(1);
        put_bytes(&mut rp, b".");
        send_pkt(&mut client, SSH_FXP_REALPATH, &rp).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_NAME);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 1);
        assert_eq!(cur.read_u32().unwrap(), 1);
        assert_eq!(cur.read_string().unwrap(), "/");

        // 3. MKDIR "/docs"
        let mut mk = BytesMut::new();
        mk.put_u32(2);
        put_bytes(&mut mk, b"/docs");
        FileAttrs::default().encode(&mut mk);
        send_pkt(&mut client, SSH_FXP_MKDIR, &mk).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 2);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

        // 4. OPEN "/docs/hello.txt" (WRITE | CREAT | TRUNC)
        let mut open = BytesMut::new();
        open.put_u32(3);
        put_bytes(&mut open, b"/docs/hello.txt");
        open.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
        FileAttrs::default().encode(&mut open);
        send_pkt(&mut client, SSH_FXP_OPEN, &open).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_HANDLE);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 3);
        let handle = cur.read_string().unwrap();

        // 5. WRITE "hello oxssh sftp!"
        let mut wr = BytesMut::new();
        wr.put_u32(4);
        put_bytes(&mut wr, handle.as_bytes());
        wr.put_u64(0);
        put_bytes(&mut wr, b"hello oxssh sftp!");
        send_pkt(&mut client, SSH_FXP_WRITE, &wr).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 4);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

        // 6. FSTAT -> size 17 & umask 0o027 applied (0o666 & !0o027 = 0o640 on Unix)
        let mut fstat = BytesMut::new();
        fstat.put_u32(5);
        put_bytes(&mut fstat, handle.as_bytes());
        send_pkt(&mut client, SSH_FXP_FSTAT, &fstat).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_ATTRS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 5);
        let attrs = FileAttrs::decode(&mut cur).unwrap();
        assert_eq!(attrs.size, Some(17));
        #[cfg(unix)]
        assert_eq!(attrs.permissions.unwrap() & 0o777, 0o640);

        // 7. CLOSE write handle
        let mut cl = BytesMut::new();
        cl.put_u32(6);
        put_bytes(&mut cl, handle.as_bytes());
        send_pkt(&mut client, SSH_FXP_CLOSE, &cl).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 6);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

        // 8. OPEN for READ & READ bytes back
        let mut open_r = BytesMut::new();
        open_r.put_u32(7);
        put_bytes(&mut open_r, b"/docs/hello.txt");
        open_r.put_u32(SSH_FXF_READ);
        FileAttrs::default().encode(&mut open_r);
        send_pkt(&mut client, SSH_FXP_OPEN, &open_r).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_HANDLE);
        let mut cur = WireReader::new(&rbody);
        let _ = cur.read_u32().unwrap();
        let rhandle = cur.read_string().unwrap();

        let mut rd = BytesMut::new();
        rd.put_u32(8);
        put_bytes(&mut rd, rhandle.as_bytes());
        rd.put_u64(0);
        rd.put_u32(1024);
        send_pkt(&mut client, SSH_FXP_READ, &rd).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_DATA);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 8);
        assert_eq!(cur.read_bytes().unwrap(), b"hello oxssh sftp!");

        // Next read past EOF returns SSH_FX_EOF
        let mut rd2 = BytesMut::new();
        rd2.put_u32(9);
        put_bytes(&mut rd2, rhandle.as_bytes());
        rd2.put_u64(17);
        rd2.put_u32(1024);
        send_pkt(&mut client, SSH_FXP_READ, &rd2).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 9);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_EOF);

        let mut cl2 = BytesMut::new();
        cl2.put_u32(10);
        put_bytes(&mut cl2, rhandle.as_bytes());
        send_pkt(&mut client, SSH_FXP_CLOSE, &cl2).await;
        let _ = recv_pkt(&mut client).await;

        // 9. STAT "/docs/hello.txt"
        let mut st = BytesMut::new();
        st.put_u32(11);
        put_bytes(&mut st, b"/docs/hello.txt");
        send_pkt(&mut client, SSH_FXP_STAT, &st).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_ATTRS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 11);
        assert_eq!(FileAttrs::decode(&mut cur).unwrap().size, Some(17));

        // 10. OPENDIR "/docs" + READDIR -> sees "hello.txt", then EOF
        let mut od = BytesMut::new();
        od.put_u32(12);
        put_bytes(&mut od, b"/docs");
        send_pkt(&mut client, SSH_FXP_OPENDIR, &od).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_HANDLE);
        let mut cur = WireReader::new(&rbody);
        let _ = cur.read_u32().unwrap();
        let dhandle = cur.read_string().unwrap();

        let mut rdd = BytesMut::new();
        rdd.put_u32(13);
        put_bytes(&mut rdd, dhandle.as_bytes());
        send_pkt(&mut client, SSH_FXP_READDIR, &rdd).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_NAME);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 13);
        assert_eq!(cur.read_u32().unwrap(), 1);
        assert_eq!(cur.read_string().unwrap(), "hello.txt");

        let mut rdd2 = BytesMut::new();
        rdd2.put_u32(14);
        put_bytes(&mut rdd2, dhandle.as_bytes());
        send_pkt(&mut client, SSH_FXP_READDIR, &rdd2).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 14);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_EOF);

        let mut cld = BytesMut::new();
        cld.put_u32(15);
        put_bytes(&mut cld, dhandle.as_bytes());
        send_pkt(&mut client, SSH_FXP_CLOSE, &cld).await;
        let _ = recv_pkt(&mut client).await;

        // 11. RENAME "/docs/hello.txt" -> "/docs/renamed.txt"
        let mut rn = BytesMut::new();
        rn.put_u32(16);
        put_bytes(&mut rn, b"/docs/hello.txt");
        put_bytes(&mut rn, b"/docs/renamed.txt");
        send_pkt(&mut client, SSH_FXP_RENAME, &rn).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 16);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

        // 12. SYMLINK + READLINK inside jail
        #[cfg(unix)]
        {
            let mut sl = BytesMut::new();
            sl.put_u32(17);
            put_bytes(&mut sl, b"renamed.txt");
            put_bytes(&mut sl, b"/docs/link.txt");
            send_pkt(&mut client, SSH_FXP_SYMLINK, &sl).await;
            let (rtype, rbody) = recv_pkt(&mut client).await;
            assert_eq!(rtype, SSH_FXP_STATUS);
            let mut cur = WireReader::new(&rbody);
            assert_eq!(cur.read_u32().unwrap(), 17);
            assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

            let mut rl = BytesMut::new();
            rl.put_u32(18);
            put_bytes(&mut rl, b"/docs/link.txt");
            send_pkt(&mut client, SSH_FXP_READLINK, &rl).await;
            let (rtype, rbody) = recv_pkt(&mut client).await;
            assert_eq!(rtype, SSH_FXP_NAME);
            let mut cur = WireReader::new(&rbody);
            assert_eq!(cur.read_u32().unwrap(), 18);
            assert_eq!(cur.read_u32().unwrap(), 1);
            assert_eq!(cur.read_string().unwrap(), "renamed.txt");

            // Remove symlink
            let mut rm = BytesMut::new();
            rm.put_u32(19);
            put_bytes(&mut rm, b"/docs/link.txt");
            send_pkt(&mut client, SSH_FXP_REMOVE, &rm).await;
            let (rtype, rbody) = recv_pkt(&mut client).await;
            assert_eq!(rtype, SSH_FXP_STATUS);
            let mut cur = WireReader::new(&rbody);
            assert_eq!(cur.read_u32().unwrap(), 19);
            assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);
        }

        // 13. REMOVE "/docs/renamed.txt" + RMDIR "/docs"
        let mut rm = BytesMut::new();
        rm.put_u32(20);
        put_bytes(&mut rm, b"/docs/renamed.txt");
        send_pkt(&mut client, SSH_FXP_REMOVE, &rm).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 20);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

        let mut rmd = BytesMut::new();
        rmd.put_u32(21);
        put_bytes(&mut rmd, b"/docs");
        send_pkt(&mut client, SSH_FXP_RMDIR, &rmd).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 21);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

        // 14. JAIL TRAVERSAL REJECTION: "../../etc/passwd" MUST fail with SSH_FX_PERMISSION_DENIED!
        for (req_id, bad_path) in [
            (30u32, "../../etc/passwd"),
            (31, "/../../etc/passwd"),
            (32, "a/b/../../../../etc/passwd"),
        ] {
            let mut open_bad = BytesMut::new();
            open_bad.put_u32(req_id);
            put_bytes(&mut open_bad, bad_path.as_bytes());
            open_bad.put_u32(SSH_FXF_READ);
            FileAttrs::default().encode(&mut open_bad);
            send_pkt(&mut client, SSH_FXP_OPEN, &open_bad).await;

            let (rtype, rbody) = recv_pkt(&mut client).await;
            assert_eq!(rtype, SSH_FXP_STATUS);
            let mut cur = WireReader::new(&rbody);
            assert_eq!(cur.read_u32().unwrap(), req_id);
            assert_eq!(
                cur.read_u32().unwrap(),
                SSH_FX_PERMISSION_DENIED,
                "path '{bad_path}' must be rejected with SSH_FX_PERMISSION_DENIED"
            );
        }

        // 15. SYMLINK ESCAPE REJECTION (direct symlink and intermediate dir symlink!)
        #[cfg(unix)]
        for (req_id, escape_path) in [
            (40u32, "/escape_link"),
            (41, "/escape_dir_link/secret.txt"),
            (42, "/escape_dir_link/new_pwned.txt"),
        ] {
            let mut open_esc = BytesMut::new();
            open_esc.put_u32(req_id);
            put_bytes(&mut open_esc, escape_path.as_bytes());
            open_esc.put_u32(if req_id == 42 {
                SSH_FXF_WRITE | SSH_FXF_CREAT
            } else {
                SSH_FXF_READ
            });
            FileAttrs::default().encode(&mut open_esc);
            send_pkt(&mut client, SSH_FXP_OPEN, &open_esc).await;

            let (rtype, rbody) = recv_pkt(&mut client).await;
            assert_eq!(rtype, SSH_FXP_STATUS);
            let mut cur = WireReader::new(&rbody);
            assert_eq!(cur.read_u32().unwrap(), req_id);
            assert_eq!(
                cur.read_u32().unwrap(),
                SSH_FX_PERMISSION_DENIED,
                "symlink escape '{escape_path}' must be rejected"
            );
        }
        assert!(
            !outside_dir.join("new_pwned.txt").exists(),
            "must never create files outside jail via symlink"
        );

        drop(client);
        server_task.await.expect("join").expect("server clean exit");

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside_dir);
    }

    #[tokio::test]
    async fn sftp_read_only_mode_blocks_writes_but_allows_reads() {
        let root = make_temp_dir("oxssh-sftp-ro");
        std::fs::write(root.join("readme.txt"), b"read-only content").expect("write");

        let server = InternalSftpServer::new(
            test_config(&root)
                .with_read_only(true),
        )
        .expect("server");

        let (mut client, server_stream) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move { server.serve(server_stream).await });

        let mut init = BytesMut::new();
        init.put_u32(3);
        send_pkt(&mut client, SSH_FXP_INIT, &init).await;
        let (rtype, _) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_VERSION);

        // Write open denied.
        let mut open_w = BytesMut::new();
        open_w.put_u32(1);
        put_bytes(&mut open_w, b"new.txt");
        open_w.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT);
        FileAttrs::default().encode(&mut open_w);
        send_pkt(&mut client, SSH_FXP_OPEN, &open_w).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 1);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);

        // MKDIR denied.
        let mut mk = BytesMut::new();
        mk.put_u32(2);
        put_bytes(&mut mk, b"sub");
        FileAttrs::default().encode(&mut mk);
        send_pkt(&mut client, SSH_FXP_MKDIR, &mk).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 2);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);

        // Read open allowed!
        let mut open_r = BytesMut::new();
        open_r.put_u32(3);
        put_bytes(&mut open_r, b"readme.txt");
        open_r.put_u32(SSH_FXF_READ);
        FileAttrs::default().encode(&mut open_r);
        send_pkt(&mut client, SSH_FXP_OPEN, &open_r).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_HANDLE);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 3);
        let handle = cur.read_string().unwrap();

        let mut rd = BytesMut::new();
        rd.put_u32(4);
        put_bytes(&mut rd, handle.as_bytes());
        rd.put_u64(0);
        rd.put_u32(256);
        send_pkt(&mut client, SSH_FXP_READ, &rd).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_DATA);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 4);
        assert_eq!(cur.read_bytes().unwrap(), b"read-only content");

        drop(client);
        server_task.await.expect("join").expect("clean exit");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sftp_setstat_fsetstat_lstat_posix_rename_and_chained_dangling_symlink_escape() {
        let root = make_temp_dir("oxssh-sftp-ext");
        let outside = make_temp_dir("oxssh-sftp-ext-out");

        // Plant a 2-hop dangling symlink chain escaping the jail:
        // root/hop1 -> hop2 -> outside/pwned.txt (non-existent!)
        std::os::unix::fs::symlink(outside.join("pwned.txt"), root.join("hop2"))
            .expect("hop2 symlink");
        std::os::unix::fs::symlink("hop2", root.join("hop1")).expect("hop1 symlink");

        let server =
            InternalSftpServer::new(test_config(&root)).expect("server");
        let (mut client, server_stream) = tokio::io::duplex(32 * 1024);
        let server_task = tokio::spawn(async move { server.serve(server_stream).await });

        let mut init = BytesMut::new();
        init.put_u32(3);
        send_pkt(&mut client, SSH_FXP_INIT, &init).await;
        let (rtype, _) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_VERSION);

        // 1. Two-hop dangling symlink O_CREAT MUST be rejected!
        let mut open_hop = BytesMut::new();
        open_hop.put_u32(1);
        put_bytes(&mut open_hop, b"/hop1");
        open_hop.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT);
        FileAttrs::default().encode(&mut open_hop);
        send_pkt(&mut client, SSH_FXP_OPEN, &open_hop).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 1);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);
        assert!(!outside.join("pwned.txt").exists());

        // 2. SYMLINK targeting outside jail ("../../etc/passwd") MUST be rejected!
        let mut bad_sl = BytesMut::new();
        bad_sl.put_u32(2);
        put_bytes(&mut bad_sl, b"../../etc/passwd");
        put_bytes(&mut bad_sl, b"/evil");
        send_pkt(&mut client, SSH_FXP_SYMLINK, &bad_sl).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 2);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);

        // 3. Create file, write 10 bytes, FSETSTAT truncate to 5 bytes & chmod 0o600.
        let mut open = BytesMut::new();
        open.put_u32(3);
        put_bytes(&mut open, b"/a.txt");
        open.put_u32(SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
        FileAttrs::default().encode(&mut open);
        send_pkt(&mut client, SSH_FXP_OPEN, &open).await;
        let (_, rbody) = recv_pkt(&mut client).await;
        let mut cur = WireReader::new(&rbody);
        let _ = cur.read_u32().unwrap();
        let h = cur.read_string().unwrap();

        let mut wr = BytesMut::new();
        wr.put_u32(4);
        put_bytes(&mut wr, h.as_bytes());
        wr.put_u64(0);
        put_bytes(&mut wr, b"0123456789");
        send_pkt(&mut client, SSH_FXP_WRITE, &wr).await;
        let _ = recv_pkt(&mut client).await;

        let mut fset = BytesMut::new();
        fset.put_u32(5);
        put_bytes(&mut fset, h.as_bytes());
        FileAttrs {
            size: Some(5),
            uid_gid: None,
            permissions: Some(0o600),
            atime_mtime: Some((1_700_000_000, 1_700_000_123)),
            extended: Vec::new(),
        }
        .encode(&mut fset);
        send_pkt(&mut client, SSH_FXP_FSETSTAT, &fset).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 5);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

        let mut cl = BytesMut::new();
        cl.put_u32(6);
        put_bytes(&mut cl, h.as_bytes());
        send_pkt(&mut client, SSH_FXP_CLOSE, &cl).await;
        let _ = recv_pkt(&mut client).await;

        // Verify truncated content + permissions via SETSTAT & LSTAT.
        assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"01234");
        let mut setst = BytesMut::new();
        setst.put_u32(7);
        put_bytes(&mut setst, b"/a.txt");
        FileAttrs {
            size: Some(3),
            uid_gid: None,
            permissions: Some(0o640),
            atime_mtime: None,
            extended: Vec::new(),
        }
        .encode(&mut setst);
        send_pkt(&mut client, SSH_FXP_SETSTAT, &setst).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 7);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

        let mut lst = BytesMut::new();
        lst.put_u32(8);
        put_bytes(&mut lst, b"/a.txt");
        send_pkt(&mut client, SSH_FXP_LSTAT, &lst).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_ATTRS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 8);
        let attrs = FileAttrs::decode(&mut cur).unwrap();
        assert_eq!(attrs.size, Some(3));
        assert_eq!(attrs.permissions.unwrap() & 0o777, 0o640);

        // 4. Standard RENAME refuses overwrite, while posix-rename@openssh.com overwrites!
        std::fs::write(root.join("b.txt"), b"existing").unwrap();
        let mut rn = BytesMut::new();
        rn.put_u32(9);
        put_bytes(&mut rn, b"/a.txt");
        put_bytes(&mut rn, b"/b.txt");
        send_pkt(&mut client, SSH_FXP_RENAME, &rn).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 9);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_FAILURE);

        let mut prn = BytesMut::new();
        prn.put_u32(10);
        put_bytes(&mut prn, b"posix-rename@openssh.com");
        put_bytes(&mut prn, b"/a.txt");
        put_bytes(&mut prn, b"/b.txt");
        send_pkt(&mut client, SSH_FXP_EXTENDED, &prn).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 10);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);
        assert_eq!(std::fs::read(root.join("b.txt")).unwrap(), b"012");

        drop(client);
        server_task.await.expect("join").expect("clean exit");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[tokio::test]
    async fn sftp_pipelined_concurrent_writes_and_1mib_reads_and_fsync() {
        let root = make_temp_dir("oxssh-sftp-pipe");
        let server =
            InternalSftpServer::new(test_config(&root)).expect("server");

        let (client, server_stream) = tokio::io::duplex(2 * 1024 * 1024);
        let server_task = tokio::spawn(async move { server.serve(server_stream).await });

        exercise_pipelined_file(client, &root).await;
        server_task.await.expect("join").expect("clean exit");
        let _ = std::fs::remove_dir_all(&root);
    }

    async fn sidecar_pair() -> (
        quinn::Endpoint,
        quinn::Endpoint,
        quinn::Connection,
        quinn::Connection,
    ) {
        use quinn::{ClientConfig, Endpoint, ServerConfig};
        use rustls::pki_types::PrivatePkcs8KeyDer;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.cert.der().clone()).unwrap();
        let config =
            ServerConfig::with_single_cert(vec![cert.cert.der().clone()], key.into()).unwrap();
        let ep = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let mut peer = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        peer.set_default_client_config(
            ClientConfig::with_root_certificates(Arc::new(roots)).unwrap(),
        );
        let connecting = peer.connect(ep.local_addr().unwrap(), "localhost").unwrap();
        let (client_side, server_side) =
            tokio::try_join!(connecting, async { ep.accept().await.unwrap().await }).unwrap();
        (ep, peer, client_side, server_side)
    }

    #[tokio::test]
    async fn ranges_make_progress_in_both_directions_with_first_transfer_held_back() {
        tokio::time::timeout(Duration::from_secs(15), exercise_out_of_order_ranges())
            .await
            .expect("independent ranges must not await the held transfer");
    }

    async fn exercise_out_of_order_ranges() {
        use quinn_bulk::{BulkConfig, BulkSidecarDriver, MemoryBulkSink, MemoryBulkSource};
        let (_ep, _peer, client, server) = sidecar_pair().await;
        let driver = BulkSidecarDriver::from_single(client, BulkConfig::default());
        let driver = driver.pipeline(bulk::pipeline_depth(&driver));
        assert!(driver.pipeline_depth() > 1);
        let root = make_temp_dir("oxssh-v3-ranges");
        let sftp = InternalSftpServer::new(test_config(&root)).unwrap();
        let (mut wire, peer) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(peer);
        let server_task = tokio::spawn(bulk::serve(
            sftp,
            r,
            w,
            BulkSidecarDriver::from_single(server, BulkConfig::default()),
        ));
        send_pkt(&mut wire, SSH_FXP_INIT, &3u32.to_be_bytes()).await;
        let (ty, version) = recv_pkt(&mut wire).await;
        assert_eq!(ty, SSH_FXP_VERSION);
        assert!(
            version
                .windows(bulk::RANGES_V3.len())
                .any(|s| s == bulk::RANGES_V3.as_bytes())
        );

        assert!(
            version
                .windows(OPEN_V3.len())
                .any(|s| s == OPEN_V3.as_bytes())
        );
        for direction in [SftpBulkDirection::Upload, SftpBulkDirection::Download] {
            let upload = direction == SftpBulkDirection::Upload;
            let mut request = BytesMut::new();
            request.put_u32(1);
            put_bytes(&mut request, OPEN_V3.as_bytes());
            put_bytes(&mut request, b"data");
            request.put_u32(if upload {
                SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL
            } else {
                SSH_FXF_READ
            });
            FileAttrs::default().encode(&mut request);
            send_pkt(&mut wire, SSH_FXP_EXTENDED, &request).await;
            let (ty, body) = recv_pkt(&mut wire).await;
            assert_eq!(ty, SSH_FXP_EXTENDED_REPLY, "{body:?}");
            assert_eq!(body[..4], 1u32.to_be_bytes());
            let lease = SftpBulkLeaseReply::decode(&mut WireReader::new(&body[4..])).unwrap();
            assert_eq!(lease.direction, direction);
            assert_eq!(lease.file_size, if upload { 0 } else { 8 });

            let base = if upload { 10u32 } else { 20 };
            for i in 0..if upload { 2u32 } else { 3u32 } {
                let mut range = BytesMut::new();
                range.put_u32(base + i);
                put_bytes(&mut range, bulk::RANGES_V3.as_bytes());
                put_bytes(&mut range, lease.handle.as_bytes());
                put_bytes(&mut range, &lease.transfer_token);
                range.put_u32(1);
                range.put_u32(i);
                range.put_u64(u64::from(i) * 4);
                range.put_u32(4);
                send_pkt(&mut wire, SSH_FXP_EXTENDED, &range).await;
            }

            // Queue CLOSE now. It cannot revoke this lease until both finish.
            let mut close = BytesMut::new();
            close.put_u32(30);
            put_bytes(&mut close, lease.handle.as_bytes());
            send_pkt(&mut wire, SSH_FXP_CLOSE, &close).await;
            if !upload {
                let mut expected = vec![base, base + 1, base + 2];
                for _ in 0..3 {
                    let (ty, body) = recv_pkt(&mut wire).await;
                    assert_eq!(ty, SSH_FXP_EXTENDED_REPLY);
                    let mut cur = WireReader::new(&body);
                    let id = cur.read_u32().unwrap();
                    expected.remove(expected.iter().position(|v| *v == id).unwrap());
                    if id == base + 2 {
                        // EOF is inline even with the two earlier transfers held.
                        assert_eq!(cur.read_u8().unwrap(), SSH_FXP_STATUS);
                        let mut reply = WireReader::new(cur.read_bytes().unwrap());
                        assert_eq!(reply.read_u32().unwrap(), 2);
                        assert_eq!(reply.read_u32().unwrap(), SSH_FX_EOF);
                    }
                    assert_eq!(cur.remaining(), 0);
                }
            }

            // Deliberately do not start transfer zero until one finishes.
            for i in [1u32, 0] {
                let id = base + i;
                let data = if i == 0 { b"abcd" } else { b"efgh" };
                if upload {
                    let mut payload = lease.transfer_token.to_vec();
                    payload.extend_from_slice(data);
                    driver
                        .send_object(id, MemoryBulkSource::new(id, payload))
                        .await
                        .unwrap();
                    let (ty, body) = recv_pkt(&mut wire).await;
                    assert_eq!(ty, SSH_FXP_EXTENDED_REPLY);
                    let mut cur = WireReader::new(&body);
                    assert_eq!(cur.read_u32().unwrap(), id);
                    assert_eq!(cur.read_u8().unwrap(), SSH_FXP_STATUS);
                    let mut reply = WireReader::new(cur.read_bytes().unwrap());
                    assert_eq!(reply.read_u32().unwrap(), i);
                    assert_eq!(reply.read_u32().unwrap(), SSH_FX_OK);
                    let content = std::fs::read(root.join("data")).unwrap();
                    assert_eq!(&content[i as usize * 4..][..4], data);
                } else {
                    let mut sink = MemoryBulkSink::new();
                    driver
                        .receive_transfer_into_sink(id, &mut sink)
                        .await
                        .unwrap();
                    let bytes = sink.into_object(id).unwrap();
                    assert!(bytes.starts_with(&lease.transfer_token));
                    let mut cur = WireReader::new(&bytes[SFTP_BULK_TOKEN_LEN..]);
                    assert_eq!(cur.read_u8().unwrap(), SSH_FXP_DATA);
                    let mut reply = WireReader::new(cur.read_bytes().unwrap());
                    assert_eq!(reply.read_u32().unwrap(), i);
                    assert_eq!(reply.read_bytes().unwrap(), data);
                }
            }
            let (ty, body) = recv_pkt(&mut wire).await;
            assert_eq!(ty, SSH_FXP_STATUS);
            let mut reply = WireReader::new(&body);
            assert_eq!(reply.read_u32().unwrap(), 30);
            assert_eq!(reply.read_u32().unwrap(), SSH_FX_OK);
        }
        drop(wire);
        server_task.await.unwrap().unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn bulk_debug_output_omits_transfer_tokens() {
        let transfer_token = [173; SFTP_BULK_TOKEN_LEN];
        let reply = SftpBulkLeaseReply {
            transfer_token,
            handle: "h".into(),
            canonical_path: "/file".into(),
            file_size: 1,
            direction: SftpBulkDirection::Download,
        };
        let request = SftpBulkExtRequest::Release {
            handle: "h".into(),
            transfer_token,
        };
        let event = SftpBulkLeaseEvent::Revoke {
            transfer_token,
            handle: "h".into(),
            canonical_path: "/file".into(),
            reason: SftpBulkRevokeReason::Released,
        };
        assert!(!format!("{reply:?} {request:?} {event:?}").contains("173"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn jail_rechecks_stale_names_and_retains_open_directory() {
        use std::{fs, os::unix::fs::symlink};
        let base = make_temp_dir("oxssh-stale-parent");
        let jail = base.join("root");
        let outside = base.join("outside");
        let dir = jail.join("dir");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(dir.join("inside"), b"data").unwrap();
        fs::write(outside.join("outside"), b"private").unwrap();
        fs::write(jail.join("source"), b"source").unwrap();
        let server = InternalSftpServer::new(SftpConfig::new(&jail).with_root_jail(&jail)).unwrap();
        let state = SftpSessionState::new(&server);
        let root = server.jail.as_ref().unwrap();
        let (stale, _) = server.resolve_path("dir/outside", true).unwrap();
        let mut reader = DirectoryReader::Jailed(root.read_dir(&dir).unwrap());
        fs::rename(&dir, jail.join("old")).unwrap();
        symlink(&outside, &dir).unwrap();

        let (name, meta) = reader.next().await.unwrap().unwrap();
        assert_eq!((name.as_str(), meta.len()), ("inside", 4));
        assert!(reader.next().await.unwrap().is_none());
        for bulk in [true, false] {
            for (path, flags) in [
                (&stale, SSH_FXF_WRITE | SSH_FXF_TRUNC),
                (&dir.join("new"), SSH_FXF_WRITE | SSH_FXF_CREAT),
            ] {
                assert!(
                    state
                        .open_file(path, flags, &FileAttrs::default(), bulk)
                        .await
                        .is_err()
                );
            }
        }
        assert!(server.metadata(&stale, false).await.is_err());
        assert!(root.read_dir(&dir).is_err());
        assert!(root.remove(&stale, false).is_err());
        assert!(root.mkdir(&dir.join("new"), 0o700).is_err());
        assert!(root.symlink(Path::new("x"), &dir.join("link")).is_err());
        assert!(root.rename(&jail.join("source"), &stale, true).is_err());
        assert!(root.rename(&stale, &jail.join("source"), true).is_err());
        assert_eq!(fs::read(outside.join("outside")).unwrap(), b"private");
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
        assert_eq!(fs::read(jail.join("source")).unwrap(), b"source");
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn jail_pins_setstat_and_bulk_across_leaf_replacement() {
        use std::{fs, os::unix::fs::symlink};
        let base = make_temp_dir("oxssh-stale-leaf");
        let jail = base.join("root");
        fs::create_dir(&jail).unwrap();
        let path = jail.join("file");
        let saved = jail.join("saved");
        let outside = base.join("outside");
        fs::write(&outside, b"outside").unwrap();
        fs::write(&path, b"inside").unwrap();
        symlink(&path, jail.join("absolute")).unwrap();
        let (hook, mut rx) = SftpBulkLeaseHook::channel(2);
        let server = InternalSftpServer::new(
            SftpConfig::new(&jail)
                .with_root_jail(&jail)
                .with_bulk_lease_hook(hook),
        )
        .unwrap();
        let mut state = SftpSessionState::new(&server);
        let root = server.jail.as_ref().unwrap();
        let pin = root.pin(&path, true).unwrap();
        let acquire = state.handle_bulk_acquire(
            1,
            String::new(),
            "absolute".into(),
            SftpBulkDirection::Upload,
            0,
        );
        let coordinator = async {
            let Some(SftpBulkLeaseEvent::Acquire { request, reply }) = rx.recv().await else {
                panic!("missing lease")
            };
            fs::rename(&path, &saved).unwrap();
            symlink(&outside, &path).unwrap();
            assert!(
                root.open(&path, true, true, Some(0o600), false, true)
                    .is_err()
            );
            assert!(
                root.pin(&path, false)
                    .unwrap()
                    .metadata()
                    .unwrap()
                    .is_symlink()
            );
            jail::set_attrs(
                pin,
                FileAttrs {
                    size: Some(3),
                    ..Default::default()
                },
            )
            .unwrap();
            assert_eq!(fs::read(&saved).unwrap(), b"ins");
            request.file.set_len(1).unwrap();
            reply.send(Ok([7; SFTP_BULK_TOKEN_LEN])).unwrap();
        };
        let (result, ()) = tokio::join!(acquire, coordinator);
        result.unwrap();
        assert_eq!(fs::read(&saved).unwrap(), b"i");
        assert_eq!(fs::read(&outside).unwrap(), b"outside");
        fs::remove_dir_all(base).unwrap();
    }

    #[cfg(unix)]
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn jail_rejects_replaced_root_and_unsafe_link_targets() {
        let root = make_temp_dir("oxssh-jail");
        let jail = root.join("jail");
        std::fs::create_dir(&jail).unwrap();
        std::os::unix::fs::symlink(&root, jail.join("outside")).unwrap();
        let server = InternalSftpServer::new(SftpConfig::new(&jail).with_root_jail(&jail)).unwrap();
        let mut state = SftpSessionState::new(&server);
        let _socket = std::os::unix::net::UnixListener::bind(jail.join("socket")).unwrap();
        let mut open = BytesMut::new();
        put_bytes(&mut open, b"socket");
        open.put_u32(SSH_FXF_READ);
        FileAttrs::default().encode(&mut open);
        let err = state
            .handle_open(1, &mut WireReader::new(&open), false)
            .await
            .unwrap_err();
        assert_eq!(err.code, SSH_FX_OP_UNSUPPORTED);
        std::os::unix::fs::symlink(".", jail.join("same")).unwrap();
        for target in ["same/../file", "outside/file", r"a\b/../../file"] {
            let mut body = BytesMut::new();
            put_bytes(&mut body, target.as_bytes());
            put_bytes(&mut body, b"link");
            let err = state
                .handle_symlink(1, &mut WireReader::new(&body))
                .await
                .unwrap_err();
            assert_eq!(err.code, SSH_FX_PERMISSION_DENIED);
            assert!(std::fs::symlink_metadata(jail.join("link")).is_err());
        }
        std::fs::rename(&jail, root.join("old")).unwrap();
        std::os::unix::fs::symlink(&root, &jail).unwrap();
        assert_eq!(
            server.resolve_path("file", true).unwrap_err().code,
            SSH_FX_PERMISSION_DENIED
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn lease_excludes_aliases_and_rejects_replaced_handle_path() {
        let root = make_temp_dir("oxssh-lease");
        let file = root.join("file");
        std::fs::write(&file, b"original").unwrap();
        std::fs::hard_link(&file, root.join("alias")).unwrap();
        let server = InternalSftpServer::new(test_config(&root)).unwrap();
        let mut state = SftpSessionState::new(&server);
        let direction = SftpBulkDirection::Download;
        let (_, reply) = state
            .handle_bulk_acquire(1, String::new(), "file".into(), direction, 0)
            .await
            .unwrap();
        let lease = SftpBulkLeaseReply::decode(&mut WireReader::new(&reply[4..])).unwrap();
        let mut wrong = lease.transfer_token;
        wrong[0] ^= 1;
        assert_eq!(
            state
                .handle_bulk_release(2, lease.handle.clone(), wrong)
                .unwrap_err()
                .code,
            SSH_FX_PERMISSION_DENIED
        );
        for path in ["file", "alias"] {
            let mut body = BytesMut::new();
            put_bytes(&mut body, path.as_bytes());
            body.put_u32(SSH_FXF_WRITE | SSH_FXF_TRUNC);
            FileAttrs::default().encode(&mut body);
            let err = state
                .handle_open(2, &mut WireReader::new(&body), false)
                .await
                .unwrap_err();
            assert_eq!(err.code, SSH_FX_PERMISSION_DENIED);
        }
        assert_eq!(std::fs::read(&file).unwrap(), b"original");
        state
            .handle_bulk_release(3, lease.handle.clone(), lease.transfer_token)
            .unwrap();
        let err = state
            .handle_bulk_acquire(4, String::new(), "alias".into(), direction, 0)
            .await
            .unwrap_err();
        assert_eq!(err.code, SSH_FX_PERMISSION_DENIED);
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, b"replacement").unwrap();
        let err = state
            .handle_bulk_acquire(5, lease.handle, String::new(), direction, 0)
            .await
            .unwrap_err();
        assert_eq!(err.code, SSH_FX_PERMISSION_DENIED);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn open_lease_requires_negotiation_and_preserves_handle_on_denial() {
        let root = make_temp_dir("oxssh-open-lease");
        let (hook, rx) = SftpBulkLeaseHook::channel(1);
        drop(rx); // Simulate a lease coordinator that refuses the request.
        let server = InternalSftpServer::new(
            test_config(&root)
                .with_bulk_lease_hook(hook),
        )
        .unwrap();
        let mut state = SftpSessionState::new(&server);
        let mut request = BytesMut::new();
        request.put_u32(17);
        put_bytes(&mut request, OPEN_V3.as_bytes());
        put_bytes(&mut request, b"once");
        request.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL);
        FileAttrs::default().encode(&mut request);

        let (ty, body) = state.dispatch_barrier(SSH_FXP_EXTENDED, &request).await;
        assert_eq!(ty, SSH_FXP_STATUS);
        assert_eq!(body[4..8], SSH_FX_OP_UNSUPPORTED.to_be_bytes());
        assert!(!root.join("once").exists());

        state.open_lease_enabled = true;
        let (ty, body) = state.dispatch_barrier(SSH_FXP_EXTENDED, &request).await;
        assert_eq!(ty, SSH_FXP_HANDLE);
        assert_eq!(state.handles.len(), 1);
        let mut reply = WireReader::new(&body);
        assert_eq!(reply.read_u32().unwrap(), 17);
        let handle = reply.read_bytes().unwrap();
        let mut write = BytesMut::new();
        write.put_u32(18);
        put_bytes(&mut write, handle);
        write.put_u64(0);
        put_bytes(&mut write, b"ok");
        let (ty, body) = state.dispatch_barrier(SSH_FXP_WRITE, &write).await;
        assert_eq!(ty, SSH_FXP_STATUS);
        assert_eq!(body[4..8], SSH_FX_OK.to_be_bytes());
        assert_eq!(std::fs::read(root.join("once")).unwrap(), b"ok");
        drop(state);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn sftp_sidecar_pipelined_upload_fsync_download_and_close() {
        exercise_sidecar(quinn_bulk::BulkConfig::default()).await;
    }

    #[tokio::test]
    async fn sftp_sidecar_small_budget_preserves_v2_fallback() {
        exercise_sidecar(quinn_bulk::BulkConfig {
            budget: quinn_bulk::MemoryBudget::new(1 << 20, 1 << 20),
            ..Default::default()
        })
        .await;
    }

    async fn exercise_sidecar(config: quinn_bulk::BulkConfig) {
        use quinn_bulk::BulkSidecarDriver;
        let (_ep, _peer, client_side, server_side) = sidecar_pair().await;
        let root = make_temp_dir("oxssh-sftp-sidecar");
        let server = InternalSftpServer::new(test_config(&root)).unwrap();
        let (app, local) = tokio::io::duplex(2 * 1024 * 1024);
        let (raw, remote) = tokio::io::duplex(64 * 1024);
        let (r, w) = tokio::io::split(remote);
        let (stdin, stdout) = tokio::io::split(local);
        let server_task = tokio::spawn(bulk::serve(
            server,
            r,
            w,
            BulkSidecarDriver::from_single(server_side.clone(), config.clone()),
        ));
        let client_task = tokio::spawn(bulk::pump(
            stdin,
            stdout,
            raw,
            BulkSidecarDriver::from_single(client_side.clone(), config),
        ));
        tokio::time::timeout(Duration::from_secs(30), exercise_pipelined_file(app, &root))
            .await
            .expect("sidecar timeout");
        client_task.await.unwrap().unwrap();
        server_task.await.unwrap().unwrap();
        // Both directions must use an object stream, not just inline fallback.
        assert!(client_side.stats().frame_tx.stream > 0);
        assert!(server_side.stats().frame_tx.stream > 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    async fn exercise_pipelined_file(mut client: tokio::io::DuplexStream, root: &Path) {
        // Handshake and inspect advertised extensions in SSH_FXP_VERSION.
        let mut init = BytesMut::new();
        init.put_u32(3);
        send_pkt(&mut client, SSH_FXP_INIT, &init).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_VERSION);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 3);
        let mut exts = HashMap::new();
        while cur.remaining() > 0 {
            let k = cur.read_string().unwrap();
            let v = cur.read_string().unwrap();
            exts.insert(k, v);
        }
        assert_eq!(
            exts.get(SFTP_EXT_POSIX_RENAME).map(String::as_str),
            Some("1")
        );
        assert_eq!(exts.get(SFTP_EXT_FSYNC).map(String::as_str), Some("1"));
        assert_eq!(exts.get(SFTP_EXT_OXSSH_BULK).map(String::as_str), Some("1"));

        // Open file for read+write.
        let mut open = BytesMut::new();
        open.put_u32(1);
        put_bytes(&mut open, b"big.bin");
        open.put_u32(SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
        FileAttrs::default().encode(&mut open);
        send_pkt(&mut client, SSH_FXP_OPEN, &open).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_HANDLE);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 1);
        let handle = cur.read_string().unwrap();

        // Pipeline 32 concurrent 32 KiB writes (= 1 MiB total) WITHOUT awaiting each reply first!
        const CHUNKS: usize = 32;
        const CHUNK_LEN: usize = 32 * 1024;
        let mut expected = vec![0u8; CHUNKS * CHUNK_LEN];
        for i in 0..CHUNKS {
            let start = i * CHUNK_LEN;
            let fill = ((i * 37 + 11) & 0xff) as u8;
            expected[start..start + CHUNK_LEN].fill(fill);
            let mut wr = BytesMut::with_capacity(64 + CHUNK_LEN);
            wr.put_u32(100 + i as u32);
            put_bytes(&mut wr, handle.as_bytes());
            wr.put_u64(start as u64);
            put_bytes(&mut wr, &expected[start..start + CHUNK_LEN]);
            send_pkt(&mut client, SSH_FXP_WRITE, &wr).await;
        }

        // Collect all 32 responses (may complete out of order; verify exact ID set and SSH_FX_OK).
        let mut seen_ids = std::collections::HashSet::new();
        for _ in 0..CHUNKS {
            let (rtype, rbody) = recv_pkt(&mut client).await;
            assert_eq!(rtype, SSH_FXP_STATUS);
            let mut cur = WireReader::new(&rbody);
            let id = cur.read_u32().unwrap();
            let code = cur.read_u32().unwrap();
            assert_eq!(code, SSH_FX_OK);
            assert!(seen_ids.insert(id));
        }
        assert_eq!(seen_ids.len(), CHUNKS);

        // Invoke fsync@openssh.com on the handle.
        let mut fs = BytesMut::new();
        fs.put_u32(200);
        put_bytes(&mut fs, SFTP_EXT_FSYNC.as_bytes());
        put_bytes(&mut fs, handle.as_bytes());
        send_pkt(&mut client, SSH_FXP_EXTENDED, &fs).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 200);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

        // Single 1 MiB SSH_FXP_READ returns the full 1 MiB (proving raised MAX_SFTP_READ_LEN = 1 MiB)!
        let mut rd = BytesMut::new();
        rd.put_u32(201);
        put_bytes(&mut rd, handle.as_bytes());
        rd.put_u64(0);
        rd.put_u32(MAX_SFTP_READ_LEN as u32);
        send_pkt(&mut client, SSH_FXP_READ, &rd).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_DATA);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 201);
        let read_data = cur.read_bytes().unwrap();
        assert_eq!(read_data.len(), MAX_SFTP_READ_LEN);
        assert_eq!(read_data, expected.as_slice());

        // An EOF read must still return a normal SFTP status on either transport.
        let mut eof = BytesMut::new();
        eof.put_u32(203);
        put_bytes(&mut eof, handle.as_bytes());
        eof.put_u64(expected.len() as u64);
        eof.put_u32(CHUNK_LEN as u32);
        send_pkt(&mut client, SSH_FXP_READ, &eof).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 203);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_EOF);

        // Close handle and verify on-disk bytes.
        let mut cl = BytesMut::new();
        cl.put_u32(202);
        put_bytes(&mut cl, handle.as_bytes());
        send_pkt(&mut client, SSH_FXP_CLOSE, &cl).await;
        let _ = recv_pkt(&mut client).await;

        assert_eq!(std::fs::read(root.join("big.bin")).unwrap(), expected);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn sftp_bulk_extension_enforces_jail_read_only_exclusive_lease_and_revocation() {
        let root = make_temp_dir("oxssh-sftp-bulk");
        let outside = make_temp_dir("oxssh-sftp-bulk-out");
        std::fs::write(root.join("payload.bin"), b"0123456789abcdef").unwrap();
        std::fs::write(outside.join("secret.bin"), b"OUTSIDE").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("secret.bin"), root.join("escape_bulk")).unwrap();

        let (hook, mut hook_rx) = SftpBulkLeaseHook::channel(16);
        let expected_token: [u8; SFTP_BULK_TOKEN_LEN] = *b"OXBULK-TOKEN-001";
        let expected_token2: [u8; SFTP_BULK_TOKEN_LEN] = *b"OXBULK-TOKEN-002";

        // Mock bulk coordinator actor recording acquired requests and revocation reasons.
        let (revoke_log_tx, mut revoke_log_rx) = mpsc::channel(16);
        let hook_task = tokio::spawn(async move {
            let mut next = 0usize;
            let mut watches = Vec::new();
            while let Some(ev) = hook_rx.recv().await {
                match ev {
                    SftpBulkLeaseEvent::Acquire { request, reply } => {
                        let tok = if next == 0 {
                            expected_token
                        } else {
                            expected_token2
                        };
                        next += 1;
                        watches.push((request.canonical_path.clone(), request.revoked_rx));
                        let _ = reply.send(Ok(tok));
                    }
                    SftpBulkLeaseEvent::Revoke {
                        transfer_token,
                        handle,
                        reason,
                        ..
                    } => {
                        let _ = revoke_log_tx.send((transfer_token, handle, reason)).await;
                    }
                }
            }
            watches
        });

        let server = InternalSftpServer::new(
            SftpConfig::new(&root)
                .with_root_jail(&root)
                .with_bulk_lease_hook(hook.clone()),
        )
        .expect("server");

        let (mut client, server_stream) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move { server.serve(server_stream).await });

        // Init
        let mut init = BytesMut::new();
        init.put_u32(3);
        send_pkt(&mut client, SSH_FXP_INIT, &init).await;
        let (rtype, _) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_VERSION);

        // 1. Path traversal / symlink escape via oxssh-bulk@oxssh.dev MUST be rejected!
        for (req_id, bad_path) in [(1u32, "../../etc/passwd"), (2, "/escape_bulk")] {
            #[cfg(not(unix))]
            if req_id == 2 {
                continue;
            }
            let mut ext = BytesMut::new();
            ext.put_u32(req_id);
            put_bytes(&mut ext, SFTP_EXT_OXSSH_BULK.as_bytes());
            SftpBulkExtRequest::Acquire {
                handle: String::new(),
                path: bad_path.to_owned(),
                direction: SftpBulkDirection::Download,
                expected_size: 0,
            }
            .encode(&mut ext);
            send_pkt(&mut client, SSH_FXP_EXTENDED, &ext).await;
            let (rtype, rbody) = recv_pkt(&mut client).await;
            assert_eq!(rtype, SSH_FXP_STATUS);
            let mut cur = WireReader::new(&rbody);
            assert_eq!(cur.read_u32().unwrap(), req_id);
            assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);
        }

        // 2. Open "/payload.bin" for read+write and acquire an exclusive Download bulk lease.
        let mut open = BytesMut::new();
        open.put_u32(10);
        put_bytes(&mut open, b"/payload.bin");
        open.put_u32(SSH_FXF_READ | SSH_FXF_WRITE);
        FileAttrs::default().encode(&mut open);
        send_pkt(&mut client, SSH_FXP_OPEN, &open).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_HANDLE);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 10);
        let handle = cur.read_string().unwrap();

        let mut acq = BytesMut::new();
        acq.put_u32(11);
        put_bytes(&mut acq, SFTP_EXT_OXSSH_BULK.as_bytes());
        SftpBulkExtRequest::Acquire {
            handle: handle.clone(),
            path: "/payload.bin".into(),
            direction: SftpBulkDirection::Download,
            expected_size: 0,
        }
        .encode(&mut acq);
        send_pkt(&mut client, SSH_FXP_EXTENDED, &acq).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_EXTENDED_REPLY);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 11);
        let reply = SftpBulkLeaseReply::decode(&mut cur).unwrap();
        assert_eq!(reply.transfer_token, expected_token);
        assert_eq!(reply.handle, handle);
        assert_eq!(reply.canonical_path, "/payload.bin"); // jailed virtual path (never leaks host path!)
        assert_eq!(reply.file_size, 16);
        assert_eq!(reply.direction, SftpBulkDirection::Download);

        // 3. While leased exclusively, normal READ, WRITE, and second Acquire MUST be rejected!
        let mut rd = BytesMut::new();
        rd.put_u32(12);
        put_bytes(&mut rd, handle.as_bytes());
        rd.put_u64(0);
        rd.put_u32(16);
        send_pkt(&mut client, SSH_FXP_READ, &rd).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 12);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);

        let mut wr = BytesMut::new();
        wr.put_u32(13);
        put_bytes(&mut wr, handle.as_bytes());
        wr.put_u64(0);
        put_bytes(&mut wr, b"nope");
        send_pkt(&mut client, SSH_FXP_WRITE, &wr).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 13);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);

        // 4. Explicit Release unlocks normal READ and notifies hook with Released.
        let mut rel = BytesMut::new();
        rel.put_u32(14);
        put_bytes(&mut rel, SFTP_EXT_OXSSH_BULK.as_bytes());
        SftpBulkExtRequest::Release {
            handle: handle.clone(),
            transfer_token: expected_token,
        }
        .encode(&mut rel);
        send_pkt(&mut client, SSH_FXP_EXTENDED, &rel).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 14);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

        let (rev_tok, rev_h, rev_reason) = revoke_log_rx.recv().await.unwrap();
        assert_eq!(rev_tok, expected_token);
        assert_eq!(rev_h, handle);
        assert_eq!(rev_reason, SftpBulkRevokeReason::Released);

        // Normal READ now succeeds!
        let mut rd2 = BytesMut::new();
        rd2.put_u32(15);
        put_bytes(&mut rd2, handle.as_bytes());
        rd2.put_u64(0);
        rd2.put_u32(16);
        send_pkt(&mut client, SSH_FXP_READ, &rd2).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_DATA);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 15);
        assert_eq!(cur.read_bytes().unwrap(), b"0123456789abcdef");

        // 5. Re-acquire lease and close handle via SSH_FXP_CLOSE -> revokes cleanly with HandleClosed!
        let mut acq2 = BytesMut::new();
        acq2.put_u32(16);
        put_bytes(&mut acq2, SFTP_EXT_OXSSH_BULK.as_bytes());
        SftpBulkExtRequest::Acquire {
            handle: handle.clone(),
            path: String::new(),
            direction: SftpBulkDirection::Upload,
            expected_size: 16,
        }
        .encode(&mut acq2);
        send_pkt(&mut client, SSH_FXP_EXTENDED, &acq2).await;
        let (rtype, _) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_EXTENDED_REPLY);

        let mut cl = BytesMut::new();
        cl.put_u32(17);
        put_bytes(&mut cl, handle.as_bytes());
        send_pkt(&mut client, SSH_FXP_CLOSE, &cl).await;
        let (rtype, _) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);

        let (rev_tok2, rev_h2, rev_reason2) = revoke_log_rx.recv().await.unwrap();
        assert_eq!(rev_tok2, expected_token2);
        assert_eq!(rev_h2, handle);
        assert_eq!(rev_reason2, SftpBulkRevokeReason::HandleClosed);

        // 6. Acquire by path and disconnect without closing -> revokes on disconnect!
        let mut acq3 = BytesMut::new();
        acq3.put_u32(18);
        put_bytes(&mut acq3, SFTP_EXT_OXSSH_BULK.as_bytes());
        SftpBulkExtRequest::Acquire {
            handle: String::new(),
            path: "/payload.bin".into(),
            direction: SftpBulkDirection::Download,
            expected_size: 0,
        }
        .encode(&mut acq3);
        send_pkt(&mut client, SSH_FXP_EXTENDED, &acq3).await;
        let (rtype, _) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_EXTENDED_REPLY);

        drop(client);
        server_task.await.expect("join").expect("clean exit");

        let (_, _, rev_reason3) = revoke_log_rx.recv().await.unwrap();
        assert_eq!(rev_reason3, SftpBulkRevokeReason::SessionDisconnected);

        // 7. Read-only mode MUST reject Upload bulk leases while allowing Download bulk leases!
        let ro_server = InternalSftpServer::new(
            SftpConfig::new(&root)
                .with_root_jail(&root)
                .with_read_only(true),
        )
        .expect("ro server");
        let (mut ro_client, ro_stream) = tokio::io::duplex(32 * 1024);
        let ro_task = tokio::spawn(async move { ro_server.serve(ro_stream).await });

        let mut init = BytesMut::new();
        init.put_u32(3);
        send_pkt(&mut ro_client, SSH_FXP_INIT, &init).await;
        let _ = recv_pkt(&mut ro_client).await;

        let mut up_ro = BytesMut::new();
        up_ro.put_u32(1);
        put_bytes(&mut up_ro, SFTP_EXT_OXSSH_BULK.as_bytes());
        SftpBulkExtRequest::Acquire {
            handle: String::new(),
            path: "/new-upload.bin".into(),
            direction: SftpBulkDirection::Upload,
            expected_size: 100,
        }
        .encode(&mut up_ro);
        send_pkt(&mut ro_client, SSH_FXP_EXTENDED, &up_ro).await;
        let (rtype, rbody) = recv_pkt(&mut ro_client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 1);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);
        assert!(!root.join("new-upload.bin").exists());

        let mut dl_ro = BytesMut::new();
        dl_ro.put_u32(2);
        put_bytes(&mut dl_ro, SFTP_EXT_OXSSH_BULK.as_bytes());
        SftpBulkExtRequest::Acquire {
            handle: String::new(),
            path: "/payload.bin".into(),
            direction: SftpBulkDirection::Download,
            expected_size: 0,
        }
        .encode(&mut dl_ro);
        send_pkt(&mut ro_client, SSH_FXP_EXTENDED, &dl_ro).await;
        let (rtype, rbody) = recv_pkt(&mut ro_client).await;
        assert_eq!(rtype, SSH_FXP_EXTENDED_REPLY);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 2);
        let dl_reply = SftpBulkLeaseReply::decode(&mut cur).unwrap();
        assert_eq!(dl_reply.file_size, 16);
        assert_eq!(dl_reply.direction, SftpBulkDirection::Download);

        drop(ro_client);
        ro_task.await.expect("join").expect("clean exit");
        drop(hook);
        let watches = hook_task.await.unwrap();
        assert_eq!(watches.len(), 3);
        for (_, rx) in watches {
            assert!(
                *rx.borrow(),
                "every lease watch must be flipped to revoked=true"
            );
        }

        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
