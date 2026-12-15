//! Built-in pure-Rust async SFTP v3 server (`InternalSftpServer`).
//!
//! Speaks standard SFTP v3 (`draft-ietf-secsh-filexfer-02` + OpenSSH
//! `posix-rename@openssh.com` extension) over any `AsyncRead + AsyncWrite`
//! stream (or split reader/writer pair), with optional:
//! - `read_only`: rejects all mutating operations with `SSH_FX_PERMISSION_DENIED`,
//! - `umask`: enforces permission masks on newly created files and directories,
//! - `start_dir`: starting directory returned by `REALPATH "."` / `""`,
//! - `root_jail`: lexical + canonical symlink-aware chroot confinement that
//!   strictly rejects `..` traversals and symlink escapes outside the jail.
//!
//! Zero locks, zero `unsafe` code.

use std::collections::HashMap;
use std::io::{ErrorKind, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{BufMut, BytesMut};
use oxssh_core::{MAX_FRAME_BYTES, OxError, Result};
use tokio::fs::{File, OpenOptions, ReadDir};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt};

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

/// Default maximum bytes returned in a single `SSH_FXP_READ` response (256 KiB).
pub const DEFAULT_MAX_READ_LEN: usize = 256 * 1024;

/// Maximum directory entries returned per `SSH_FXP_READDIR` response.
const READDIR_BATCH_SIZE: usize = 64;

/// Maximum incoming SFTP packet size (capped to `MAX_FRAME_BYTES` = 4 MiB).
const MAX_SFTP_PACKET_BYTES: usize = MAX_FRAME_BYTES;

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
    /// Optional lexical + canonical root confinement directory. When set, every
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
}

/// Pure-Rust async SFTP v3 subsystem server.
///
/// Immutable configuration after construction — spawn/serve any number of
/// SFTP streams with zero shared locks.
#[derive(Debug, Clone)]
pub struct InternalSftpServer {
    canonical_start_dir: PathBuf,
    canonical_jail: Option<PathBuf>,
    /// Components of `canonical_start_dir` relative to `canonical_jail` when jailed.
    jailed_start_rel: Vec<String>,
    read_only: bool,
    #[cfg_attr(not(unix), allow(dead_code))]
    umask: Option<u32>,
    max_open_handles: usize,
    max_read_len: usize,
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

        Ok(Self {
            canonical_start_dir,
            canonical_jail,
            jailed_start_rel,
            read_only: config.read_only,
            umask: config.umask,
            max_open_handles: config.max_open_handles.max(1),
            max_read_len: config.max_read_len.clamp(1024, MAX_SFTP_PACKET_BYTES - 64),
        })
    }

    /// Serve a complete SFTP v3 session over any combined `AsyncRead + AsyncWrite` stream.
    pub async fn serve<S>(&self, mut stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let mut state = SftpSessionState::new(self);

        // Expect `SSH_FXP_INIT` first.
        let Some((pkt_type, payload)) = read_packet(&mut stream).await? else {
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

        // Reply with `SSH_FXP_VERSION` (3) + `posix-rename@openssh.com` extension.
        let mut resp = BytesMut::with_capacity(64);
        resp.put_u32(SFTP_PROTOCOL_VERSION);
        put_bytes(&mut resp, b"posix-rename@openssh.com");
        put_bytes(&mut resp, b"1");
        write_packet(&mut stream, SSH_FXP_VERSION, &resp).await?;

        // Request/response dispatch loop (single-owner, zero locks).
        while let Some((pkt_type, payload)) = read_packet(&mut stream).await? {
            let (resp_type, resp_body) = state.dispatch(pkt_type, &payload).await;
            write_packet(&mut stream, resp_type, &resp_body).await?;
        }

        Ok(())
    }

    /// Serve an SFTP v3 session over a split `(AsyncRead, AsyncWrite)` pair
    /// (e.g., QUIC `(RecvStream, SendStream)`).
    pub async fn serve_split<R, W>(&self, mut reader: R, mut writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut state = SftpSessionState::new(self);

        let Some((pkt_type, payload)) = read_packet(&mut reader).await? else {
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

        let mut resp = BytesMut::with_capacity(64);
        resp.put_u32(SFTP_PROTOCOL_VERSION);
        put_bytes(&mut resp, b"posix-rename@openssh.com");
        put_bytes(&mut resp, b"1");
        write_packet(&mut writer, SSH_FXP_VERSION, &resp).await?;

        while let Some((pkt_type, payload)) = read_packet(&mut reader).await? {
            let (resp_type, resp_body) = state.dispatch(pkt_type, &payload).await;
            write_packet(&mut writer, resp_type, &resp_body).await?;
        }

        Ok(())
    }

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
        let real = resolve_components_in_jail(jail, &components, follow_final_symlink)?;
        let virtual_path = host_to_virtual_path(jail, &real)?;
        Ok((real, virtual_path))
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

/// Walk `components` step-by-step under `canonical_jail`, checking every
/// symlink component so neither intermediate nor final symlinks can escape.
fn resolve_components_in_jail(
    canonical_jail: &Path,
    components: &[String],
    follow_final_symlink: bool,
) -> std::result::Result<PathBuf, SftpErr> {
    let mut cur = canonical_jail.to_path_buf();

    for (idx, comp) in components.iter().enumerate() {
        let is_last = idx + 1 == components.len();
        let next = cur.join(comp);

        match std::fs::symlink_metadata(&next) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                // Remaining components do not exist yet; append them lexically.
                cur = next;
                for rest in &components[idx + 1..] {
                    cur.push(rest);
                }
                break;
            }
            Err(err) => return Err(SftpErr::from_io(err)),
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if is_last && !follow_final_symlink {
                        // Do not follow final symlink (LSTAT / REMOVE / READLINK / RENAME).
                        cur = next;
                    } else {
                        match std::fs::canonicalize(&next) {
                            Ok(resolved) => {
                                if !resolved.starts_with(canonical_jail) {
                                    return Err(SftpErr::permission_denied(
                                        "symlink target escapes root jail",
                                    ));
                                }
                                cur = resolved;
                            }
                            Err(err) if err.kind() == ErrorKind::NotFound => {
                                // Dangling symlink: follow symlink hops iteratively
                                // (up to 40 hops to stop ELOOP) so even multi-hop
                                // dangling symlink chains cannot escape the jail!
                                cur = resolve_dangling_symlink_in_jail(canonical_jail, &cur, &next)?;
                            }
                            Err(err) => return Err(SftpErr::from_io(err)),
                        }
                    }
                } else {
                    cur = next;
                }
            }
        }
    }

    if !cur.starts_with(canonical_jail) {
        return Err(SftpErr::permission_denied(
            "resolved path escapes root jail",
        ));
    }

    Ok(cur)
}

fn resolve_dangling_symlink_in_jail(
    canonical_jail: &Path,
    initial_parent: &Path,
    initial_link: &Path,
) -> std::result::Result<PathBuf, SftpErr> {
    const MAX_SYMLINK_HOPS: usize = 40;
    let mut parent = initial_parent.to_path_buf();
    let mut link = initial_link.to_path_buf();

    for _ in 0..MAX_SYMLINK_HOPS {
        let target = std::fs::read_link(&link).map_err(SftpErr::from_io)?;
        let candidate = if target.is_absolute() {
            lexical_normalize(&target)
        } else {
            lexical_normalize(&parent.join(&target))
        };
        if !candidate.starts_with(canonical_jail) {
            return Err(SftpErr::permission_denied(
                "dangling symlink target escapes root jail",
            ));
        }

        match std::fs::symlink_metadata(&candidate) {
            Err(err) if err.kind() == ErrorKind::NotFound => {
                // Reached non-existent leaf inside canonical_jail; also ensure
                // every existing ancestor of `candidate` stays canonical inside jail.
                let mut ancestor = candidate.as_path();
                while let Some(p) = ancestor.parent() {
                    if let Ok(canon) = std::fs::canonicalize(p) {
                        if !canon.starts_with(canonical_jail) {
                            return Err(SftpErr::permission_denied(
                                "dangling symlink ancestor escapes root jail",
                            ));
                        }
                        let suffix = candidate
                            .strip_prefix(p)
                            .map_err(|_| SftpErr::permission_denied("path outside root jail"))?;
                        return Ok(canon.join(suffix));
                    }
                    ancestor = p;
                }
                return Ok(candidate);
            }
            Err(err) => return Err(SftpErr::from_io(err)),
            Ok(meta) if meta.file_type().is_symlink() => {
                parent = candidate
                    .parent()
                    .unwrap_or(canonical_jail)
                    .to_path_buf();
                link = candidate;
            }
            Ok(_) => {
                let canon = std::fs::canonicalize(&candidate).map_err(SftpErr::from_io)?;
                if !canon.starts_with(canonical_jail) {
                    return Err(SftpErr::permission_denied(
                        "symlink target escapes root jail",
                    ));
                }
                return Ok(canon);
            }
        }
    }

    Err(SftpErr::failure("too many levels of symbolic links"))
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
// Per-session mutable handle table (single-owner, zero locks)
// ---------------------------------------------------------------------------

enum OpenHandle {
    File {
        file: File,
        readable: bool,
        writable: bool,
        append: bool,
    },
    Dir {
        reader: ReadDir,
    },
}

struct SftpSessionState<'a> {
    server: &'a InternalSftpServer,
    handles: HashMap<String, OpenHandle>,
    next_handle_id: u64,
}

impl<'a> SftpSessionState<'a> {
    fn new(server: &'a InternalSftpServer) -> Self {
        Self {
            server,
            handles: HashMap::new(),
            next_handle_id: 1,
        }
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

    async fn dispatch(&mut self, pkt_type: u8, payload: &[u8]) -> (u8, BytesMut) {
        let mut cur = WireReader::new(payload);
        let id = match cur.read_u32() {
            Ok(id) => id,
            Err(err) => return status_reply(0, err.code, &err.message),
        };

        let result = match pkt_type {
            SSH_FXP_OPEN => self.handle_open(id, &mut cur).await,
            SSH_FXP_CLOSE => self.handle_close(id, &mut cur).await,
            SSH_FXP_READ => self.handle_read(id, &mut cur).await,
            SSH_FXP_WRITE => self.handle_write(id, &mut cur).await,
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

    async fn handle_open(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let pflags = cur.read_u32()?;
        let attrs = FileAttrs::decode(cur)?;

        let readable = (pflags & SSH_FXF_READ) != 0;
        let append = (pflags & SSH_FXF_APPEND) != 0;
        let writable = (pflags & SSH_FXF_WRITE) != 0 || append;
        let creat = (pflags & SSH_FXF_CREAT) != 0;
        let trunc = (pflags & SSH_FXF_TRUNC) != 0;
        let excl = (pflags & SSH_FXF_EXCL) != 0;

        if writable || creat || trunc || excl {
            self.check_writable()?;
        }

        let (real_path, _) = self.server.resolve_path(&raw_path, true)?;

        // Reject opening an existing directory as a regular file.
        let existed_before = match tokio::fs::metadata(&real_path).await {
            Ok(meta) => {
                if meta.is_dir() {
                    return Err(SftpErr::failure("cannot open directory with SSH_FXP_OPEN"));
                }
                true
            }
            Err(_) => false,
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

        let file = opts.open(&real_path).await.map_err(SftpErr::from_io)?;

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

        let handle_id = self.alloc_handle(OpenHandle::File {
            file,
            readable: readable || !writable,
            writable,
            append,
        })?;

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
            mut file, writable, ..
        } = entry
            && writable
        {
            file.flush().await.map_err(SftpErr::from_io)?;
        }
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    async fn handle_read(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let handle = cur.read_string()?;
        let offset = cur.read_u64()?;
        let req_len = (cur.read_u32()? as usize).min(self.server.max_read_len);

        let entry = self
            .handles
            .get_mut(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File { file, readable, .. } = entry else {
            return Err(SftpErr::failure("handle is not a file"));
        };
        if !*readable {
            return Err(SftpErr::permission_denied("file handle not opened for reading"));
        }

        file.seek(SeekFrom::Start(offset))
            .await
            .map_err(SftpErr::from_io)?;
        let mut buf = vec![0u8; req_len];
        let n = file.read(&mut buf).await.map_err(SftpErr::from_io)?;
        if n == 0 {
            return Err(SftpErr::eof());
        }

        let mut out = BytesMut::with_capacity(8 + n);
        out.put_u32(id);
        put_bytes(&mut out, &buf[..n]);
        Ok((SSH_FXP_DATA, out))
    }

    async fn handle_write(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let handle = cur.read_string()?;
        let offset = cur.read_u64()?;
        let data = cur.read_bytes()?;

        let entry = self
            .handles
            .get_mut(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File {
            file,
            writable,
            append,
            ..
        } = entry
        else {
            return Err(SftpErr::failure("handle is not a file"));
        };
        if !*writable {
            return Err(SftpErr::permission_denied("file handle not opened for writing"));
        }

        if *append {
            file.seek(SeekFrom::End(0))
                .await
                .map_err(SftpErr::from_io)?;
        } else {
            file.seek(SeekFrom::Start(offset))
                .await
                .map_err(SftpErr::from_io)?;
        }
        file.write_all(data).await.map_err(SftpErr::from_io)?;
        file.flush().await.map_err(SftpErr::from_io)?;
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
        let meta = if follow_symlinks {
            tokio::fs::metadata(&real_path).await
        } else {
            tokio::fs::symlink_metadata(&real_path).await
        }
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
        let meta = file.metadata().await.map_err(SftpErr::from_io)?;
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
            .get_mut(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File { file, .. } = entry else {
            return Err(SftpErr::failure("handle is not a file"));
        };

        apply_attrs_to_file(file, &attrs).await?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    async fn handle_opendir(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let (real_path, _) = self.server.resolve_path(&raw_path, true)?;
        let meta = tokio::fs::metadata(&real_path)
            .await
            .map_err(SftpErr::from_io)?;
        if !meta.is_dir() {
            return Err(SftpErr::failure("not a directory"));
        }
        let reader = tokio::fs::read_dir(&real_path)
            .await
            .map_err(SftpErr::from_io)?;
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
            match reader.next_entry().await.map_err(SftpErr::from_io)? {
                Some(dir_entry) => {
                    let name = dir_entry.file_name().to_string_lossy().into_owned();
                    let meta = match tokio::fs::symlink_metadata(dir_entry.path()).await {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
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
        let target = tokio::fs::read_link(&real_path)
            .await
            .map_err(SftpErr::from_io)?;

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
            return Err(SftpErr::permission_denied("symlink target contains NUL byte"));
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
            let target_comps = self.server.lexical_jailed_components(&raw_target, &parent_rel)?;
            if raw_target.starts_with('/') || raw_target.starts_with('\\') {
                // Absolute virtual target inside jail maps onto canonical jail prefix.
                let mut host_target = jail.clone();
                for c in target_comps {
                    host_target.push(c);
                }
                host_target
            } else {
                PathBuf::from(&raw_target)
            }
        } else {
            PathBuf::from(&raw_target)
        };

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
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let ext_name = cur.read_string()?;
        match ext_name.as_str() {
            "posix-rename@openssh.com" => self.handle_rename(id, cur, true).await,
            _ => Err(SftpErr::unsupported(format!(
                "unsupported SFTP extension '{ext_name}'"
            ))),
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

async fn apply_attrs_to_file(file: &File, attrs: &FileAttrs) -> std::result::Result<(), SftpErr> {
    if let Some(size) = attrs.size {
        file.set_len(size).await.map_err(SftpErr::from_io)?;
    }

    #[cfg(unix)]
    if let Some(perm) = attrs.permissions {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(perm & 0o7777))
            .await
            .map_err(SftpErr::from_io)?;
    }

    if let Some((atime, mtime)) = attrs.atime_mtime {
        let cloned = file.try_clone().await.map_err(SftpErr::from_io)?;
        let std_file = cloned.into_std().await;
        let times = std::fs::FileTimes::new()
            .set_accessed(UNIX_EPOCH + Duration::from_secs(u64::from(atime)))
            .set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(mtime)));
        std_file.set_times(times).map_err(SftpErr::from_io)?;
    }

    if let Some((req_uid, req_gid)) = attrs.uid_gid {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = file.metadata().await.map_err(SftpErr::from_io)?;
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

async fn read_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<(u8, Vec<u8>)>> {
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
    use rand::TryRngCore;

    async fn send_pkt<W: AsyncWrite + Unpin>(w: &mut W, pkt_type: u8, body: &[u8]) {
        write_packet(w, pkt_type, body).await.expect("write_packet");
    }

    async fn recv_pkt<R: AsyncRead + Unpin>(r: &mut R) -> (u8, Vec<u8>) {
        read_packet(r)
            .await
            .expect("read_packet")
            .expect("expected SFTP reply packet")
    }

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let mut rnd = [0u8; 6];
        rand::rngs::OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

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
            SftpConfig::new(&root)
                .with_root_jail(&root)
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
        put_bytes(&mut open_w, b"/new.txt");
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
        put_bytes(&mut mk, b"/sub");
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
        put_bytes(&mut open_r, b"/readme.txt");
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
    #[tokio::test]
    async fn sftp_setstat_fsetstat_lstat_posix_rename_and_chained_dangling_symlink_escape() {
        let root = make_temp_dir("oxssh-sftp-ext");
        let outside = make_temp_dir("oxssh-sftp-ext-out");

        // Plant a 2-hop dangling symlink chain escaping the jail:
        // root/hop1 -> hop2 -> outside/pwned.txt (non-existent!)
        std::os::unix::fs::symlink(outside.join("pwned.txt"), root.join("hop2"))
            .expect("hop2 symlink");
        std::os::unix::fs::symlink("hop2", root.join("hop1")).expect("hop1 symlink");

        let server = InternalSftpServer::new(SftpConfig::new(&root).with_root_jail(&root))
            .expect("server");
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
}
