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

mod protocol_constants;
pub use protocol_constants::*;

/// Maximum directory entries returned per `SSH_FXP_READDIR` response.
const READDIR_BATCH_SIZE: usize = 64;

/// Maximum incoming SFTP packet size (capped to `MAX_FRAME_BYTES` = 4 MiB).
const MAX_SFTP_PACKET_BYTES: usize = MAX_FRAME_BYTES;

/// Optional lock-free hook connecting [`InternalSftpServer`] to a session's bulk sidecar actor.
#[derive(Debug, Clone)]
pub struct SftpBulkLeaseHook {
    tx: mpsc::Sender<SftpBulkLeaseEvent>,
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

pub struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

/// Cancel-safe incremental SFTP packet reader for multiplexed `tokio::select!` loops.
struct PacketReader {
    hdr: [u8; 4],
    hdr_filled: usize,
    body: Vec<u8>,
    body_filled: usize,
}

/// Cancel-safe queued SFTP packet writer for multiplexed `tokio::select!` loops.
struct PacketWriter {
    queue: VecDeque<Vec<u8>>,
    front_offset: usize,
    needs_flush: bool,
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
mod tests;

mod sftp_bulk_ext_request;
pub use sftp_bulk_ext_request::*;
mod sftp_bulk_lease_event;
pub use sftp_bulk_lease_event::*;
mod sftp_bulk_lease_hook;
pub use sftp_bulk_lease_hook::*;
mod file_attrs;
pub use file_attrs::*;
mod paths;
mod serve;
use paths::*;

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
mod write_all_at_portable;
#[cfg(unix)]
use write_all_at_portable::*;
#[cfg(windows)]
mod write_all_at_portable_support;
#[cfg(windows)]
use write_all_at_portable_support::*;

fn token_matches(expected: &[u8; SFTP_BULK_TOKEN_LEN], supplied: &[u8]) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(expected, supplied).is_ok()
}

#[cfg(unix)]
fn file_id(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

mod directories;
mod directory_reader;
mod dispatch;
mod extensions;
mod file_io;
mod format_longname;
mod leases;
mod open_file;
mod pipelining;
use format_longname::*;
mod sftp_err;
pub use sftp_err::*;
mod packet_reader;
mod packet_writer;
mod wire_reader;
use packet_writer::*;
