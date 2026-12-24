//! Zero-lock client connector for the jump host's per-session `0600` local Unix socket
//! (`OXSSH_NESTED_SOCK`), used as the primary out-of-band nested-hop coordination channel.

use bytes::BytesMut;
use oxssh_core::OXSSH_NESTED_SOCK_ENV;
use oxssh_platform::LocalIpcStream;
use oxssh_shell::AnsiExtMessage;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use super::*;

const MAX_NESTED_SOCK_FRAME_BYTES: usize = 256 * 1024;
const NESTED_SOCK_CONNECT_TIMEOUT: Duration = Duration::from_millis(100);
pub(super) const NESTED_SOCK_HANDSHAKE_WAIT: Duration = Duration::from_millis(50);

/// Bidirectional message handle to the outer `oxsshd` `SessionHolder`'s `OXSSH_NESTED_SOCK`.
pub(super) struct NestedSockClient {
    tx: mpsc::Sender<AnsiExtMessage>,
    rx: mpsc::Receiver<AnsiExtMessage>,
}

impl NestedSockClient {
    /// Connect to `OXSSH_NESTED_SOCK` if set, valid, user-owned `0600`, and reachable.
    pub(super) async fn connect_from_env() -> Option<Self> {
        let raw = std::env::var_os(OXSSH_NESTED_SOCK_ENV)?;
        if raw.is_empty() {
            return None;
        }
        Self::connect_path(Path::new(&raw)).await
    }

    pub(super) async fn connect_path(path: &Path) -> Option<Self> {
        #[cfg(unix)]
        let euid = oxssh_platform::current_euid();

        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let parent_meta = std::fs::symlink_metadata(parent).ok()?;
            if !parent_meta.file_type().is_dir()
                || !is_trusted_nested_peer_uid(parent_meta.uid(), euid)
                || (parent_meta.permissions().mode() & 0o022 != 0
                    && parent_meta.permissions().mode() & 0o1000 == 0)
            {
                return None;
            }
            let meta = std::fs::symlink_metadata(path).ok()?;
            if !meta.file_type().is_socket() {
                return None;
            }
            if meta.uid() != euid {
                return None;
            }
            if (meta.permissions().mode() & 0o077) != 0 {
                return None;
            }
        }

        let stream = tokio::time::timeout(
            NESTED_SOCK_CONNECT_TIMEOUT,
            LocalIpcStream::connect(path),
        )
        .await
        .ok()?
        .ok()?;

        #[cfg(unix)]
        {
            let peer_uid = stream.peer_uid().ok()?;
            if !is_trusted_nested_peer_uid(peer_uid, euid) {
                return None;
            }
        }

        let (out_tx, out_rx) = mpsc::channel::<AnsiExtMessage>(64);
        let (in_tx, in_rx) = mpsc::channel::<AnsiExtMessage>(64);
        tokio::spawn(run_nested_sock_io(stream, out_rx, in_tx));
        Some(Self {
            tx: out_tx,
            rx: in_rx,
        })
    }

    pub(super) fn try_send(&self, msg: AnsiExtMessage) -> bool {
        self.tx.try_send(msg).is_ok()
    }

    pub(super) async fn recv(&mut self) -> Option<AnsiExtMessage> {
        self.rx.recv().await
    }
}

async fn run_nested_sock_io(
    mut stream: LocalIpcStream,
    mut out_rx: mpsc::Receiver<AnsiExtMessage>,
    in_tx: mpsc::Sender<AnsiExtMessage>,
) {
    let mut read_buf = BytesMut::with_capacity(4096);
    loop {
        while let Some(res) = try_pop_msg(&mut read_buf) {
            match res {
                Ok(msg) => {
                    if in_tx.send(msg).await.is_err() {
                        return;
                    }
                }
                Err(()) => return,
            }
        }

        tokio::select! {
            biased;
            maybe_out = out_rx.recv() => {
                let Some(msg) = maybe_out else {
                    break;
                };
                let Ok(json) = serde_json::to_vec(&msg) else {
                    continue;
                };
                if json.is_empty() || json.len() > MAX_NESTED_SOCK_FRAME_BYTES {
                    continue;
                }
                let mut frame = Vec::with_capacity(4 + json.len());
                frame.extend_from_slice(&(json.len() as u32).to_be_bytes());
                frame.extend_from_slice(&json);
                if stream.write_all(&frame).await.is_err() || stream.flush().await.is_err() {
                    break;
                }
            }
            read_res = stream.read_buf(&mut read_buf) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
}

fn try_pop_msg(buf: &mut BytesMut) -> Option<std::result::Result<AnsiExtMessage, ()>> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 || len > MAX_NESTED_SOCK_FRAME_BYTES {
        return Some(Err(()));
    }
    if buf.len() < 4 + len {
        return None;
    }
    let _hdr = buf.split_to(4);
    let body = buf.split_to(len);
    Some(serde_json::from_slice::<AnsiExtMessage>(&body).map_err(|_| ()))
}

#[cfg(unix)]
pub(crate) const fn is_trusted_nested_peer_uid(peer_uid: u32, current_euid: u32) -> bool {
    peer_uid == current_euid || peer_uid == 0
}
