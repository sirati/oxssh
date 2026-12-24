use super::*;

#[cfg(unix)]
#[path = "nested_ipc_unix.rs"]
mod nested_ipc_unix;

/// Maximum single JSON frame size exchanged on a session's `OXSSH_NESTED_SOCK` Unix socket.
pub const MAX_NESTED_IPC_FRAME_BYTES: usize = 256 * 1024;

/// Persisted per-hop nested coordination metadata owned by [`SessionHolder`] so
/// reconnect, `--persist`, and `--attach` immediately resync active nested hops.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NestedHopEntry {
    /// Local nested-socket connection id (`Some(id)` for `OXSSH_NESTED_SOCK`, `None` for APC).
    #[serde(default)]
    pub conn_id: Option<u64>,
    pub session_nonce: u64,
    pub hop_depth: u8,
    pub inner_shell_assist: bool,
    #[serde(default)]
    pub inner_nested_passthrough: bool,
    #[serde(default)]
    pub feature_query_seen: bool,
    pub rtt_ms: Option<u32>,
    pub loss_ppm: u32,
    pub alt_screen: bool,
    pub password_prompt: bool,
    pub cursor_visible: bool,
    pub mouse_mode: bool,
}

/// Active local Unix socket connection from an inner `oxssh` process to [`SessionHolder`].
pub(super) struct NestedConnState {
    pub(super) reply_tx: mpsc::Sender<Vec<u8>>,
    pub(super) last_beacon: Option<Vec<u8>>,
    pub(super) acked: bool,
}

/// Bound `0600` local IPC listener for `OXSSH_NESTED_SOCK` whose `Drop` unlinks the
/// socket first and then removes its private `0700` parent directory (if created).
pub struct BoundNestedSocket {
    listener: Option<LocalIpcListener>,
    #[cfg(unix)]
    dir: Option<PathBuf>,
    path: PathBuf,
}

impl BoundNestedSocket {
    /// Return the bound local socket / named pipe path exported in `OXSSH_NESTED_SOCK`.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for BoundNestedSocket {
    fn drop(&mut self) {
        let _ = self.listener.take();
        #[cfg(unix)]
        if let Some(ref dir) = self.dir {
            let _ = std::fs::remove_dir(dir);
        }
    }
}

/// Compute a private `0600` nested-coordination socket path (and optional `0700` parent dir)
/// reachable by `target_uid` and safely under Unix's 104-byte `sun_path` limit.
pub fn prepare_nested_sock_path(
    sessions_dir: Option<&Path>,
    session_id: SessionId,
    target_uid: u32,
) -> (Option<PathBuf>, PathBuf) {
    let short = hex::encode(&session_id.0[..8]);
    #[cfg(unix)]
    {
        if oxssh_platform::current_euid() == target_uid
            && let Some(dir) = sessions_dir
        {
            let candidate = dir.join(format!("n-{short}.sock"));
            if candidate.as_os_str().len() <= 96 {
                return (None, candidate);
            }
        }
        let base = pick_unix_nested_base_dir(target_uid);
        let dir = base.join(format!("oxssh-n-{short}"));
        let sock = dir.join("s.sock");
        (Some(dir), sock)
    }
    #[cfg(windows)]
    {
        let _ = (sessions_dir, target_uid);
        (None, PathBuf::from(format!(r"\\.\pipe\oxssh-nested-{short}")))
    }
}

#[cfg(unix)]
fn pick_unix_nested_base_dir(target_uid: u32) -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let run_user = PathBuf::from(format!("/run/user/{target_uid}"));
        if let Ok(meta) = std::fs::symlink_metadata(&run_user)
            && meta.file_type().is_dir()
            && meta.uid() == target_uid
            && (meta.permissions().mode() & 0o022) == 0
            && run_user.as_os_str().len() <= 64
        {
            return run_user;
        }
    }
    let _ = target_uid;
    let tmp = std::env::temp_dir();
    if tmp.as_os_str().len() > 64 {
        PathBuf::from("/tmp")
    } else {
        tmp
    }
}

/// Bind the per-session `0600` nested-coordination socket configured in `config`,
/// transferring ownership to `(nested_peer_uid, nested_peer_gid)` when running as root.
pub fn bind_nested_socket(config: &SessionConfig) -> Result<Option<BoundNestedSocket>> {
    let Some(ref sock_path) = config.nested_sock_path else {
        return Ok(None);
    };

    #[cfg(unix)]
    let created_dir = if let Some(ref dir) = config.nested_sock_dir {
        Some((dir.as_path(), nested_ipc_unix::create_nested_sock_dir_strict(dir)?))
    } else {
        if let Some(parent) = sock_path.parent() {
            create_private_dir(parent)?;
        }
        None
    };

    let listener = match LocalIpcListener::bind(sock_path, config.nested_peer_uid) {
        Ok(l) => l,
        Err(err) => {
            #[cfg(unix)]
            if let Some((dir, _)) = created_dir {
                let _ = std::fs::remove_dir(dir);
            }
            return Err(err);
        }
    };

    let bound = BoundNestedSocket {
        listener: Some(listener),
        #[cfg(unix)]
        dir: config.nested_sock_dir.clone(),
        path: sock_path.clone(),
    };

    #[cfg(unix)]
    if oxssh_platform::current_euid() == 0
        && let Some(uid) = config.nested_peer_uid
        && uid != 0
    {
        nested_ipc_unix::chown_nested_socket_as_root(
            sock_path,
            created_dir,
            uid,
            config.nested_peer_gid,
        )?;
    }

    Ok(Some(bound))
}

pub(super) async fn run_nested_ipc_server(
    mut bound: BoundNestedSocket,
    cmd_tx: mpsc::Sender<HolderCmd>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut next_conn_id: u64 = 1;
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        let Some(ref mut listener) = bound.listener else {
            break;
        };
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok(stream) => {
                        let conn_id = next_conn_id;
                        next_conn_id = next_conn_id.saturating_add(1);
                        let tx = cmd_tx.clone();
                        let s_rx = shutdown_rx.clone();
                        tokio::spawn(handle_nested_client_stream(conn_id, stream, tx, s_rx));
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "nested IPC accept error");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }
    drop(bound);
}

async fn handle_nested_client_stream(
    conn_id: u64,
    mut stream: LocalIpcStream,
    cmd_tx: mpsc::Sender<HolderCmd>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let (reply_tx, mut reply_rx) = mpsc::channel::<Vec<u8>>(64);
    if cmd_tx
        .send(HolderCmd::NestedConnOpened { conn_id, reply_tx })
        .await
        .is_err()
    {
        return;
    }

    let mut read_buf = BytesMut::with_capacity(4096);
    loop {
        while let Some(frame_res) = try_pop_raw_frame(&mut read_buf) {
            match frame_res {
                Ok(payload) => {
                    if cmd_tx
                        .send(HolderCmd::NestedConnMsg { conn_id, payload })
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                Err(_) => {
                    let _ = cmd_tx.send(HolderCmd::NestedConnClosed { conn_id }).await;
                    return;
                }
            }
        }

        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            maybe_reply = reply_rx.recv() => {
                let Some(payload) = maybe_reply else {
                    break;
                };
                if payload.is_empty() || payload.len() > MAX_NESTED_IPC_FRAME_BYTES {
                    continue;
                }
                let mut frame = Vec::with_capacity(4 + payload.len());
                frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                frame.extend_from_slice(&payload);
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

    let _ = cmd_tx.send(HolderCmd::NestedConnClosed { conn_id }).await;
}

fn try_pop_raw_frame(buf: &mut BytesMut) -> Option<Result<Vec<u8>>> {
    if buf.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if len == 0 || len > MAX_NESTED_IPC_FRAME_BYTES {
        return Some(Err(OxError::FrameTooLarge {
            actual: len,
            max: MAX_NESTED_IPC_FRAME_BYTES,
        }));
    }
    if buf.len() < 4 + len {
        return None;
    }
    let _hdr = buf.split_to(4);
    Some(Ok(buf.split_to(len).to_vec()))
}
