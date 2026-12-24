use super::*;

/// Handle `OxServerEvent::StreamLocalOpen` (direct Unix domain socket connect).
pub fn spawn_ox_streamlocal_open(
    policy: ForwardingPolicy<'_>,
    socket_path: String,
    uid: u32,
    gid: u32,
    recv: quinn::RecvStream,
    responder: OxChannelResponder,
) {
    spawn_ox_streamlocal_open_cancellable(policy, socket_path, uid, gid, recv, responder, None);
}

pub(crate) fn spawn_ox_streamlocal_open_cancellable(
    policy: ForwardingPolicy<'_>,
    socket_path: String,
    uid: u32,
    gid: u32,
    recv: quinn::RecvStream,
    responder: OxChannelResponder,
    cancel: Option<watch::Receiver<bool>>,
) {
    if let Err(err) = policy.check_local_streamlocal() {
        let msg = err.to_string();
        tokio::spawn(async move {
            responder.reject(msg).await;
        });
        return;
    }

    #[cfg(unix)]
    {
        if let Err(err) = verify_streamlocal_connect(std::path::Path::new(&socket_path), uid, gid) {
            let msg = err.to_string();
            tokio::spawn(async move {
                responder.reject(msg).await;
            });
            return;
        }
        legacy_api::spawn_forward_cancellable(
            Some(uid),
            oxssh_platform::inventory::Service::Socket,
            format!("incoming stream {socket_path}"),
            cancel,
            async move {
                match tokio::net::UnixStream::connect(&socket_path).await {
                    Ok(mut uds) => {
                        if let Ok(send) = responder.accept(None, "connected").await {
                            let mut ch = oxssh_transport::OxByteStream::new(send, recv);
                            let _ = tokio::io::copy_bidirectional_with_sizes(
                                &mut ch,
                                &mut uds,
                                256 * 1024,
                                256 * 1024,
                            )
                            .await;
                        }
                    }
                    Err(err) => {
                        responder
                            .reject(format!("Unix connect to '{socket_path}' failed: {err}"))
                            .await;
                    }
                }
            },
        );
    }

    #[cfg(not(unix))]
    {
        let _ = (socket_path, recv, cancel);
        tokio::spawn(async move {
            responder
                .reject("Unix streamlocal forwarding is not supported on this platform")
                .await;
        });
    }
}

/// Handle `OxServerEvent::StreamLocalListen` (remote Unix domain socket bind with
/// `StreamLocalBindMask` + `StreamLocalBindUnlink`).
#[allow(clippy::too_many_arguments)]
pub fn handle_ox_streamlocal_listen(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    conn: OxServerConnectionHandle,
    socket_path: String,
    uid: u32,
    gid: u32,
    bind_mask: u32,
    unlink: bool,
) -> OxControlReply {
    if let Err(err) = policy.check_remote_streamlocal() {
        return OxControlReply::reject(err.to_string());
    }

    #[cfg(unix)]
    {
        let (listener, path, identity) = match bind_unix(&socket_path, uid, gid, bind_mask, unlink)
        {
            Ok(parts) => parts,
            Err(err) => return OxControlReply::reject(err.to_string()),
        };

        let (stop_tx, mut stop_rx) = watch::channel(false);
        state.streamlocal.insert(
            socket_path.clone(),
            StreamLocalListenerGuard {
                stop_tx,
                socket_path: path,
                identity,
            },
        );

        let mut registration = legacy_api::socket_listener(uid, &socket_path);
        let path_str = socket_path;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = registration.cancelled() => {
                        let path = std::path::Path::new(&path_str);
                        if socket_identity(path)==Some(identity) { let _=std::fs::remove_file(path); }
                        break;
                    }
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let (mut uds, _) = match accepted {
                            Ok(pair) => pair,
                            Err(_) => break,
                        };
                        let conn_c = conn.clone();
                        let sp = path_str.clone();
                        legacy_api::spawn_forward_cancellable(Some(uid),oxssh_platform::inventory::Service::Socket,format!("incoming reverse-stream {}",path_str),Some(stop_rx.clone()),async move {
                            if let Ok(mut ch) = conn_c.open_streamlocal_channel(&sp).await {
                                let _ = tokio::io::copy_bidirectional_with_sizes(
                                    &mut uds,
                                    &mut ch,
                                    256 * 1024,
                                    256 * 1024,
                                )
                                .await;
                            }
                        });
                    }
                }
            }
        });

        OxControlReply::ok(None, "listening")
    }

    #[cfg(not(unix))]
    {
        let _ = (state, conn, socket_path, bind_mask, unlink);
        OxControlReply::reject("Unix streamlocal forwarding is not supported on this platform")
    }
}

/// Handle `OxServerEvent::StreamLocalCancel`.
pub fn handle_ox_streamlocal_cancel(
    state: &mut ConnectionForwardState,
    socket_path: &str,
) -> OxControlReply {
    if state.streamlocal.remove(socket_path).is_some() {
        OxControlReply::ok(None, "cancelled")
    } else {
        OxControlReply::reject("no matching streamlocal listener")
    }
}

/// Handle `OxServerEvent::AgentForwardRequest`.
///
/// Binds a private `0700` dir + `0600` socket (with `SO_PEERCRED` enforcement on Unix) via
/// [`AgentForwardListener`], stores its path in `state` for `SSH_AUTH_SOCK`, and proxies
/// every accepted local connection back to the client via `conn.open_agent_channel()`.
pub fn handle_ox_agent_forward(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    conn: OxServerConnectionHandle,
    expected_uid: u32,
) -> OxControlReply {
    if let Err(err) = policy.check_agent_forwarding() {
        return OxControlReply::reject(err.to_string());
    }

    let listener = match AgentForwardListener::bind(expected_uid) {
        Ok(l) => l,
        Err(err) => {
            return OxControlReply::reject(format!("failed creating agent listener: {err}"));
        }
    };
    let (sock_path, mut rx, guard) = listener.into_parts();
    state.agent = Some(guard);

    tokio::spawn(async move {
        while let Some(mut local_agent) = rx.recv().await {
            let conn_c = conn.clone();
            tokio::spawn(async move {
                match conn_c.open_agent_channel().await {
                    Ok(mut ch) => {
                        let _ = tokio::io::copy_bidirectional(&mut local_agent, &mut ch).await;
                    }
                    Err(err) => {
                        debug!(error = %err, "failed opening forwarded agent channel to client");
                    }
                }
            });
        }
    });

    OxControlReply::ok(None, sock_path.to_string_lossy().into_owned())
}

#[cfg(unix)]
pub(super) fn bind_unix(
    socket_path: &str,
    uid: u32,
    gid: u32,
    bind_mask: u32,
    unlink: bool,
) -> Result<(tokio::net::UnixListener, PathBuf, (u64, u64))> {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    let path = PathBuf::from(socket_path);
    verify_streamlocal_bind(&path, uid, gid, unlink)?;
    if path.exists() {
        if !unlink {
            return Err(OxError::PermissionDenied(format!(
                "socket path '{socket_path}' already exists and StreamLocalBindUnlink is disabled"
            )));
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_socket() => {
                if let Err(err) = std::fs::remove_file(&path) {
                    return Err(OxError::PermissionDenied(format!(
                        "failed to unlink existing socket '{socket_path}': {err}"
                    )));
                }
            }
            Ok(_) => {
                return Err(OxError::PermissionDenied(format!(
                    "refusing to unlink non-socket path '{socket_path}'"
                )));
            }
            Err(err) => {
                return Err(OxError::PermissionDenied(format!(
                    "failed inspecting '{socket_path}': {err}"
                )));
            }
        }
    }

    let listener = match tokio::net::UnixListener::bind(&path) {
        Ok(l) => l,
        Err(err) => {
            return Err(OxError::PermissionDenied(format!(
                "failed binding Unix socket '{socket_path}': {err}"
            )));
        }
    };

    // Apply OpenSSH StreamLocalBindMask (umask semantics over 0o666; default 0o177 -> 0o600).
    let effective_mask = if bind_mask == 0 {
        0o177
    } else {
        bind_mask & 0o777
    };
    let perm_mode = 0o666 & !effective_mask;
    let Some(identity) = socket_identity(&path) else {
        return Err(OxError::PermissionDenied(
            "failed to identify bound Unix socket".into(),
        ));
    };
    if std::fs::set_permissions(&path, std::fs::Permissions::from_mode(perm_mode)).is_err()
        || chown_bound_socket(&path, uid, gid).is_err()
    {
        if socket_identity(&path) == Some(identity) {
            let _ = std::fs::remove_file(&path);
        }
        return Err(OxError::PermissionDenied(
            "failed to set Unix socket permissions".into(),
        ));
    }

    Ok((listener, path, identity))
}
