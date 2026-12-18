use super::*;

#[path = "forwarding_events.rs"]
mod forwarding_events;

/// Spawn a lock-free backend actor driving exec, PTY/shell, SFTP, direct-tcpip, and `-R` tcpip-forward.
pub(super) fn spawn_test_backend(
    mut backend: Ssh2ServerBackend,
    recorded_events_tx: Option<mpsc::UnboundedSender<String>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut env_by_chan: HashMap<(ConnectionId, ChannelId), HashMap<String, String>> =
            HashMap::new();
        let mut pty_by_chan: HashMap<(ConnectionId, ChannelId), (String, WindowSize)> =
            HashMap::new();
        let mut remote_listeners: HashMap<(ConnectionId, String, u16), watch::Sender<bool>> =
            HashMap::new();

        let record = |msg: String| {
            if let Some(ref tx) = recorded_events_tx {
                let _ = tx.send(msg);
            }
        };

        while let Some(ev) = backend.next_event().await {
            match ev {
                Ssh2ServerEvent::Authenticated {
                    conn_id,
                    user,
                    permissions,
                    ..
                } => {
                    record(format!(
                        "auth:{}:{}:cert_serial={:?}",
                        conn_id, user, permissions.cert_serial
                    ));
                }
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::PtyRequest {
                    conn_id,
                    channel_id,
                    term,
                    window,
                    reply,
                    ..
                } => {
                    record(format!("pty:{term}:{}x{}", window.cols, window.rows));
                    pty_by_chan.insert((conn_id, channel_id), (term, window));
                    let _ = reply.send(true);
                }
                Ssh2ServerEvent::WindowChangeRequest {
                    conn_id,
                    channel_id,
                    window,
                    reply,
                } => {
                    record(format!("winch:{}x{}", window.cols, window.rows));
                    if let Some(entry) = pty_by_chan.get_mut(&(conn_id, channel_id)) {
                        entry.1 = window;
                    }
                    let _ = reply.send(true);
                }
                Ssh2ServerEvent::EnvRequest {
                    conn_id,
                    channel_id,
                    name,
                    value,
                    reply,
                } => {
                    record(format!("env:{name}={value}"));
                    env_by_chan
                        .entry((conn_id, channel_id))
                        .or_default()
                        .insert(name, value);
                    let _ = reply.send(true);
                }
                Ssh2ServerEvent::AgentRequest { reply, .. } => {
                    record("agent_req".into());
                    let _ = reply.send(true);
                }
                Ssh2ServerEvent::X11Request { reply, .. } => {
                    record("x11_req".into());
                    let _ = reply.send(true);
                }
                Ssh2ServerEvent::ExecRequest {
                    conn_id,
                    channel_id,
                    command,
                    session_handle,
                    reply,
                    ..
                } => {
                    let cmd_str = String::from_utf8_lossy(&command).into_owned();
                    let envs = env_by_chan
                        .remove(&(conn_id, channel_id))
                        .unwrap_or_default();
                    let _ = reply.send(SessionRequestReply::AcceptEvents);

                    tokio::spawn(async move {
                        let (stdout, stderr, code): (Vec<u8>, Vec<u8>, u32) =
                            if let Some(rest) = cmd_str.strip_prefix("echo ") {
                                (format!("{rest}\n").into_bytes(), Vec::new(), 0)
                            } else if cmd_str == "show-env" {
                                let v = envs.get("OX_TEST").cloned().unwrap_or_default();
                                (format!("OX_TEST={v}\n").into_bytes(), Vec::new(), 0)
                            } else if cmd_str == "fail-with-stderr" {
                                (b"partial\n".to_vec(), b"boom\n".to_vec(), 42)
                            } else {
                                (format!("ran:{cmd_str}\n").into_bytes(), Vec::new(), 0)
                            };

                        if !stdout.is_empty() {
                            let _ = session_handle.data(channel_id, stdout).await;
                        }
                        if !stderr.is_empty() {
                            let _ = session_handle.extended_data(channel_id, 1, stderr).await;
                        }
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.exit_status_request(channel_id, code).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                Ssh2ServerEvent::ShellRequest {
                    channel_id,
                    session_handle,
                    channel,
                    reply,
                    ..
                } => {
                    let Some(ch) = channel else {
                        let _ = reply.send(SessionRequestReply::Reject);
                        continue;
                    };
                    let _ = reply.send(SessionRequestReply::AcceptStream);
                    tokio::spawn(async move {
                        let mut stream = ch.into_stream();
                        let mut buf = [0u8; 1024];
                        while let Ok(n) = stream.read(&mut buf).await {
                            if n == 0 {
                                break;
                            }
                            let mut out = b"shell:".to_vec();
                            out.extend_from_slice(&buf[..n]);
                            if stream.write_all(&out).await.is_err() {
                                break;
                            }
                            if buf[..n].contains(&b'\n') {
                                break;
                            }
                        }
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.exit_status_request(channel_id, 0).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                Ssh2ServerEvent::SubsystemRequest {
                    name,
                    channel,
                    reply,
                    ..
                } => {
                    if name == "sftp"
                        && let Some(ch) = channel
                    {
                        let _ = reply.send(SessionRequestReply::AcceptStream);
                        russh_sftp::server::run(ch.into_stream(), TestSftpHandler).await;
                    } else {
                        let _ = reply.send(SessionRequestReply::Reject);
                    }
                }
                Ssh2ServerEvent::Signal { signal, .. } => {
                    record(format!("signal:{signal:?}"));
                }
                event => forwarding_events::handle(event, &mut remote_listeners, &record).await,
            }
        }
    })
}
