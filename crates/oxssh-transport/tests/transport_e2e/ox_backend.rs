use super::*;

/// Spawn a mock `oxssh/1` backend handling sessions (exec echo), ProxyJump UDP relay,
/// direct TCP relay, direct UDP relay, stdio forward, reverse TCP, agent forward, and
/// forwarding `Authenticated` events on an optional observer channel.
pub(super) fn spawn_ox_backend(
    mut rx: mpsc::Receiver<OxServerEvent>,
    tag: &'static str,
    auth_obs: Option<AuthObsTx>,
) {
    tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            match ev {
                OxServerEvent::Authenticated {
                    conn,
                    zero_rtt_fresh,
                    resumed_session,
                } => {
                    if let Some(ref tx) = auth_obs {
                        let cmd = zero_rtt_fresh.and_then(|f| f.initial_command);
                        let _ = tx.send((conn.username.clone(), cmd, resumed_session)).await;
                    }
                }
                OxServerEvent::SessionOpen {
                    conn,
                    mut send,
                    mut recv,
                    ..
                } => {
                    let user = conn.username.clone();
                    tokio::spawn(async move {
                        let mut sid = [0u8; 16];
                        let mut secret = [0u8; 32];
                        rand::rng().fill_bytes(&mut sid);
                        rand::rng().fill_bytes(&mut secret);
                        if write_message(
                            &mut send,
                            &OxMessage::SessionOpened {
                                session_id: SessionId(sid),
                                resume_secret: ResumeSecret(secret),
                            },
                        )
                        .await
                        .is_err()
                        {
                            return;
                        }
                        if let Ok(OxMessage::ExecRequest { command }) =
                            read_message(&mut recv).await
                        {
                            let out = format!("{tag}:user={user}:cmd={command}");
                            let _ = write_message(
                                &mut send,
                                &OxMessage::SessionData {
                                    offset: 0,
                                    is_stderr: false,
                                    compressed_zstd: false,
                                    payload: out.into_bytes(),
                                },
                            )
                            .await;
                            let _ =
                                write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                            let _ = send.finish();
                        }
                    });
                }
                OxServerEvent::DirectTcpOpen {
                    target_host,
                    target_port,
                    recv,
                    responder,
                    ..
                }
                | OxServerEvent::StdioForwardOpen {
                    target_host,
                    target_port,
                    recv,
                    responder,
                    ..
                } => {
                    tokio::spawn(async move {
                        let _ = serve_direct_tcp_relay(&target_host, target_port, recv, responder)
                            .await;
                    });
                }
                OxServerEvent::DirectUdpOpen {
                    target_host,
                    target_port,
                    responder,
                    ..
                }
                | OxServerEvent::ProxyJumpUdpOpen {
                    target_host,
                    target_port,
                    responder,
                    ..
                } => {
                    tokio::spawn(async move {
                        let _ = serve_udp_relay(&target_host, target_port, responder).await;
                    });
                }
                OxServerEvent::ReverseTcpListen {
                    conn,
                    bind_host,
                    bind_port,
                    reply,
                } => {
                    let bind_str = if bind_host.is_empty() {
                        "127.0.0.1".to_owned()
                    } else {
                        bind_host.clone()
                    };
                    match TcpListener::bind((bind_str.as_str(), bind_port)).await {
                        Ok(listener) => {
                            let port = listener.local_addr().map(|a| a.port()).unwrap_or(bind_port);
                            let _ = reply.send(OxControlReply::ok(Some(port), "listening"));
                            tokio::spawn(async move {
                                if let Ok((mut tcp, peer)) = listener.accept().await
                                    && let Ok(mut ch) = conn
                                        .open_reverse_tcp_channel(
                                            &bind_str,
                                            port,
                                            &peer.ip().to_string(),
                                            peer.port(),
                                        )
                                        .await
                                {
                                    let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ch).await;
                                }
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(OxControlReply::reject(e.to_string()));
                        }
                    }
                }
                OxServerEvent::ReverseTcpCancel { reply, .. } => {
                    let _ = reply.send(OxControlReply::ok(None, "cancelled"));
                }
                OxServerEvent::AgentForwardRequest { conn, reply } => {
                    let _ = reply.send(OxControlReply::ok(None, "agent enabled"));
                    // Proactively open an agent test channel back to the client!
                    tokio::spawn(async move {
                        if let Ok(mut ch) = conn.open_agent_channel().await {
                            let _ = ch.write_all(b"agent-ping").await;
                            let _ = ch.flush().await;
                        }
                    });
                }
                _ => {}
            }
        }
    });
}

/// Spawn a mock SSHv2 backend supporting `exec` AND vanilla `direct-tcpip` TCP forwarding
/// (simulating a standard OpenSSH bastion server!).
pub(super) fn spawn_ssh2_backend(mut backend: Ssh2ServerBackend, tag: &'static str) {
    tokio::spawn(async move {
        while let Some(ev) = backend.next_event().await {
            match ev {
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::ExecRequest {
                    channel_id,
                    command,
                    session_handle,
                    reply,
                    ..
                } => {
                    let _ = reply.send(SessionRequestReply::AcceptEvents);
                    tokio::spawn(async move {
                        let cmd_str = String::from_utf8_lossy(&command);
                        let out = format!("{tag}:ssh2:{cmd_str}");
                        let _ = session_handle.data(channel_id, Bytes::from(out)).await;
                        let _ = session_handle.exit_status_request(channel_id, 0).await;
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                Ssh2ServerEvent::DirectTcpipOpen {
                    host_to_connect,
                    port_to_connect,
                    channel,
                    acceptor,
                    ..
                } => {
                    tokio::spawn(async move {
                        match TcpStream::connect((host_to_connect.as_str(), port_to_connect)).await
                        {
                            Ok(mut tcp) => {
                                let _ = tcp.set_nodelay(true);
                                acceptor.accept().await;
                                let mut stream = channel.into_stream();
                                let _ = tokio::io::copy_bidirectional(&mut stream, &mut tcp).await;
                            }
                            Err(_) => {
                                acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
                            }
                        }
                    });
                }
                _ => {}
            }
        }
    });
}
