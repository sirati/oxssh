use super::*;

/// Spawn a full `DualServer` (UDP + TCP on the same ephemeral port).
pub(super) async fn spawn_dual_server(
    host_key: Arc<HostKeyPair>,
    user_keys: &[&PrivateKey],
    ddos: DdosConfig,
    resume_verifier: Option<OxResumeVerifier>,
    tag: &'static str,
    auth_obs: Option<AuthObsTx>,
) -> DualServer {
    let verifier = verifier_for_keys(user_keys);
    let mut ox_auth = OxServerAuth::authorized_keys(verifier.clone());
    if let Some(rv) = resume_verifier {
        ox_auth = ox_auth.with_resume_verifier(rv);
    }
    let ox_cfg = OxQuicServerConfig::new(Arc::clone(&host_key), ox_auth);
    let ssh3_cfg = Ssh3ServerConfig::new("/ssh3-term", verifier.clone());
    let ssh2_cfg =
        Ssh2ServerConfig::from_host_key_pair(&host_key, Ssh2ServerAuth::authorized_keys(verifier));

    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key,
        Some(ox_cfg),
        Some(ssh3_cfg),
        Some(ssh2_cfg),
    );
    cfg.ddos = ddos;

    let (server, backends) = DualServer::start(cfg).await.unwrap();
    spawn_ox_backend(backends.ox_quic_rx, tag, auth_obs);

    // Also drive SSH3 backend for dual-protocol tests.
    let mut ssh3_rx = backends.ssh3_rx;
    tokio::spawn(async move {
        while let Some(ev) = ssh3_rx.recv().await {
            if let Ssh3ServerEvent::SessionOpened {
                conversation,
                mut session,
            } = ev
            {
                let user = conversation.username.clone();
                tokio::spawn(async move {
                    if let Ok(Some(Ssh3ChannelMessage::Request {
                        request: Ssh3ChannelRequest::Exec { command },
                        ..
                    })) = session.recv_message().await
                    {
                        let _ = session
                            .send_stdout(Bytes::from(format!("{tag}:ssh3:{user}:{command}")))
                            .await;
                        let _ = session.send_exit_status(0).await;
                        let _ = session.finish();
                    }
                });
            }
        }
    });

    // Drive SSH2 backend.
    let mut ssh2_rx = backends.ssh2_rx;
    tokio::spawn(async move {
        while let Some(ev) = ssh2_rx.recv().await {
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
                        let _ = session_handle
                            .data(channel_id, Bytes::from(format!("{tag}:ssh2:{cmd_str}")))
                            .await;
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
                        if let Ok(mut tcp) =
                            TcpStream::connect((host_to_connect.as_str(), port_to_connect)).await
                        {
                            let _ = tcp.set_nodelay(true);
                            acceptor.accept().await;
                            let mut s = channel.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut s, &mut tcp).await;
                        } else {
                            acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
                        }
                    });
                }
                _ => {}
            }
        }
    });

    server
}
