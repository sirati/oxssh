use super::*;

#[tokio::test]
async fn agent_forwarding_executes_openssh_session_bind() {
    use russh::keys::ssh_encoding::{Decode, Decoder, Encode};

    let host_pair = HostKeyPair::generate_ed25519("agent-fwd-host").unwrap();
    let user_key = gen_ed25519();
    let agent_pub_key = gen_ed25519().public_key().clone();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (server, mut backend) = Ssh2Server::new(Ssh2ServerConfig::from_host_key_pair(
        &host_pair,
        Ssh2ServerAuth::authorized_keys(ak),
    ))
    .unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, shutdown_rx).await;
    });

    // Server backend opens `auth-agent@openssh.com` back to the client when `AgentRequest` arrives.
    let (server_got_id_tx, server_got_id_rx) = tokio::sync::oneshot::channel::<usize>();
    tokio::spawn(async move {
        let mut id_tx = Some(server_got_id_tx);
        while let Some(ev) = backend.next_event().await {
            match ev {
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::AgentRequest {
                    session_handle,
                    reply,
                    ..
                } => {
                    let _ = reply.send(true);
                    let tx = id_tx.take();
                    tokio::spawn(async move {
                        let ch = session_handle
                            .channel_open_agent()
                            .await
                            .expect("server open agent channel");
                        let mut remote_agent =
                            russh::keys::agent::client::AgentClient::connect(ch.into_stream());
                        let ids = remote_agent
                            .request_identities()
                            .await
                            .expect("remote request_identities over forwarded agent");
                        if let Some(tx) = tx {
                            let _ = tx.send(ids.len());
                        }
                    });
                }
                _ => {}
            }
        }
    });

    // Mock local SSH agent verifying `session-bind@openssh.com` with `forwarding == 1`.
    let (bind_flag_tx, mut bind_flag_rx) = mpsc::channel::<bool>(4);
    let mock_pub = agent_pub_key.clone();
    let custom_agent = AgentConnectSpec::Custom(Arc::new(move || {
        let bind_flag_tx = bind_flag_tx.clone();
        let mock_pub = mock_pub.clone();
        Box::pin(async move {
            let (client_end, mut agent_end) = tokio::io::duplex(16 * 1024);
            tokio::spawn(async move {
                loop {
                    let mut len_buf = [0u8; 4];
                    if agent_end.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut body = vec![0u8; len];
                    if agent_end.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    match body.first().copied() {
                        // SSH_AGENTC_EXTENSION (27)
                        Some(27) => {
                            let mut dec = Decoder::new(&body[1..]).unwrap();
                            let ext_name = String::decode(&mut dec).unwrap();
                            let _host_key = Vec::<u8>::decode(&mut dec).unwrap();
                            let _session_id = Vec::<u8>::decode(&mut dec).unwrap();
                            let _sig = Vec::<u8>::decode(&mut dec).unwrap();
                            let is_forwarding = u8::decode(&mut dec).unwrap();
                            let ok = ext_name == "session-bind@openssh.com" && is_forwarding == 1;
                            let _ = bind_flag_tx.send(ok).await;
                            // SSH_AGENT_SUCCESS (6)
                            let _ = agent_end.write_all(&[0, 0, 0, 1, 6]).await;
                            let _ = agent_end.flush().await;
                        }
                        // SSH_AGENTC_REQUEST_IDENTITIES (11)
                        Some(11) => {
                            let mut resp = vec![12u8]; // SSH_AGENT_IDENTITIES_ANSWER
                            1u32.encode(&mut resp).unwrap();
                            let mut blob = Vec::new();
                            mock_pub.key_data().encode(&mut blob).unwrap();
                            blob.encode(&mut resp).unwrap();
                            "bound-agent-key".encode(&mut resp).unwrap();
                            let _ = agent_end
                                .write_all(&(resp.len() as u32).to_be_bytes())
                                .await;
                            let _ = agent_end.write_all(&resp).await;
                            let _ = agent_end.flush().await;
                        }
                        _ => {
                            let _ = agent_end.write_all(&[0, 0, 0, 1, 5]).await;
                            let _ = agent_end.flush().await;
                        }
                    }
                }
            });
            Ok(Box::new(client_end) as oxssh_ssh2::BoxAgentStream)
        })
    }));

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());
    cfg.forward_agent = Some(custom_agent);
    cfg.require_agent_session_bind = true;

    let auth = Ssh2AuthConfig::with_private_key("alice", user_key);
    let (client, _) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &auth)
        .await
        .expect("connect with agent forwarding");

    let mut sess = client.open_session().await.unwrap();
    sess.request_agent_forwarding(true).await.unwrap();
    let ack = sess.next_event().await;
    assert!(matches!(ack, Some(SessionChannelEvent::Success)));

    let saw_forwarding_bind = tokio::time::timeout(Duration::from_secs(5), bind_flag_rx.recv())
        .await
        .expect("agent session-bind timeout")
        .expect("agent session-bind flag");
    assert!(
        saw_forwarding_bind,
        "expected session-bind@openssh.com with forwarding=1"
    );

    let num_ids = tokio::time::timeout(Duration::from_secs(5), server_got_id_rx)
        .await
        .expect("server agent identities timeout")
        .unwrap();
    assert_eq!(num_ids, 1);

    client.disconnect().await.unwrap();
    let _ = shutdown_tx.send(true);
}
