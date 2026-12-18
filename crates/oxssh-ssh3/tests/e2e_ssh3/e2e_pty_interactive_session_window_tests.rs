use super::*;

#[tokio::test]
async fn e2e_pty_interactive_session_window_change_signal_and_agent_forwarding() {
    let user_key = gen_ed25519_key();
    let server_cfg = Ssh3ServerConfig::new("/pty-endpoint", verifier_for_keys(&[&user_key]));
    let mut harness = spawn_test_server(server_cfg).await;

    let (server_recorded_tx, mut server_recorded_rx) = mpsc::channel::<String>(32);
    tokio::spawn(async move {
        while let Some(ev) = harness.events_rx.recv().await {
            if let Ssh3ServerEvent::SessionOpened {
                conversation,
                mut session,
            } = ev
            {
                let rec = server_recorded_tx.clone();
                tokio::spawn(async move {
                    while let Ok(Some(msg)) = session.recv_message().await {
                        match msg {
                            Ssh3ChannelMessage::Request { request, .. } => match request {
                                Ssh3ChannelRequest::Env { name, value } => {
                                    let _ = rec.send(format!("env:{name}={value}")).await;
                                }
                                Ssh3ChannelRequest::PtyReq {
                                    term, cols, rows, ..
                                } => {
                                    let _ = rec.send(format!("pty:{term}:{cols}x{rows}")).await;
                                }
                                Ssh3ChannelRequest::AuthAgentReq => {
                                    let _ = rec.send("agent-req".to_owned()).await;
                                    // Open a server-initiated auth-agent channel back to client!
                                    let mut agent =
                                        conversation.open_auth_agent_channel().await.unwrap();
                                    agent.send(Bytes::from_static(b"agent-ping")).await.unwrap();
                                    let reply = agent.recv().await.unwrap().unwrap();
                                    let _ = rec
                                        .send(format!(
                                            "agent-reply:{}",
                                            String::from_utf8_lossy(&reply)
                                        ))
                                        .await;
                                    agent.finish().unwrap();
                                }
                                Ssh3ChannelRequest::Shell => {
                                    let _ = rec.send("shell".to_owned()).await;
                                    session
                                        .send_stdout(Bytes::from_static(b"welcome$ "))
                                        .await
                                        .unwrap();
                                }
                                Ssh3ChannelRequest::WindowChange { cols, rows, .. } => {
                                    let _ = rec.send(format!("winch:{cols}x{rows}")).await;
                                }
                                Ssh3ChannelRequest::Signal { signal_name } => {
                                    let _ = rec.send(format!("sig:{signal_name}")).await;
                                    session.send_exit_status(130).await.unwrap();
                                    session.finish().unwrap();
                                    break;
                                }
                                _ => {}
                            },
                            Ssh3ChannelMessage::Data(stdin) => {
                                let _ = rec
                                    .send(format!("stdin:{}", String::from_utf8_lossy(&stdin)))
                                    .await;
                                session.send_stdout(stdin).await.unwrap();
                            }
                            Ssh3ChannelMessage::ExtendedData { .. } => {}
                        }
                    }
                });
            }
        }
    });

    let client_cfg = Ssh3ClientConfig::new(
        format!("localhost:{}", harness.server_addr.port()),
        "/pty-endpoint",
        "alice",
        Ssh3ClientAuth::public_key(user_key),
    );
    let client = Ssh3Client::dial(
        &harness.client_endpoint,
        harness.server_addr,
        "localhost",
        client_cfg,
    )
    .await
    .unwrap();

    // Register client-side agent forwarding responder.
    let mut agent_rx = client.request_agent_forwarding().await.unwrap();
    tokio::spawn(async move {
        if let Some(mut agent_stream) = agent_rx.recv().await {
            let ping = agent_stream.recv().await.unwrap().unwrap();
            assert_eq!(ping.as_ref(), b"agent-ping");
            agent_stream
                .send(Bytes::from_static(b"agent-pong"))
                .await
                .unwrap();
            agent_stream.finish().unwrap();
        }
    });

    let mut session = client.open_session().await.unwrap();
    session.set_env("COLORTERM", "truecolor").await.unwrap();
    session
        .request_pty(
            "xterm-256color",
            WindowSize {
                cols: 100,
                rows: 30,
                pixel_width: 0,
                pixel_height: 0,
            },
            Bytes::new(),
        )
        .await
        .unwrap();
    session.request_agent_forwarding().await.unwrap();
    session.request_shell().await.unwrap();

    // Expect shell greeting.
    assert_eq!(
        session.recv_event().await,
        Some(Ssh3SessionEvent::Stdout(Bytes::from_static(b"welcome$ ")))
    );

    // Send stdin and expect echo.
    session
        .send_stdin(Bytes::from_static(b"hello pty\n"))
        .await
        .unwrap();
    assert_eq!(
        session.recv_event().await,
        Some(Ssh3SessionEvent::Stdout(Bytes::from_static(b"hello pty\n")))
    );

    // Resize PTY and send SIGINT.
    session
        .window_change(WindowSize {
            cols: 140,
            rows: 50,
            pixel_width: 0,
            pixel_height: 0,
        })
        .await
        .unwrap();
    session.send_signal("INT").await.unwrap();

    assert_eq!(
        session.recv_event().await,
        Some(Ssh3SessionEvent::ExitStatus(130))
    );
    assert_eq!(session.recv_event().await, Some(Ssh3SessionEvent::Eof));
    assert_eq!(session.exit_info(), Some(Ssh3ExitInfo::Status(130)));

    let mut observed = Vec::new();
    while let Ok(Some(item)) =
        tokio::time::timeout(Duration::from_millis(200), server_recorded_rx.recv()).await
    {
        observed.push(item);
        if observed.len() == 8 {
            break;
        }
    }
    assert_eq!(
        observed,
        vec![
            "env:COLORTERM=truecolor",
            "pty:xterm-256color:100x30",
            "agent-req",
            "agent-reply:agent-pong",
            "shell",
            "stdin:hello pty\n",
            "winch:140x50",
            "sig:INT",
        ]
    );
    client.close();
}
