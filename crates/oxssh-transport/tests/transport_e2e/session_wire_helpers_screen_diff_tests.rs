use super::*;

// ============================================================================
// Test 10: Session Wire Helpers (ScreenDiffControl, ShellAssistConfig, ShellAssistPrefetch)
// ============================================================================

#[tokio::test]
async fn test10_session_wire_helpers_screen_diff_and_shell_assist_roundtrip() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("session-helpers-host").unwrap());
    let user_key = gen_ed25519_key();
    let verifier = verifier_for_keys(&[&user_key]);

    let ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    );
    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    cfg.tcp_enabled = false;

    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    let port = server.local_addr().port();

    let (seen_tx, mut seen_rx) = mpsc::channel::<OxMessage>(16);
    tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen {
                mut send, mut recv, ..
            } = ev
            {
                let tx = seen_tx.clone();
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([0x11; 16]),
                            resume_secret: ResumeSecret([0x22; 32]),
                        },
                    )
                    .await;
                    for _ in 0..3 {
                        if let Ok(msg) = read_message(&mut recv).await {
                            let _ = tx.send(msg).await;
                        }
                    }
                });
            }
        }
    });

    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();

    let (_sid, _sec, mut session) = client
        .open_session(Some("assist".into()), false)
        .await
        .unwrap();
    session.send_screen_diff_control(true, true).await.unwrap();
    session
        .send_shell_assist_config(true, false, 1000)
        .await
        .unwrap();
    session
        .send_shell_assist_prefetch("git st".into(), false, 32, 2)
        .await
        .unwrap();

    let m1 = tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let m2 = tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let m3 = tokio::time::timeout(Duration::from_secs(2), seen_rx.recv())
        .await
        .unwrap()
        .unwrap();

    assert_eq!(
        m1,
        OxMessage::ScreenDiffControl {
            enabled: true,
            request_full_resync: true,
        }
    );
    assert_eq!(
        m2,
        OxMessage::ShellAssistConfig {
            enabled: true,
            nested_passthrough: false,
            max_history: 1000,
        }
    );
    assert_eq!(
        m3,
        OxMessage::ShellAssistPrefetch {
            prefix: "git st".into(),
            is_filepath: false,
            max_candidates: 32,
            max_depth: 2,
        }
    );

    client.close();
    server.shutdown().await;
}
