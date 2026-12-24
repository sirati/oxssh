//! Regression tests for Audit 8A Findings #4 (`--attach` 0-RTT scope) and #6 (backpressured
//! `Ack`/`WindowChange`/control frames in `session_writer`).

use std::net::{Ipv4Addr, SocketAddr};

use oxssh_config::PubkeyAuthentication;
use oxssh_core::{ForwardEndpoint, ForwardSpec, ResumeSecret, SessionId};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, PrivateKey};
use oxssh_transport::{
    ConnectParams, DdosConfig, DualServer, DualServerConfig, HandshakeRacer, OxQuicServerConfig,
    OxServerAuth, OxServerEvent, UnifiedAuthConfig,
};

use super::*;

#[test]
fn audit8a_4_attach_zero_rtt_specs_preserve_full_account_scope() {
    let saved = SavedSessionRecord {
        remote_user: Some("alice".into()),
        host: "127.0.0.1".into(),
        quic_port: 2222,
        session_id: SessionId([0x11; 16]),
        name: Some("work".into()),
        resume_secret: ResumeSecret([0x22; 32]),
        server_x25519_pub: Some([0x33; 32]),
        host_key_fingerprint: Some("SHA256:test".into()),
    };

    // 1. Pubkey-capable `ZeroRtt=yes` + `--attach` MUST use live-signed `FreshConnect` builder
    //    and NEVER attach v1 `SessionResume` 0-RTT (so server grants `FullAccount` scope).
    let mut cfg = oxssh_config::resolve_from_str("", "127.0.0.1").unwrap();
    cfg.zero_rtt = true;
    cfg.transport_mode = TransportMode::Auto;
    cfg.pubkey_authentication = PubkeyAuthentication::Yes;
    let (v1_spec, fs_builder) = build_initial_zero_rtt_specs(&cfg, Some(&saved));
    assert!(fs_builder.is_some());
    assert!(v1_spec.is_none());

    // 2. Without pubkey auth AND without any forwarding / ControlMaster, v1 `ResumeSession` works.
    cfg.pubkey_authentication = PubkeyAuthentication::No;
    let (v1_plain, fs_plain) = build_initial_zero_rtt_specs(&cfg, Some(&saved));
    assert!(fs_plain.is_none());
    assert!(matches!(
        v1_plain.as_ref().map(|s| &s.intent),
        Some(ZeroRttClientIntent::ResumeSession { session_id, .. }) if *session_id == saved.session_id
    ));

    // 3. With ANY forwarding (`-L`/`-R`/`-D`/`-w`/`-W`), `-A`, `-X`/`-Y`, or `ControlMaster`,
    //    v1 `ResumeSession` MUST be suppressed so the connection never downgrades scope!
    let local_fwd = ForwardSpec::Local {
        bind: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 0,
        },
        target: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 8080,
        },
    };
    let mut cases: Vec<(&str, ResolvedHostConfig)> = Vec::new();
    let mut c_l = cfg.clone();
    c_l.local_forwards.push(local_fwd.clone());
    cases.push(("-L", c_l));
    let mut c_r = cfg.clone();
    c_r.remote_forwards.push(local_fwd.clone());
    cases.push(("-R", c_r));
    let mut c_d = cfg.clone();
    c_d.dynamic_forwards.push(local_fwd.clone());
    cases.push(("-D", c_d));
    let mut c_a = cfg.clone();
    c_a.forward_agent = ForwardAgent::Yes;
    cases.push(("-A", c_a));
    let mut c_x = cfg.clone();
    c_x.forward_x11 = true;
    cases.push(("-X", c_x));
    let mut c_y = cfg.clone();
    c_y.forward_x11_trusted = true;
    cases.push(("-Y", c_y));
    let mut c_w = cfg.clone();
    c_w.tunnel = TunnelOption::PointToPoint;
    cases.push(("-w", c_w));
    let mut c_m = cfg.clone();
    c_m.control_master = ControlMaster::Auto;
    cases.push(("ControlMaster", c_m));
    let mut c_stdio = cfg.clone();
    c_stdio.stdio_forward = Some(local_fwd);
    cases.push(("-W", c_stdio));

    for (label, case_cfg) in cases {
        assert!(
            requires_full_account_scope(&case_cfg),
            "{label} must require FullAccount scope"
        );
        let (v1, fs) = build_initial_zero_rtt_specs(&case_cfg, Some(&saved));
        assert!(fs.is_none());
        assert!(
            v1.is_none(),
            "{label} must suppress v1 SessionResume 0-RTT scope downgrade"
        );
    }
}

#[tokio::test]
async fn audit8a_6_backpressured_ack_and_window_change_do_not_timeout_with_short_write_timeout() {
    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("audit8a-writer").unwrap());
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    );
    ox_cfg.auth_failure_floor = Duration::ZERO;
    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    srv_cfg.ddos = DdosConfig::default();
    srv_cfg.ddos.penalties.enabled = false;
    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let port = server.local_addr().port();

    let (done_tx, mut done_rx) = mpsc::channel::<(usize, Vec<u64>, Vec<WindowSize>, usize)>(2);
    let driver = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen {
                mut send,
                mut recv,
                ..
            } = ev
            {
                let tx = done_tx.clone();
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([0x8a; 16]),
                            resume_secret: ResumeSecret([0x8b; 32]),
                        },
                    )
                    .await;
                    let _ = read_message(&mut recv).await;
                    // Pause reads 5x longer than the writer's 50ms timeout so the QUIC stream
                    // hits flow-control backpressure while Ack & WindowChange are queued.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    let mut total_input = 0usize;
                    let mut acks = Vec::new();
                    let mut wins = Vec::new();
                    let mut sdiff = 0usize;
                    while let Ok(msg) = read_message(&mut recv).await {
                        match msg {
                            OxMessage::SessionInput { payload, .. } => total_input += payload.len(),
                            OxMessage::SessionAck { acked_offset } => acks.push(acked_offset),
                            OxMessage::WindowChange { size } => wins.push(size),
                            OxMessage::ScreenDiffControl { .. } => sdiff += 1,
                            _ => {}
                        }
                    }
                    let _ = tx.send((total_input, acks, wins, sdiff)).await;
                    let _ = send.finish();
                });
            }
        }
    });

    let mut params = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("alice", user_key),
    );
    params.connect_host = Some("127.0.0.1".into());
    params.transport_mode = TransportMode::Quic;
    params.host_key_policy = HostKeyPolicy::AcceptNew;
    params.known_hosts = KnownHostsStore::default();

    let client = HandshakeRacer::connect(params.clone())
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (_, _, mut stream) = client.open_session(None, true).await.unwrap();
    stream.request_exec("backpressure").await.unwrap();
    let (writer, _reader) = stream.split();
    let (event_tx, mut event_rx) = mpsc::channel::<OxSessionEvent>(16);
    let (write_tx, _stopped) = spawn_session_writer(
        writer,
        client.connection().clone(),
        event_tx,
        Duration::from_millis(50),
    );

    let target_win = WindowSize {
        cols: 132,
        rows: 45,
        pixel_width: 0,
        pixel_height: 0,
    };
    for seq in 1..=48u64 {
        write_tx
            .send(SessionWriteCmd::Input {
                seq,
                payload: vec![b'A'; 64 * 1024],
            })
            .await
            .unwrap();
        if seq == 24 {
            write_tx.send(SessionWriteCmd::Ack(4096)).await.unwrap();
            write_tx
                .send(SessionWriteCmd::WindowChange(target_win))
                .await
                .unwrap();
        }
    }
    write_tx.send(SessionWriteCmd::Ack(8192)).await.unwrap();
    write_tx
        .send(SessionWriteCmd::ScreenDiffControl {
            enabled: true,
            request_full_resync: true,
        })
        .await
        .unwrap();
    write_tx.send(SessionWriteCmd::Finish).await.unwrap();

    let (total_input, acks, wins, sdiff) =
        tokio::time::timeout(Duration::from_secs(10), done_rx.recv())
            .await
            .expect("backpressured control frames timeout")
            .expect("server summary");
    assert_eq!(total_input, 48 * 64 * 1024);
    assert_eq!(acks, vec![4096, 8192]);
    assert_eq!(wins, vec![target_win]);
    assert_eq!(sdiff, 1);
    assert!(
        event_rx.try_recv().is_err(),
        "backpressured Ack/WindowChange/ScreenDiffControl must not emit WriteFailed"
    );
    client.close();

    // Dead connection must still promptly fail a queued Ack write via `conn.closed()`.
    let client2 = HandshakeRacer::connect(params)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (_, _, mut stream2) = client2.open_session(None, true).await.unwrap();
    stream2.request_exec("dead-conn").await.unwrap();
    let (writer2, _reader2) = stream2.split();
    let (event_tx2, mut event_rx2) = mpsc::channel::<OxSessionEvent>(16);
    let (write_tx2, _stopped2) = spawn_session_writer(
        writer2,
        client2.connection().clone(),
        event_tx2,
        Duration::from_secs(30),
    );
    client2.connection().close(0u32.into(), b"simulated drop");
    let _ = write_tx2.send(SessionWriteCmd::Ack(1)).await;
    let ev = tokio::time::timeout(Duration::from_secs(3), event_rx2.recv())
        .await
        .expect("closed conn must fail Ack write promptly")
        .expect("event");
    assert!(matches!(ev, OxSessionEvent::WriteFailed(_)));

    driver.abort();
    server.shutdown().await;
}
