//! Regression test for Audit 7A finding #2: `drive_ox_session_once` restart with an active
//! `AlertModal` in `PassThrough` and orphaned `Esc` timer state.

use std::net::{Ipv4Addr, SocketAddr};

use oxssh_core::{ResumeSecret, SessionId};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, PrivateKey};
use oxssh_transport::{
    ConnectParams, DdosConfig, DualServer, DualServerConfig, HandshakeRacer, OxQuicServerConfig,
    OxServerAuth, OxServerEvent, UnifiedAuthConfig,
};

use super::audit_regressions::make_audit_opts;
use super::*;
use crate::overlay_input::{AlertDismissPhase, AlertInputAction};

fn seed_orphaned_alert(enhance: &mut InteractiveEnhanceState) {
    let modes = enhance.current_remote_modes();
    enhance
        .local_viewport_mirror
        .as_mut()
        .unwrap()
        .feed(b"user@host:~$ ");
    enhance.screen_decoder = Some(
        enhance
            .local_viewport_mirror
            .as_ref()
            .unwrap()
            .to_screen_decoder(),
    );
    let eff = enhance.alert_overlay.open_or_update(
        "Reconnect Notice",
        "Session resumed",
        modes,
        Instant::now(),
        &enhance.overlay_cleanup,
    );
    let _ = enhance
        .screen_decoder
        .as_mut()
        .unwrap()
        .show_overlay(eff.overlay, None);
    assert_eq!(enhance.active_overlay_kind(), Some(OverlayKind::AlertModal));
    // Simulate a lone `Esc` (`0x1b`) buffered just before the previous `event_rx` dropped.
    assert!(matches!(
        enhance.alert_overlay.on_key_bytes(b"\x1b"),
        AlertInputAction::ArmEscTimer { .. }
    ));
    assert_eq!(enhance.alert_overlay.phase(), AlertDismissPhase::PassThrough);
}

#[tokio::test]
async fn audit7a_2_drive_ox_session_once_rearms_alert_idle_and_esc_after_restart() {
    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("audit7a-alert").unwrap());
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());
    let mut ox_cfg =
        OxQuicServerConfig::new(Arc::clone(&host_key), OxServerAuth::authorized_keys(verifier));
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

    let (release_tx, mut release_rx) = mpsc::channel::<()>(4);
    let driver = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen { mut send, mut recv, .. } = ev {
                let _ = write_message(
                    &mut send,
                    &OxMessage::SessionOpened {
                        session_id: SessionId([0x22; 16]),
                        resume_secret: ResumeSecret([0x33; 32]),
                    },
                )
                .await;
                let _ = read_message(&mut recv).await;
                let _ = release_rx.recv().await;
                let _ = write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                let _ = send.finish();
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
        .expect("connect")
        .into_ox_quic()
        .expect("ox_quic");
    let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
    let win = WindowSize { cols: 80, rows: 24, pixel_width: 0, pixel_height: 0 };
    let forward_registry = ForwardRegistryActor::spawn(
        crate::forwards::ForwardConnector::DirectLocal,
        ForwardOptions::default(),
    );

    // Part A: Restarted loop clears stale `pending_esc` and re-arms 1 s idle -> ReadyToDismiss.
    let mut enhance_a = InteractiveEnhanceState::new(&opts, win);
    seed_orphaned_alert(&mut enhance_a);
    let (sid_a, sec_a, mut stream_a) = client.open_session(None, true).await.expect("open A");
    stream_a.request_shell().await.expect("shell A");
    let (_stdin_tx_a, stdin_rx_a_inner) = mpsc::channel::<StdinChunk>(8);
    let (mut stdin_rx_a, mut resize_rx_a) = (Some(stdin_rx_a_inner), None);
    let mut escape_a = EscapeProcessor::new(EscapeChar::None);
    let (mut ack_a, mut seq_a, mut eof_a) = (0u64, 1u64, false);
    let (mut recent_a, mut handoff_a) = (RecentInputBuffer::default(), None);
    let (htx_a, hrx_a) = watch::channel(None);
    let (mut tx_a, mut rx_a) = (0u64, 0u64);
    let rel_a = release_tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(1_150)).await;
        let _ = rel_a.send(()).await;
    });
    let out_a = tokio::time::timeout(
        Duration::from_secs(5),
        drive_ox_session_once(
            &client, sid_a, &sec_a, &params, &[], stream_a, &opts, &forward_registry,
            &mut enhance_a, &mut stdin_rx_a, None, &mut resize_rx_a, &mut escape_a,
            &mut ack_a, &mut seq_a, &mut eof_a, &mut recent_a, &mut handoff_a,
            &htx_a, hrx_a, &mut tx_a, &mut rx_a,
        ),
    )
    .await
    .expect("part A timeout")
    .expect("part A ok");
    assert!(matches!(out_a, OxIoOutcome::Exited(0)));
    assert_eq!(
        enhance_a.alert_overlay.phase(),
        AlertDismissPhase::ReadyToDismiss,
        "re-armed 1 s idle timer on restarted event loop must transition AlertModal to ReadyToDismiss"
    );

    // Part B: Restarted loop clears stale `esc_timer_active` so pressing Esc dismisses in 200 ms.
    let mut enhance_b = InteractiveEnhanceState::new(&opts, win);
    seed_orphaned_alert(&mut enhance_b);
    let (sid_b, sec_b, mut stream_b) = client.open_session(None, true).await.expect("open B");
    stream_b.request_shell().await.expect("shell B");
    let (stdin_tx_b, stdin_rx_b_inner) = mpsc::channel::<StdinChunk>(8);
    let (mut stdin_rx_b, mut resize_rx_b) = (Some(stdin_rx_b_inner), None);
    let mut escape_b = EscapeProcessor::new(EscapeChar::None);
    let (mut ack_b, mut seq_b, mut eof_b) = (0u64, 1u64, false);
    let (mut recent_b, mut handoff_b) = (RecentInputBuffer::default(), None);
    let (htx_b, hrx_b) = watch::channel(None);
    let (mut tx_b, mut rx_b) = (0u64, 0u64);
    let rel_b = release_tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = stdin_tx_b.send(StdinChunk::Data(vec![0x1b])).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let _ = rel_b.send(()).await;
    });
    let out_b = tokio::time::timeout(
        Duration::from_secs(5),
        drive_ox_session_once(
            &client, sid_b, &sec_b, &params, &[], stream_b, &opts, &forward_registry,
            &mut enhance_b, &mut stdin_rx_b, None, &mut resize_rx_b, &mut escape_b,
            &mut ack_b, &mut seq_b, &mut eof_b, &mut recent_b, &mut handoff_b,
            &htx_b, hrx_b, &mut tx_b, &mut rx_b,
        ),
    )
    .await
    .expect("part B timeout")
    .expect("part B ok");
    assert!(matches!(out_b, OxIoOutcome::Exited(0)));
    assert!(
        !enhance_b.alert_overlay.is_active() && !enhance_b.has_active_overlay(),
        "pressing Esc after loop restart must arm a fresh 200 ms timer and dismiss AlertModal"
    );

    let _ = forward_registry.shutdown().await;
    client.close();
    driver.abort();
    server.shutdown().await;
}
