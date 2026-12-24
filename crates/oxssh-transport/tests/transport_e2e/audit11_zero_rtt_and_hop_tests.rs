//! Regression tests for Audit 11 Findings #2 and #3:
//! 2. Multi-target `TransportMode::QuicOverUdpMux` consumes pre-sealed 0-RTT envelopes and
//!    `handshake_id` inside `ALPN_OXSSH_V1` so target 2 connects cleanly in 1-RTT with a fresh
//!    `handshake_id` (NO self-inflicted `ReplayRejected`), while pre-ALPN failures preserve 0-RTT.
//! 3. `hop_through_ssh3` preserves SSHv2 `HostKeyMismatch` and `AuthFailed` over earlier UDP
//!    `Timeout` / `Transport` errors during `Auto` fallback.

use super::*;
use audit10_racer_helpers::spawn_qmux_bridge_listener;
use audit11_racer_helpers::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn audit11_2_multi_target_udpmux_consumes_presealed_zero_rtt_and_handshake_id() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("audit11-mux0rtt").unwrap());
    let user_key = gen_ed25519_key();
    let verifier = verifier_for_keys(&[&user_key]);
    let sid = SessionId([0x42; 16]);
    let secret = ResumeSecret([0x55; 32]);
    let secret_copy = secret.clone();
    let resume_verifier: OxResumeVerifier = Arc::new(move |user, got_sid, got_sec, _, _| {
        let expected_sec = secret_copy.clone();
        Box::pin(async move {
            if user == "alice" && got_sid == sid && got_sec == expected_sec {
                Ok(Some(unrestricted_permissions()))
            } else {
                Ok(None)
            }
        })
    });

    let pool = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig { data_dir: None, ..Default::default() },
    )
    .unwrap();
    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier).with_resume_verifier(resume_verifier),
    )
    .with_challenge_pool(pool.clone());
    ox_cfg.auth_failure_floor = Duration::ZERO;
    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        Arc::clone(&host_key),
        Some(ox_cfg),
        None,
        None,
    );
    srv_cfg.ddos.exempt_list = vec!["127.0.0.0/8".into()];
    let (server, backends) = DualServer::start(srv_cfg).await.unwrap();
    spawn_ox_backend(backends.ox_quic_rx, "audit11-mux0rtt", None);

    let device_binding = [0x77u8; 32];
    let issued = pool
        .issue_session_challenges(
            "alice",
            sid,
            oxssh_crypto::session_resume_secret_digest(&secret),
            device_binding,
            2,
        )
        .await
        .unwrap();
    let seal = |ch: &IssuedChallenge| {
        oxssh_crypto::seal_session_reconnect_spearhead_batch(
            ch,
            &host_key.x25519_public_bytes(),
            host_key.fingerprint_sha256(),
            &device_binding,
            "alice",
            sid,
            &secret,
            2,
        )
        .unwrap()
    };
    let batch1 = seal(&issued[0]);
    let batch2 = seal(&issued[1]);
    let (stop_tx, stop_rx) = watch::channel(false);

    // 1. Target 1 burns ZeroRttChallengeHello against the real pool then drops -> target 2 MUST
    //    connect cleanly in 1-RTT with a fresh handshake_id (NO self-inflicted ReplayRejected).
    let hellos_seen = Arc::new(AtomicUsize::new(0));
    let (burn_udp, stop_burn) =
        spawn_burn_then_drop_quic_server(&host_key, pool.clone(), Arc::clone(&hellos_seen)).await;
    let burn_mux = spawn_qmux_bridge_listener(burn_udp, stop_rx).await;
    let mut p = make_connect_params(
        burn_mux.port(),
        "alice",
        user_key.clone(),
        TransportMode::QuicOverUdpMux,
    );
    p.udpmux_links = 1;
    p.alt_targets = vec![format!("127.0.0.1:{}", server.local_addr().port())];
    p.set_forward_secret_zero_rtt(&batch1);
    let client = HandshakeRacer::connect(p)
        .await
        .expect("target 2 must succeed in 1-RTT without self-inflicted ReplayRejected")
        .into_ox_quic()
        .unwrap();
    assert_eq!(hellos_seen.load(Ordering::SeqCst), 1);
    assert!(!client.used_zero_rtt(), "target 2 must not replay pre-sealed 0-RTT");
    assert_ne!(client.handshake_id(), batch1.handshake_id, "target 2 must use fresh handshake_id");
    client.close();
    let _ = stop_burn.send(true);

    // 2. Pre-ALPN dead TCP target leaves pre-sealed 0-RTT intact so target 2 completes in 0-RTT.
    let dead_port = {
        let l = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap();
        l.local_addr().unwrap().port()
    };
    let mut p2 = make_connect_params(dead_port, "alice", user_key, TransportMode::QuicOverUdpMux);
    p2.udpmux_links = 1;
    p2.connect_timeout = Duration::from_millis(600);
    p2.alt_targets = vec![format!("127.0.0.1:{}", server.local_addr().port())];
    p2.set_forward_secret_zero_rtt(&batch2);
    let client2 = HandshakeRacer::connect(p2)
        .await
        .expect("dead target 1 must preserve pre-sealed 0-RTT for target 2")
        .into_ox_quic()
        .unwrap();
    assert!(client2.used_zero_rtt(), "target 2 must still authenticate via 0-RTT");
    assert_eq!(client2.handshake_id(), batch2.handshake_id);
    client2.close();

    let _ = stop_tx.send(true);
    server.shutdown().await;
    let _ = pool.shutdown().await;
}

#[tokio::test]
async fn audit11_3_hop_through_ssh3_preserves_ssh2_host_key_mismatch_and_auth_failed() {
    let bastion_key = HostKeyPair::generate_ed25519("audit11-ssh3-bastion").unwrap();
    let target_key = HostKeyPair::generate_ed25519("audit11-ssh2-target").unwrap();
    let wrong_key = HostKeyPair::generate_ed25519("audit11-wrong-target").unwrap();
    let good_user = gen_ed25519_key();
    let bad_user = gen_ed25519_key();

    let (bastion_addr, stop_bastion) =
        spawn_ssh3_bastion_udp_blackhole(&bastion_key, &good_user).await;
    let target_cfg = Ssh2ServerConfig::from_host_key_pair(
        &target_key,
        Ssh2ServerAuth::authorized_keys(verifier_for_keys(&[&good_user])),
    );
    let (target_srv, target_backend) = Ssh2Server::new(target_cfg).unwrap();
    spawn_ssh2_backend(target_backend, "audit11-ssh3-target");
    let target_tcp = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await.unwrap();
    let target_addr = target_tcp.local_addr().unwrap();
    let (stop_target, target_stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = target_srv.serve_listener(target_tcp, target_stop_rx).await;
    });

    let make_hop = || {
        let mut h = make_connect_params(
            bastion_addr.port(),
            "alice",
            good_user.clone(),
            TransportMode::Ssh3,
        );
        h.ssh3_url_path = "/ssh3-jump".to_owned();
        JumpConnectSpec::new(h)
    };

    // 1. SSHv2 HostKeyMismatch overrides earlier UDP Timeout error.
    let mut hk_target =
        make_connect_params(target_addr.port(), "alice", good_user.clone(), TransportMode::Auto);
    hk_target.connect_timeout = Duration::from_millis(400);
    hk_target.host_key_policy = HostKeyPolicy::Yes;
    hk_target.known_hosts = known_hosts_for(target_addr.port(), &wrong_key);
    let hk_err = HandshakeRacer::connect_with_proxy_jump(&[make_hop()], hk_target)
        .await
        .expect_err("hop_through_ssh3 must surface SSHv2 HostKeyMismatch");
    assert!(matches!(hk_err, OxError::HostKeyMismatch(_)), "got {hk_err:?}");

    // 2. SSHv2 AuthFailed overrides earlier UDP Timeout error.
    let mut auth_target =
        make_connect_params(target_addr.port(), "alice", bad_user, TransportMode::Auto);
    auth_target.connect_timeout = Duration::from_millis(400);
    auth_target.host_key_policy = HostKeyPolicy::Yes;
    auth_target.known_hosts = known_hosts_for(target_addr.port(), &target_key);
    let auth_err = HandshakeRacer::connect_with_proxy_jump(&[make_hop()], auth_target)
        .await
        .expect_err("hop_through_ssh3 must surface SSHv2 AuthFailed");
    assert!(matches!(auth_err, OxError::AuthFailed(_)), "got {auth_err:?}");

    let _ = stop_target.send(true);
    let _ = stop_bastion.send(true);
}
