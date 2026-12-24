//! Regression tests for Audit 8A Finding #2: `HandshakeRacer` must dial TLS-only across
//! competing UDP/QMUX/TCP routes and invoke live-signed 0-RTT / `ssh-agent` auth STRICTLY ONCE,
//! without premature 4-link QMUX expansion and without breaking SSHv2 fallback.

use super::*;
use oxssh_config::TcpCompanionMode;
use oxssh_transport::{ForwardSecretZeroRttBuilder, SealedBoundZeroRttEnvelope};
use std::sync::atomic::{AtomicUsize, Ordering};
use tcp_companion_policy_proxy::UdpBlackholeTcpSpyProxy;

fn make_slow_bound_builder(
    cli_dir: std::path::PathBuf,
    user_key: PrivateKey,
    sign_delay: Duration,
    sign_count: Arc<AtomicUsize>,
) -> ForwardSecretZeroRttBuilder {
    Arc::new(move |host_fp, username, attempt_idx, tls_auth_secret| {
        let cli_dir = cli_dir.clone();
        let user_key = user_key.clone();
        let sign_count = Arc::clone(&sign_count);
        Box::pin(async move {
            sign_count.fetch_add(1, Ordering::SeqCst);
            if !sign_delay.is_zero() {
                tokio::time::sleep(sign_delay).await;
            }
            let intent = ZeroRttIntent::FreshConnect {
                public_key_openssh: String::new(),
                signature_blob: Vec::new(),
                initial_command: None,
                pty: None,
            };
            let mut vault = ClientChallengeVault::open_default(&cli_dir)?;
            let Some(mut batch) = vault.pop_and_seal_bound_with_key(
                &host_fp,
                &username,
                &intent,
                attempt_idx,
                &tls_auth_secret,
                &user_key,
            )?
            else {
                return Ok(None);
            };
            Ok(batch.envelopes.pop().map(|envelope| SealedBoundZeroRttEnvelope {
                handshake_id: batch.handshake_id,
                envelope,
                auth_key_fingerprint: None,
            }))
        })
    })
}

#[tokio::test]
async fn race_auto_live_signed_zero_rtt_slow_signer_signs_strictly_once_across_companion_modes() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("audit8a-racer-host").unwrap());
    let user_key = gen_ed25519_key();
    let verifier = verifier_for_keys(&[&user_key]);

    let pool = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig {
            data_dir: None,
            ..Default::default()
        },
    )
    .unwrap();
    let hub = OxMultipathHub::spawn_default();
    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier.clone()),
    )
    .with_challenge_pool(pool.clone())
    .with_multipath_hub(hub);
    ox_cfg.auth_failure_floor = Duration::ZERO;

    let ssh2_cfg = Ssh2ServerConfig::from_host_key_pair(
        &host_key,
        Ssh2ServerAuth::authorized_keys(verifier),
    );
    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        Arc::clone(&host_key),
        Some(ox_cfg),
        None,
        Some(ssh2_cfg),
    );
    srv_cfg.ddos.exempt_list = vec!["127.0.0.0/8".into()];
    let (server, backends) = DualServer::start(srv_cfg).await.unwrap();
    spawn_ox_backend(backends.ox_quic_rx, "audit8a-ox", None);
    let ssh2_auth_count = Arc::new(AtomicUsize::new(0));
    let ssh2_auth_bg = Arc::clone(&ssh2_auth_count);
    let mut ssh2_rx = backends.ssh2_rx;
    tokio::spawn(async move {
        while let Some(ev) = ssh2_rx.recv().await {
            if matches!(ev, Ssh2ServerEvent::Authenticated { .. }) {
                ssh2_auth_bg.fetch_add(1, Ordering::SeqCst);
            }
        }
    });

    let cli_dir = std::env::temp_dir().join(format!("oxssh-audit8a-racer-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&cli_dir).unwrap();
    let mut vault = ClientChallengeVault::open_default(&cli_dir).unwrap();
    let binding = vault.device_binding_for_host(host_key.fingerprint_sha256());
    let issued = pool
        .issue_challenges(
            "alice",
            user_key.public_key().to_openssh().unwrap(),
            binding,
            8,
        )
        .await
        .unwrap();
    vault
        .store_challenges_plain(
            host_key.fingerprint_sha256(),
            host_key.x25519_public_bytes(),
            issued,
            16,
        )
        .unwrap();

    for mode in [
        TcpCompanionMode::Yes,
        TcpCompanionMode::Auto,
        TcpCompanionMode::No,
    ] {
        let proxy = UdpBlackholeTcpSpyProxy::start(server.local_addr(), false).await;
        let sign_count = Arc::new(AtomicUsize::new(0));
        let mut params = make_connect_params(
            proxy.addr.port(),
            "alice",
            user_key.clone(),
            TransportMode::Auto,
        );
        params.tcp_companion = mode;
        params.tcp_companion_links = 4;
        // Simulate a 120ms YubiKey/1Password prompt (> 60ms UDP grace and > 15ms SSH2 headstart).
        params.forward_secret_zero_rtt_builder = Some(make_slow_bound_builder(
            cli_dir.clone(),
            user_key.clone(),
            Duration::from_millis(120),
            Arc::clone(&sign_count),
        ));

        let client = HandshakeRacer::connect(params)
            .await
            .unwrap_or_else(|e| panic!("Auto connect failed for {mode:?}: {e}"))
            .into_ox_quic()
            .expect("UDP OxQuic must win race_auto");

        assert!(client.used_zero_rtt(), "{mode:?} must authenticate via live 0-RTT");
        assert!(!client.is_tcp_qmux(), "{mode:?} must not promote QMUX primary on healthy UDP");
        assert_eq!(
            sign_count.load(Ordering::SeqCst),
            1,
            "{mode:?} MUST invoke live 0-RTT signer strictly once (never twice from QMUX/SSH2)"
        );

        if mode == TcpCompanionMode::Yes {
            let mut comp_rx = client.tcp_companion_rx();
            tokio::time::timeout(Duration::from_secs(5), comp_rx.wait_for(|ready| *ready))
                .await
                .unwrap()
                .unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(
                proxy.qmux_tcp_accepts(),
                1,
                "TcpCompanionMode::Yes with slow auth MUST keep exactly 1 standby TCP link"
            );
        } else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(
                proxy.qmux_tcp_accepts(),
                0,
                "{mode:?} on healthy UDP MUST open zero TCP QMUX sockets"
            );
        }

        client.close();
        proxy.stop();
    }

    // Also verify multi-target Auto + slow 120ms signer invokes builder strictly once.
    let dead_port = {
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        tcp.local_addr().unwrap().port()
    };
    let multi_signs = Arc::new(AtomicUsize::new(0));
    let mut multi_params = make_connect_params(
        dead_port,
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    );
    multi_params.alt_targets = vec![format!("127.0.0.1:{}", server.local_addr().port())];
    multi_params.tcp_companion = TcpCompanionMode::No;
    multi_params.forward_secret_zero_rtt_builder = Some(make_slow_bound_builder(
        cli_dir.clone(),
        user_key.clone(),
        Duration::from_millis(120),
        Arc::clone(&multi_signs),
    ));
    let multi_client = HandshakeRacer::connect(multi_params)
        .await
        .expect("multi-target Auto with slow signer must succeed")
        .into_ox_quic()
        .unwrap();
    assert!(multi_client.used_zero_rtt());
    assert_eq!(multi_signs.load(Ordering::SeqCst), 1);
    assert_eq!(
        ssh2_auth_count.load(Ordering::SeqCst),
        0,
        "SSHv2 must NEVER race userauth concurrently while QUIC authenticates"
    );
    multi_client.close();

    server.shutdown().await;
    let _ = pool.shutdown().await;
    let _ = std::fs::remove_dir_all(&cli_dir);
}

#[tokio::test]
async fn race_auto_with_zero_rtt_builder_falls_back_to_ssh2_without_invoking_quic_signer() {
    let user_key = gen_ed25519_key();
    let (tcp_addr, stop_tx) = spawn_tcp_only_ssh2_server(&user_key, "audit8a-fb").await;

    for mode in [TcpCompanionMode::No, TcpCompanionMode::Yes, TcpCompanionMode::Auto] {
        let builder_calls = Arc::new(AtomicUsize::new(0));
        let calls_bg = Arc::clone(&builder_calls);
        let mut params = make_connect_params(
            tcp_addr.port(),
            "alice",
            user_key.clone(),
            TransportMode::Auto,
        );
        params.tcp_companion = mode;
        params.connect_timeout = Duration::from_secs(4);
        params.forward_secret_zero_rtt_builder = Some(Arc::new(move |_, _, _, _| {
            let calls = Arc::clone(&calls_bg);
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(None)
            })
        }));

        let ssh2 = HandshakeRacer::connect(params)
            .await
            .unwrap_or_else(|e| panic!("SSHv2 fallback failed for {mode:?}: {e}"))
            .into_ssh2()
            .expect("must fall back cleanly to SSHv2 when UDP is unreachable");
        let out = ssh2.exec_capture("ok").await.unwrap();
        assert_eq!(out.stdout, b"audit8a-fb:ssh2:ok");
        assert_eq!(
            builder_calls.load(Ordering::SeqCst),
            0,
            "QUIC 0-RTT builder must not run when QUIC TLS never completes ({mode:?})"
        );
        let _ = ssh2.disconnect().await;
    }

    let _ = stop_tx.send(true);
}
