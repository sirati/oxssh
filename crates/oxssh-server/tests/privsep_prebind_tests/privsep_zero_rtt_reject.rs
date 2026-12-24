//! Regression tests verifying two-process privsep (`early.rs` + `verify_auth_in_parent.rs`)
//! accepts live TLS-exporter-bound v1 `ZeroRttIntent::FreshConnect` in 2 RTT AND rejects
//! pre-signed unbound or wrong-connection envelopes (falling back cleanly to 1-RTT auth).

use oxssh_core::{HandshakeId, OxError};
use oxssh_server::backend::run_privsep_net_child_with_prebound;
use oxssh_server::privsep_ipc::{
    prebind_configured_listeners, recv_prebound_listeners, send_prebound_listeners,
};
use oxssh_transport::{ZeroRttClientIntent, ZeroRttClientSpec, now_unix_ms};
use tokio::net::UnixStream;

use super::*;

#[tokio::test]
async fn privsep_net_child_accepts_bound_and_rejects_presigned_zero_rtt_fresh_connect() {
    let tmp = TempDirGuard::new("oxsshd-privsep-0rtt-bound");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("privsep-0rtt-bound-host").unwrap());
    let user_key = gen_ed25519_key();

    let addrs = pick_distinct_loopback_ports(1);
    let cfg = base_udp_only_config(addrs.clone());
    let prebound = prebind_configured_listeners(&cfg).expect("prebind UDP port");
    let port = addrs[0].port();

    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg.clone()));
    let parent_auth = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::clone(&host_key),
        config_rx: cfg_rx,
        sessions_dir: tmp.path().join("sessions"),
        single_user: false,
        strict_modes: false,
        use_subprocess_holders: false,
        holder_executable: None,
        overrides: ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_key(&user_key))),
            allow_virtual_users: true,
            ..ServerAuthOverrides::default()
        },
    });

    let (mut parent_sock, mut child_sock) = UnixStream::pair().expect("UnixStream::pair");
    let send_task = tokio::spawn(async move {
        send_prebound_listeners(&mut parent_sock, prebound)
            .await
            .expect("send_prebound_listeners");
        parent_sock
    });
    let received_prebound = recv_prebound_listeners(&mut child_sock)
        .await
        .expect("recv_prebound_listeners");
    let parent_sock = send_task.await.unwrap();

    let (p_read, p_write) = parent_sock.into_split();
    let (c_read, c_write) = child_sock.into_split();
    let parent_task = tokio::spawn(async move {
        let _ = PrivsepParentServer::serve(p_read, p_write, parent_auth).await;
    });
    let child_ipc = PrivsepAuthHandle::over_ipc(c_read, c_write);

    let (stop_tx, stop_rx) = watch::channel(false);
    let child_task = tokio::spawn(async move {
        run_privsep_net_child_with_prebound(
            cfg,
            tmp.path().join("data"),
            tmp.path().join("sessions"),
            child_ipc,
            Some(received_prebound),
            stop_rx,
        )
        .await
        .expect("privsep net child run")
    });

    let fresh_spec = ZeroRttClientSpec {
        server_x25519_pub: host_key.x25519_public_bytes(),
        intent: ZeroRttClientIntent::FreshConnect {
            private_key: user_key.clone(),
            initial_command: None,
            pty: None,
        },
    };

    let mut pure_auth = UnifiedAuthConfig::new("alice");
    pure_auth.pubkey_auth = false;
    pure_auth.password_auth = false;
    pure_auth.kbd_interactive_auth = false;
    let known = KnownHostsStore::parse(&format!(
        "[localhost]:{port} {}",
        host_key.openssh_public_key().unwrap()
    ));

    // 1. Live TLS-bound 0-RTT FreshConnect (pure 0-RTT, zero fallback creds!) SUCCEEDS & executes!
    let mut live_params = ConnectParams::new("localhost", port, pure_auth.clone());
    live_params.connect_host = Some("127.0.0.1".to_owned());
    live_params.transport_mode = TransportMode::Quic;
    live_params.host_key_policy = HostKeyPolicy::Yes;
    live_params.known_hosts = known.clone();
    live_params.zero_rtt = Some(fresh_spec.clone());
    let live_client = HandshakeRacer::connect(live_params)
        .await
        .expect("privsep child must accept live TLS-bound 0-RTT FreshConnect")
        .into_ox_quic()
        .unwrap();
    assert!(live_client.used_zero_rtt());
    assert_eq!(live_client.auth_method(), "0-rtt(fresh)");
    let (out_0rtt, _, code_0rtt) = ox_exec_collect(&live_client, "printf 'privsep-0rtt-ok'").await;
    assert_eq!(out_0rtt, b"privsep-0rtt-ok");
    assert_eq!(code_0rtt, 0);
    live_client.close();

    // 2. Pre-signed UNBOUND (0.5.2) AND wrong-connection TLS secret FreshConnect MUST BE REJECTED!
    let unbound_hid = HandshakeId([0xC1; 16]);
    let unbound_env = fresh_spec
        .seal_for_attempt(unbound_hid, 0, "alice", now_unix_ms())
        .unwrap();
    let wrong_hid = HandshakeId([0xC2; 16]);
    let wrong_env = fresh_spec
        .seal_for_attempt_bound(wrong_hid, 0, "alice", now_unix_ms(), &[0x5Au8; 32])
        .unwrap();

    for (label, hid, env) in [
        ("unbound legacy 0.5.2", unbound_hid, unbound_env),
        ("wrong-connection tls_auth_secret", wrong_hid, wrong_env),
    ] {
        let mut p_bad = ConnectParams::new("localhost", port, pure_auth.clone());
        p_bad.connect_host = Some("127.0.0.1".to_owned());
        p_bad.transport_mode = TransportMode::Quic;
        p_bad.host_key_policy = HostKeyPolicy::Yes;
        p_bad.known_hosts = known.clone();
        p_bad.handshake_id = Some(hid);
        p_bad.prebuilt_zero_rtt_envelope = Some(env);
        let err = HandshakeRacer::connect(p_bad)
            .await
            .expect_err(&format!("privsep child must reject {label} FreshConnect"));
        assert!(
            matches!(
                err,
                OxError::AuthFailed(ref m) if m == oxssh_transport::GENERIC_ZERO_RTT_REJECTED_MSG
            ),
            "expected generic 0-RTT AuthFailed for {label}, got {err:?}"
        );
    }

    // 3. With 1-RTT pubkey fallback creds, pre-signed unbound FreshConnect falls back cleanly!
    let fb_hid = HandshakeId([0xC3; 16]);
    let fb_env = fresh_spec
        .seal_for_attempt(fb_hid, 0, "alice", now_unix_ms())
        .unwrap();
    let mut fallback_params = make_connect_params(port, "alice", user_key, &host_key);
    fallback_params.handshake_id = Some(fb_hid);
    fallback_params.prebuilt_zero_rtt_envelope = Some(fb_env);
    let client = HandshakeRacer::connect(fallback_params)
        .await
        .expect("privsep child must fall back cleanly to 1-RTT TLS-exporter pubkey auth")
        .into_ox_quic()
        .unwrap();
    assert!(!client.used_zero_rtt());
    assert_eq!(client.auth_method(), "publickey");
    let (out, _, code) = ox_exec_collect(&client, "printf 'privsep-1rtt-fallback-ok'").await;
    assert_eq!(out, b"privsep-1rtt-fallback-ok");
    assert_eq!(code, 0);
    client.close();

    let _ = stop_tx.send(true);
    let _ = timeout(Duration::from_secs(5), child_task).await;
    let _ = timeout(Duration::from_secs(5), parent_task).await;
}

#[tokio::test]
async fn privsep_net_child_falls_back_to_1rtt_when_parent_rejects_zero_rtt_grant() {
    let tmp = TempDirGuard::new("oxsshd-privsep-0rtt-grant-fb");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("privsep-0rtt-fb-host").unwrap());
    let mut rng = UnwrapErr(SysRng);
    let ecdsa_key = PrivateKey::random(
        &mut rng,
        Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        },
    )
    .expect("gen ecdsa key");
    let ed25519_key = gen_ed25519_key();
    let verifier = AuthorizedKeysVerifier::parse(&format!(
        "{}\n{}",
        ecdsa_key.public_key().to_openssh().unwrap(),
        ed25519_key.public_key().to_openssh().unwrap(),
    ));

    let addrs = pick_distinct_loopback_ports(1);
    let mut cfg = base_udp_only_config(addrs.clone());
    // Both keys are in authorized_keys, so `verify_auth_in_parent` accepts the ECDSA 0-RTT proof,
    // then parent `exec_grants::dispatch` rejects grant issuance with `PermissionDenied`.
    cfg.apply_auth_directive("pubkeyacceptedalgorithms", "ssh-ed25519")
        .expect("restrict pubkeyacceptedalgorithms");
    let prebound = prebind_configured_listeners(&cfg).expect("prebind UDP port");
    let port = addrs[0].port();

    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg.clone()));
    let parent_auth = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::clone(&host_key),
        config_rx: cfg_rx,
        sessions_dir: tmp.path().join("sessions"),
        single_user: false,
        strict_modes: false,
        use_subprocess_holders: false,
        holder_executable: None,
        overrides: ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier)),
            allow_virtual_users: true,
            ..ServerAuthOverrides::default()
        },
    });

    let (mut parent_sock, mut child_sock) = UnixStream::pair().expect("UnixStream::pair");
    let send_task = tokio::spawn(async move {
        send_prebound_listeners(&mut parent_sock, prebound)
            .await
            .expect("send_prebound_listeners");
        parent_sock
    });
    let received_prebound = recv_prebound_listeners(&mut child_sock)
        .await
        .expect("recv_prebound_listeners");
    let parent_sock = send_task.await.unwrap();

    let (p_read, p_write) = parent_sock.into_split();
    let (c_read, c_write) = child_sock.into_split();
    let parent_task = tokio::spawn(async move {
        let _ = PrivsepParentServer::serve(p_read, p_write, parent_auth).await;
    });
    let child_ipc = PrivsepAuthHandle::over_ipc(c_read, c_write);

    let (stop_tx, stop_rx) = watch::channel(false);
    let child_task = tokio::spawn(async move {
        run_privsep_net_child_with_prebound(
            cfg,
            tmp.path().join("data"),
            tmp.path().join("sessions"),
            child_ipc,
            Some(received_prebound),
            stop_rx,
        )
        .await
        .expect("privsep net child run")
    });

    // 0-RTT tries ECDSA (parent grant issuance returns PermissionDenied); 1-RTT falls back to Ed25519!
    let mut params = make_connect_params(port, "alice", ed25519_key, &host_key);
    params.zero_rtt = Some(ZeroRttClientSpec {
        server_x25519_pub: host_key.x25519_public_bytes(),
        intent: ZeroRttClientIntent::FreshConnect {
            private_key: ecdsa_key,
            initial_command: None,
            pty: None,
        },
    });
    let client = HandshakeRacer::connect(params)
        .await
        .expect("privsep early.rs must fall back to 1-RTT instead of aborting on PermissionDenied")
        .into_ox_quic()
        .unwrap();
    assert!(!client.used_zero_rtt());
    assert_eq!(client.auth_method(), "publickey");
    let (out, _, code) = ox_exec_collect(&client, "printf 'privsep-grant-fallback-ok'").await;
    assert_eq!(out, b"privsep-grant-fallback-ok");
    assert_eq!(code, 0);
    client.close();

    let _ = stop_tx.send(true);
    let _ = timeout(Duration::from_secs(5), child_task).await;
    let _ = timeout(Duration::from_secs(5), parent_task).await;
}
