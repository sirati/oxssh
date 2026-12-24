use super::*;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};

#[cfg(unix)]
struct ZeroRttIpcFixture {
    host_key: Arc<HostKeyPair>,
    user_key: PrivateKey,
    pub_openssh: String,
    child_client: PrivsepAuthHandle,
    parent_task: tokio::task::JoinHandle<()>,
    started_ms: u64,
    dir: PathBuf,
}

#[cfg(unix)]
fn spawn_zero_rtt_ipc_fixture(tag: &str) -> ZeroRttIpcFixture {
    let host_key = Arc::new(HostKeyPair::generate_ed25519(tag).unwrap());
    let mut rng = UnwrapErr(SysRng);
    let user_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let pub_openssh = user_key.public_key().to_openssh().unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&pub_openssh);

    let dir = std::env::temp_dir().join(format!("{tag}-{}", generate_session_id().unwrap()));
    oxssh_platform::create_private_dir(&dir).unwrap();
    let cfg = ServerConfig {
        allow_users: vec!["alice".into()],
        ..Default::default()
    };
    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg));
    let parent_auth = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::clone(&host_key),
        config_rx: cfg_rx,
        sessions_dir: dir.clone(),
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

    let (parent_sock, child_sock) = tokio::net::UnixStream::pair().expect("socketpair");
    let (p_read, p_write) = parent_sock.into_split();
    let (c_read, c_write) = child_sock.into_split();
    let started_ms = oxssh_transport::now_unix_ms();
    let parent_task = tokio::spawn(async move {
        PrivsepParentServer::serve(p_read, p_write, parent_auth)
            .await
            .unwrap();
    });
    ZeroRttIpcFixture {
        host_key,
        user_key,
        pub_openssh,
        child_client: PrivsepAuthHandle::over_ipc(c_read, c_write),
        parent_task,
        started_ms,
        dir,
    }
}

#[cfg(unix)]
#[tokio::test]
async fn privsep_ipc_zero_rtt_fresh_requires_live_tls_auth_secret_binding() {
    let fx = spawn_zero_rtt_ipc_fixture("privsep-zrtt-host");
    let peer: SocketAddr = "127.0.0.1:40001".parse().unwrap();

    let zrtt_hid = HandshakeId([0x42; 16]);
    let zrtt_ts = oxssh_transport::now_unix_ms();
    let zrtt_nonce = [0x24; 16];
    let zrtt_secret = [0x7Au8; 32];

    // 1. Pre-signed unbound v1 signature MUST be rejected.
    let unbound_sig = oxssh_crypto::sign_zero_rtt_fresh(
        &fx.user_key,
        zrtt_hid,
        0,
        zrtt_ts,
        &zrtt_nonce,
        &fx.host_key.x25519_public_bytes(),
        "alice",
    )
    .unwrap();
    let rejected = fx
        .child_client
        .verify_auth(
            "alice",
            peer,
            PrivsepAuthMethod::ZeroRttFresh {
                public_key_openssh: fx.pub_openssh.clone(),
                signature_blob: unbound_sig,
                handshake_id: zrtt_hid,
                attempt_idx: 0,
                timestamp_ms: zrtt_ts,
                client_nonce: zrtt_nonce,
                auth_secret: zrtt_secret,
            },
        )
        .await
        .unwrap();
    assert!(!rejected.accepted && rejected.exec_grant.is_none());
    assert_eq!(rejected.message, GENERIC_ZERO_RTT_REJECTED_MSG);

    // 2. Signature bound to a different connection's `auth_secret` MUST be rejected.
    let bound_sig = oxssh_crypto::sign_zero_rtt_fresh_bound(
        &fx.user_key,
        zrtt_hid,
        0,
        zrtt_ts,
        &zrtt_nonce,
        &fx.host_key.x25519_public_bytes(),
        "alice",
        &zrtt_secret,
    )
    .unwrap();
    let wrong = fx
        .child_client
        .verify_auth(
            "alice",
            peer,
            PrivsepAuthMethod::ZeroRttFresh {
                public_key_openssh: fx.pub_openssh.clone(),
                signature_blob: bound_sig.clone(),
                handshake_id: zrtt_hid,
                attempt_idx: 0,
                timestamp_ms: zrtt_ts,
                client_nonce: zrtt_nonce,
                auth_secret: [0x99u8; 32],
            },
        )
        .await
        .unwrap();
    assert!(!wrong.accepted && wrong.exec_grant.is_none());

    // 3. Signature bound to the live `auth_secret` IS accepted and mints `exec_grant`!
    let ok = fx
        .child_client
        .verify_auth(
            "alice",
            peer,
            PrivsepAuthMethod::ZeroRttFresh {
                public_key_openssh: fx.pub_openssh,
                signature_blob: bound_sig,
                handshake_id: zrtt_hid,
                attempt_idx: 0,
                timestamp_ms: zrtt_ts,
                client_nonce: zrtt_nonce,
                auth_secret: zrtt_secret,
            },
        )
        .await
        .unwrap();
    assert!(ok.accepted, "TLS-bound ZeroRttFresh must be accepted");
    let grant = ok.exec_grant.expect("accepted ZeroRttFresh must mint exec_grant");
    fx.child_client.release_exec_grant(grant).await;

    drop(fx.child_client);
    fx.parent_task.await.unwrap();
    let _ = std::fs::remove_dir_all(fx.dir);
}

#[cfg(unix)]
#[tokio::test]
async fn privsep_ipc_zero_rtt_fresh_accepts_positive_and_pre_startup_clock_skew_within_window() {
    let fx = spawn_zero_rtt_ipc_fixture("privsep-zrtt-skew-host");
    let peer: SocketAddr = "127.0.0.1:40002".parse().unwrap();

    // 1. Positive client clock skew (+5 s) and pre-startup timestamp (started_ms - 5 s) BOTH
    //    succeed inside +/-ZERO_RTT_REPLAY_WINDOW_MS and mint an exec grant.
    for (idx, ts) in [
        oxssh_transport::now_unix_ms().saturating_add(5_000),
        fx.started_ms.saturating_sub(5_000),
    ]
    .into_iter()
    .enumerate()
    {
        let hid = HandshakeId([0x51 + idx as u8; 16]);
        let nonce = [0x15 + idx as u8; 16];
        let secret = [0x61 + idx as u8; 32];
        let sig = oxssh_crypto::sign_zero_rtt_fresh_bound(
            &fx.user_key,
            hid,
            0,
            ts,
            &nonce,
            &fx.host_key.x25519_public_bytes(),
            "alice",
            &secret,
        )
        .unwrap();
        let ok = fx
            .child_client
            .verify_auth(
                "alice",
                peer,
                PrivsepAuthMethod::ZeroRttFresh {
                    public_key_openssh: fx.pub_openssh.clone(),
                    signature_blob: sig,
                    handshake_id: hid,
                    attempt_idx: 0,
                    timestamp_ms: ts,
                    client_nonce: nonce,
                    auth_secret: secret,
                },
            )
            .await
            .expect("clock skew inside replay window must not error");
        assert!(ok.accepted, "clock skew inside replay window must be accepted");
        let grant = ok.exec_grant.expect("accepted skewed proof must mint exec_grant");
        fx.child_client.release_exec_grant(grant).await;
    }

    // 2. Timestamps outside +/-ZERO_RTT_REPLAY_WINDOW_MS MUST still be rejected by parent grant check.
    let now_ms = oxssh_transport::now_unix_ms();
    let window = oxssh_core::ZERO_RTT_REPLAY_WINDOW_MS;
    for (idx, bad_ts) in [
        now_ms.saturating_add(window + 5_000),
        now_ms.saturating_sub(window + 5_000),
    ]
    .into_iter()
    .enumerate()
    {
        let hid = HandshakeId([0x60 + idx as u8; 16]);
        let nonce = [0x35 + idx as u8; 16];
        let secret = [0x70 + idx as u8; 32];
        let sig = oxssh_crypto::sign_zero_rtt_fresh_bound(
            &fx.user_key,
            hid,
            0,
            bad_ts,
            &nonce,
            &fx.host_key.x25519_public_bytes(),
            "alice",
            &secret,
        )
        .unwrap();
        let err = fx
            .child_client
            .verify_auth(
                "alice",
                peer,
                PrivsepAuthMethod::ZeroRttFresh {
                    public_key_openssh: fx.pub_openssh.clone(),
                    signature_blob: sig,
                    handshake_id: hid,
                    attempt_idx: 0,
                    timestamp_ms: bad_ts,
                    client_nonce: nonce,
                    auth_secret: secret,
                },
            )
            .await
            .expect_err("out-of-window timestamp must be rejected by parent");
        assert!(
            matches!(err, OxError::PermissionDenied(_)),
            "expected PermissionDenied for out-of-window timestamp, got {err:?}"
        );
    }

    drop(fx.child_client);
    fx.parent_task.await.unwrap();
    let _ = std::fs::remove_dir_all(fx.dir);
}
