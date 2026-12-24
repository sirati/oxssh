use super::*;

// ============================================================================
// (a) Constant-time unknown-user vs valid-user auth failure & generic wire error
// ============================================================================

#[tokio::test]
async fn unknown_vs_valid_user_auth_failure_timing_and_generic_wire_error() {
    let dir = TempDirGuard::new("oxssh-sec-ct-timing");
    let host_key = HostKeyPair::generate_ed25519("sec-ct-host").unwrap();
    let host_fp = host_key.fingerprint_sha256().to_owned();
    let good_key = gen_ed25519_key();
    let wrong_key = gen_ed25519_key();
    let current_user = oxssh_platform::UserIdentity::current()
        .expect("current user")
        .username;

    let mut cfg = base_server_config();
    cfg.allow_users = vec![current_user.clone()];

    let server = RunningServer::start(make_server_opts(
        cfg.clone(),
        host_key.clone(),
        dir.path(),
        ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&good_key]))),
            allow_virtual_users: false,
            ..Default::default()
        },
    ))
    .await
    .expect("start server");
    let addr = server.local_addr();

    let good_pub = good_key.public_key().to_openssh().unwrap();
    let wrong_pub = wrong_key.public_key().to_openssh().unwrap();

    // Run 3 samples each for valid user (wrong key / bad sig) vs unknown user (valid key / malformed key).
    let mut valid_user_times = Vec::new();
    let mut unknown_user_times = Vec::new();

    for _ in 0..3 {
        let (d_valid_wrong_key, msg1) = probe_raw_pubkey_auth_attempt(
            addr,
            &host_fp,
            &current_user,
            &wrong_pub,
            Some(&wrong_key),
        )
        .await;
        assert_eq!(msg1, GENERIC_AUTH_FAILED_MSG);
        assert!(
            d_valid_wrong_key >= Duration::from_millis(190),
            "valid-user rejection must enforce >= 200ms floor, got {d_valid_wrong_key:?}"
        );
        valid_user_times.push(d_valid_wrong_key);

        let (d_valid_bad_sig, msg2) = probe_raw_pubkey_auth_attempt(
            addr,
            &host_fp,
            &current_user,
            &good_pub,
            Some(&wrong_key),
        )
        .await;
        assert_eq!(msg2, GENERIC_AUTH_FAILED_MSG);
        assert!(d_valid_bad_sig >= Duration::from_millis(190));

        let (d_unknown_valid_key, msg3) = probe_raw_pubkey_auth_attempt(
            addr,
            &host_fp,
            "oxssh_nonexistent_user_99999",
            &wrong_pub,
            Some(&wrong_key),
        )
        .await;
        assert_eq!(msg3, GENERIC_AUTH_FAILED_MSG);
        assert!(
            d_unknown_valid_key >= Duration::from_millis(190),
            "unknown-user rejection must enforce >= 200ms floor, got {d_unknown_valid_key:?}"
        );
        unknown_user_times.push(d_unknown_valid_key);

        let (d_unknown_malformed, msg4) = probe_raw_pubkey_auth_attempt(
            addr,
            &host_fp,
            "oxssh_nonexistent_user_99999",
            "not-a-valid-openssh-key",
            None,
        )
        .await;
        assert_eq!(msg4, GENERIC_AUTH_FAILED_MSG);
        assert!(d_unknown_malformed >= Duration::from_millis(190));
    }

    valid_user_times.sort();
    unknown_user_times.sort();
    let med_valid = valid_user_times[1];
    let med_unknown = unknown_user_times[1];
    let delta = med_valid.abs_diff(med_unknown);
    assert!(
        delta < Duration::from_millis(45),
        "unknown-user ({med_unknown:?}) vs valid-user ({med_valid:?}) timing delta {delta:?} exceeds 45ms bound"
    );

    // Also verify unsigned `PublicKeyProbe` rejections do NOT burn `max_auth_tries`!
    {
        let (_ep, conn) = connect_raw_ox_quic(addr, false).await;
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let mut hid = [0u8; 16];
        rand::rng().fill_bytes(&mut hid);
        write_message(
            &mut send,
            &OxMessage::ClientHello {
                version: OXSSH_PROTO_VERSION,
                handshake_id: HandshakeId(hid),
                attempt_idx: 0,
                username: current_user.clone(),
                capabilities: Capabilities::client_default(),
                zero_rtt: None,
            },
        )
        .await
        .unwrap();
        let hello = read_message(&mut recv).await.unwrap();
        assert!(matches!(
            hello,
            OxMessage::ServerHello { accepted: true, .. }
        ));

        // Send 8 (> max_auth_tries=6) rejected unsigned probes -> must NOT disconnect!
        for _ in 0..8 {
            write_message(
                &mut send,
                &OxMessage::AuthRequest {
                    username: current_user.clone(),
                    method: AuthMethodPayload::PublicKeyProbe {
                        public_key_openssh: wrong_pub.clone(),
                        certificate_openssh: None,
                    },
                },
            )
            .await
            .unwrap();
            let probe_resp = read_message(&mut recv).await.unwrap();
            assert!(matches!(
                probe_resp,
                OxMessage::AuthResult {
                    ok: false,
                    key_accepted_probe: false,
                    ref message,
                    ..
                } if message == GENERIC_AUTH_FAILED_MSG
            ));
        }

        // Valid signed key STILL succeeds after 8 rejected probes!
        let exporter = export_oxssh_auth_secret(&conn).unwrap();
        let good_sig = sign_tls_binding(&good_key, &exporter, &host_fp, &current_user).unwrap();
        write_message(
            &mut send,
            &OxMessage::AuthRequest {
                username: current_user.clone(),
                method: AuthMethodPayload::PublicKey {
                    public_key_openssh: good_pub,
                    certificate_openssh: None,
                    signature_blob: good_sig,
                },
            },
        )
        .await
        .unwrap();
        let ok_resp = read_message(&mut recv).await.unwrap();
        assert!(matches!(ok_resp, OxMessage::AuthResult { ok: true, .. }));
        conn.close(0u32.into(), b"done");
    }

    // Also verify privsep `VerifyAuth` emits identical generic errors for unknown vs valid user
    // on both `PublicKey` and `ZeroRttFresh`, and that unsigned `PublicKeyProbe` does not fail
    // with user-leaking diagnostics.
    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg));
    let privsep = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::new(host_key),
        config_rx: cfg_rx,
        overrides: ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&good_key]))),
            allow_virtual_users: false,
            ..Default::default()
        },
        single_user: false,
        strict_modes: false,
        sessions_dir: dir.path().join("privsep-sessions"),
        use_subprocess_holders: false,
        holder_executable: None,
    });
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44444);

    let out_valid = privsep
        .verify_auth(
            &current_user,
            peer,
            PrivsepAuthMethod::PublicKey {
                public_key_openssh: wrong_pub.clone(),
                certificate_openssh: None,
                signature_blob: vec![0; 64],
                exporter_secret: [0x11; 32],
            },
        )
        .await
        .unwrap();
    let out_unknown = privsep
        .verify_auth(
            "oxssh_nonexistent_user_99999",
            peer,
            PrivsepAuthMethod::PublicKey {
                public_key_openssh: "malformed-key".into(),
                certificate_openssh: None,
                signature_blob: vec![0; 64],
                exporter_secret: [0x11; 32],
            },
        )
        .await
        .unwrap();
    assert!(!out_valid.accepted && !out_unknown.accepted);
    assert_eq!(out_valid.message, GENERIC_AUTH_FAILED_MSG);
    assert_eq!(out_unknown.message, GENERIC_AUTH_FAILED_MSG);

    let zrtt_valid = privsep
        .verify_auth(
            &current_user,
            peer,
            PrivsepAuthMethod::ZeroRttFresh {
                public_key_openssh: wrong_pub,
                signature_blob: vec![0; 64],
                handshake_id: HandshakeId([1; 16]),
                attempt_idx: 0,
                timestamp_ms: 1,
                client_nonce: [2; 16],
                auth_secret: [0x11; 32],
            },
        )
        .await
        .unwrap();
    let zrtt_unknown = privsep
        .verify_auth(
            "oxssh_nonexistent_user_99999",
            peer,
            PrivsepAuthMethod::ZeroRttFresh {
                public_key_openssh: "bad-key".into(),
                signature_blob: vec![0; 64],
                handshake_id: HandshakeId([1; 16]),
                attempt_idx: 0,
                timestamp_ms: 1,
                client_nonce: [2; 16],
                auth_secret: [0x11; 32],
            },
        )
        .await
        .unwrap();
    assert!(!zrtt_valid.accepted && !zrtt_unknown.accepted);
    assert_eq!(zrtt_valid.message, GENERIC_ZERO_RTT_REJECTED_MSG);
    assert_eq!(zrtt_unknown.message, GENERIC_ZERO_RTT_REJECTED_MSG);

    server.shutdown().await;
}
