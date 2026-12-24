use super::*;
use oxssh_crypto::extract_and_verify_host_key_binding;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};

#[cfg(unix)]
#[tokio::test]
async fn privsep_ipc_sign_verify_auth_and_tls_binding_without_host_key_in_child() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("privsep-test-host").unwrap());
    let mut rng = UnwrapErr(SysRng);
    let user_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&format!(
        "restrict,command=\"read input\" {}",
        user_key.public_key().to_openssh().unwrap()
    ));

    let dir = std::env::temp_dir().join(format!("oxp-{}", generate_session_id().unwrap()));
    oxssh_platform::create_private_dir(&dir).unwrap();
    let revoked = dir.join("revoked");
    std::fs::write(&revoked, "").unwrap();
    let cfg = ServerConfig {
        revoked_keys: Some(revoked.clone()),
        allow_users: vec!["alice".into()],
        ..Default::default()
    };
    let (cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg));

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

    // Connect parent and child over a real Unix socketpair (zero locks: `into_split()`).
    let (parent_sock, child_sock) = tokio::net::UnixStream::pair().expect("socketpair");
    let (p_read, p_write) = parent_sock.into_split();
    let (c_read, c_write) = child_sock.into_split();

    let parent_task = tokio::spawn(async move {
        PrivsepParentServer::serve(p_read, p_write, parent_auth)
            .await
            .unwrap();
    });

    let child_client = PrivsepAuthHandle::over_ipc(c_read, c_write);

    // 1. Child builds a host-key-bound TLS cert using ONLY IPC `SignHostTranscript`!
    let (cert_der, _key_der) =
        build_privsep_host_bound_tls_cert(&child_client, &["localhost".into()])
            .await
            .expect("build privsep TLS cert");
    let extracted = extract_and_verify_host_key_binding(cert_der.as_ref())
        .expect("client verifier must accept parent-signed TLS cert");
    assert_eq!(extracted.fingerprint_sha256, host_key.fingerprint_sha256());

    let resume = ZeroRttPlaintext {
        handshake_id: HandshakeId([3; 16]),
        attempt_idx: 0,
        timestamp_ms: oxssh_transport::now_unix_ms(),
        client_nonce: [7; 16],
        username: "alice".into(),
        intent: oxssh_proto::ZeroRttIntent::ResumeSession {
            session_id: generate_session_id().unwrap(),
            resume_secret: generate_resume_secret().unwrap(),
            last_acked_offset: 42,
        },
    };
    let envelope = oxssh_proto::seal_zero_rtt(&resume, &host_key.x25519_public_bytes()).unwrap();
    let fallback = child_client.unseal_zero_rtt(envelope).await.unwrap();
    assert_eq!(fallback.handshake_id, resume.handshake_id);
    assert!(fallback.fresh_proof.is_none());

    // 2. Child verifies user auth via parent IPC (`AllowUsers` enforced!).
    let exporter = [0x55u8; 32];
    let sig = oxssh_crypto::sign_tls_binding(
        &user_key,
        &exporter,
        host_key.fingerprint_sha256(),
        "alice",
    )
    .unwrap();
    let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();

    assert!(
        child_client
            .sign_host_transcript("invalid".to_owned(), vec![0; 32])
            .await
            .is_err()
    );
    let probe = child_client
        .verify_auth(
            "alice",
            peer,
            PrivsepAuthMethod::PublicKeyProbe {
                public_key_openssh: user_key.public_key().to_openssh().unwrap(),
                certificate_openssh: None,
            },
        )
        .await
        .unwrap();
    assert!(probe.probe_ok && !probe.accepted && probe.exec_grant.is_none());
    let ok = child_client
        .verify_auth(
            "alice",
            peer,
            PrivsepAuthMethod::PublicKey {
                public_key_openssh: user_key.public_key().to_openssh().unwrap(),
                certificate_openssh: None,
                signature_blob: sig.clone(),
                exporter_secret: exporter,
            },
        )
        .await
        .unwrap();
    assert!(ok.accepted, "alice must be authenticated");

    let ticket = ok
        .exec_grant
        .expect("verified login must issue an IPC capability");
    let mut request = SpawnSessionRequest {
        username: "alice".into(),
        name: None,
        exec_grant: None,
        command: SpawnCommandSpec::Command("true".into()),
        pty: None,
        env: vec![],
        cwd: None,
        persist: false,
        require_ipc: false,
        session_id: None,
        resume_secret: None,
        idle_timeout_secs: 0,
        ring_capacity: 0,
        survival_bind_ip: None,
        require_post_quantum: false,
        nested_sock_path: None,
        nested_sock_dir: None,
    };
    assert!(child_client.spawn_session(request.clone()).await.is_err());
    request.exec_grant = Some(ticket.clone());
    let reserve = || child_client.reserve_exec(&ticket);
    let (sid, secret) = reserve().await.unwrap();
    request.session_id = Some(sid);
    request.resume_secret = Some(secret);
    request.username = "bob".into();
    assert!(child_client.spawn_session(request.clone()).await.is_err());
    request.username = "alice".into();
    // A reservation is consumed even when policy checks reject the request.
    assert!(child_client.spawn_session(request.clone()).await.is_err());
    let (sid, secret) = reserve().await.unwrap();
    request.session_id = Some(sid);
    request.resume_secret = Some(secret);
    request.env.push(("UNAUTHORIZED".into(), "test".into()));
    assert!(child_client.spawn_session(request.clone()).await.is_err());
    request.env.clear();
    let (sid, secret) = reserve().await.unwrap();
    request.session_id = Some(sid);
    request.resume_secret = Some(secret);
    // A live grant can start the forced command. Revocation without
    // a config reload must prevent the next execution on this connection.
    let info = child_client.spawn_session(request.clone()).await.unwrap();
    let key = info.relay.unwrap();
    child_client
        .send_request(PrivsepRequest::ExecIo(key, broker::Input::Terminate))
        .await
        .unwrap();
    std::fs::write(&revoked, user_key.public_key().to_openssh().unwrap()).unwrap();
    let (sid, secret) = reserve().await.unwrap();
    request.session_id = Some(sid);
    request.resume_secret = Some(secret);
    assert!(child_client.spawn_session(request.clone()).await.is_err());
    std::fs::write(&revoked, "").unwrap();
    let (sid, secret) = reserve().await.unwrap();
    request.session_id = Some(sid);
    request.resume_secret = Some(secret);
    // A reload invalidates even grants with an unchanged policy value.
    let replacement = Arc::new((**cfg_tx.borrow()).clone());
    cfg_tx.send_replace(replacement);
    assert!(child_client.spawn_session(request.clone()).await.is_err());
    child_client.release_exec_grant(ticket).await;
    assert!(child_client.spawn_session(request).await.is_err());
    let perms = ok.permissions.expect("verified key permissions");
    assert_eq!(perms.force_command.as_deref(), Some("read input"));
    assert!(!perms.allow_port_forwarding);
    // A raw-key bundle cannot represent these options. Fail closed instead
    // of silently exporting an unrestricted verifier to the child.
    assert!(
        child_client
            .resolve_authorized_keys("alice", peer.ip())
            .await
            .is_err()
    );

    // Bob is NOT in AllowUsers -> rejected by parent!
    let denied = child_client
        .verify_auth(
            "bob",
            peer,
            PrivsepAuthMethod::PublicKey {
                public_key_openssh: user_key.public_key().to_openssh().unwrap(),
                certificate_openssh: None,
                signature_blob: sig,
                exporter_secret: exporter,
            },
        )
        .await
        .unwrap();
    assert!(!denied.accepted, "bob must be denied by AllowUsers");

    drop(child_client);
    parent_task.await.unwrap();
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn cancelled_login_returns_unclaimed_capability_for_release() {
    let (tx, rx) = oneshot::channel();
    drop(rx);
    let token = generate_resume_secret().unwrap();
    let reply = PrivsepResponse::AuthVerified(VerifyAuthOutcome {
        accepted: true,
        probe_ok: false,
        message: "ok".into(),
        permissions: None,
        effective: None,
        challenge: None,
        exec_grant: Some(token.clone()),
    });
    assert_eq!(PendingIpcWaiter::Raw(tx).complete(Ok(reply)), Some(token));
}

#[test]
fn zero_session_timeout_stays_infinite_and_finite_clamps_to_minimum() {
    assert_eq!(effective_session_idle_timeout(0), Duration::ZERO);
    assert_eq!(effective_session_idle_timeout(3), Duration::from_secs(10));
    assert_eq!(
        effective_session_idle_timeout(3600),
        Duration::from_secs(3600)
    );
}

mod zero_rtt_fresh_tests;
