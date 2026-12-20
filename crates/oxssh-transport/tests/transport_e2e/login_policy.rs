//! Exercise the real credential checks while the final account rule denies login.
use super::*;
use oxssh_transport::OxLoginMethod;

#[tokio::test]
async fn account_denial_precedes_success_for_signed_logins_and_resumption() {
    let host = Arc::new(HostKeyPair::generate_ed25519("login-policy").unwrap());
    let key = gen_ed25519_key();
    let sid = SessionId([22; 16]);
    let (observed, mut checks) = mpsc::unbounded_channel();
    let auth = OxServerAuth::authorized_keys(verifier_for_keys(&[&key]))
        .with_resume_verifier(Arc::new(move |_, id, secret, _, _| {
            Box::pin(async move {
                Ok((id == sid && secret == ResumeSecret([11; 32])).then(unrestricted_permissions))
            })
        }))
        .with_login_verifier(Arc::new(move |user, ip, method| {
            assert_eq!(user, "alice");
            assert!(ip.is_loopback());
            observed.send(method).unwrap();
            Box::pin(async { Ok(false) })
        }));
    let pool = ServerChallengePool::spawn(
        &host,
        ServerChallengePoolConfig {
            data_dir: None,
            ..Default::default()
        },
    )
    .unwrap();
    let server = OxQuicServerConfig::new(host.clone(), auth)
        .with_auth_failure_floor(Duration::ZERO)
        .with_challenge_pool(pool.clone());
    let mut options = DualServerConfig::new(
        (Ipv4Addr::LOCALHOST, 0).into(),
        host.clone(),
        Some(server),
        None,
        None,
    );
    options.tcp_enabled = false;
    options.ddos.exempt_list = vec!["127.0.0.0/8".into()];
    let (server, mut backends) = DualServer::start(options).await.unwrap();
    // Legacy envelopes require a strictly newer timestamp than cache creation.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let signed = OxLoginMethod::PublicKey {
        signature_algorithm: Some("ssh-ed25519".into()),
    };
    let cases = [
        (None, signed.clone()),
        (
            Some(ZeroRttClientIntent::FreshConnect {
                private_key: key.clone(),
                initial_command: None,
                pty: None,
            }),
            signed.clone(),
        ),
        (
            Some(ZeroRttClientIntent::ResumeSession {
                session_id: sid,
                resume_secret: ResumeSecret([11; 32]),
                last_acked_offset: 0,
            }),
            OxLoginMethod::Resume(sid),
        ),
    ];
    for (n, (intent, expected)) in cases.into_iter().enumerate() {
        let id = HandshakeId([n as u8; 16]);
        let early = intent.map(|intent| {
            ZeroRttClientSpec {
                server_x25519_pub: host.x25519_public_bytes(),
                intent,
            }
            .seal_for_attempt(id, 0, "alice", now_unix_ms())
            .unwrap()
        });
        assert!(
            dial_single_ox_attempt(server.local_addr(), &host, "alice", &key, id, 0, early)
                .await
                .is_err()
        );
        assert_eq!(checks.try_recv().unwrap(), expected);
        // An early rejection may be followed by regular authentication.
        while let Ok(fallback) = checks.try_recv() {
            assert!(matches!(fallback, OxLoginMethod::PublicKey { .. }));
        }
        assert!(backends.ox_quic_rx.try_recv().is_err());
    }

    let binding = [4; 32];
    let challenge = pool
        .issue_challenges("alice", key.public_key().to_openssh().unwrap(), binding, 1)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let id = HandshakeId([7; 16]);
    let intent = ZeroRttIntent::FreshConnect {
        public_key_openssh: String::new(),
        signature_blob: vec![],
        initial_command: None,
        pty: None,
    };
    let proof = oxssh_crypto::sign_zero_rtt_challenge_proof(
        &key,
        &challenge.challenge_id,
        &id,
        host.fingerprint_sha256(),
        "alice",
        &intent,
    )
    .unwrap();
    let envelope = oxssh_crypto::seal_forward_secret_zero_rtt(
        &challenge,
        &host.x25519_public_bytes(),
        &binding,
        id,
        0,
        "alice",
        proof,
        intent,
    )
    .unwrap();
    deny_challenge(server.local_addr(), envelope).await;
    assert_eq!(checks.try_recv().unwrap(), signed);

    let secret = ResumeSecret([11; 32]);
    let challenge = pool
        .issue_session_challenges(
            "alice",
            sid,
            *blake3::hash(&secret.0).as_bytes(),
            binding,
            1,
        )
        .await
        .unwrap()
        .pop()
        .unwrap();
    let intent = ZeroRttIntent::ResumeSession {
        session_id: sid,
        resume_secret: secret.clone(),
        last_acked_offset: 0,
    };
    let id = HandshakeId([8; 16]);
    let proof = oxssh_crypto::compute_session_reconnect_proof(
        &secret,
        &challenge.challenge_id,
        &id,
        host.fingerprint_sha256(),
        "alice",
        &intent,
    )
    .unwrap();
    let envelope = oxssh_crypto::seal_forward_secret_zero_rtt(
        &challenge,
        &host.x25519_public_bytes(),
        &binding,
        id,
        0,
        "alice",
        proof.to_vec(),
        intent,
    )
    .unwrap();
    deny_challenge(server.local_addr(), envelope).await;
    assert_eq!(checks.try_recv().unwrap(), OxLoginMethod::Resume(sid));
    assert!(backends.ox_quic_rx.try_recv().is_err());
}

#[tokio::test]
async fn legacy_oxssh1_server_without_auth_methods_query_fails_closed_without_prompting() {
    let host = Arc::new(HostKeyPair::generate_ed25519("legacy-oxssh1").unwrap());
    let server_tls = oxssh_crypto::build_server_tls_config_with_pq(
        &host,
        &oxssh_crypto::ServerTlsOptions {
            alpn_protocols: vec![oxssh_core::ALPN_OXSSH_V1.to_vec()],
            server_names: vec!["localhost".into()],
            enable_zero_rtt: false,
        },
        false,
    )
    .unwrap();
    let transport = Arc::new(oxssh_transport::oxssh_transport_config(true, 30, 10));
    let server_cfg = quinn_flaky::build_server_config(server_tls, transport).unwrap();
    let srv_sock = quinn_flaky::AdaptiveRedundancySocket::bind(
        (Ipv4Addr::LOCALHOST, 0).into(),
        quinn_flaky::RedundancyConfig::server(),
    )
    .unwrap();
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn_flaky::flaky_endpoint_config(),
        Some(server_cfg),
        Arc::clone(&srv_sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();

    // Simulate a pre-0.5.2 oxsshd that only decodes `OxMessage` (rejecting wire tag 77).
    let srv = tokio::spawn(async move {
        let incoming = endpoint.accept().await.unwrap();
        let conn = incoming.await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let OxMessage::ClientHello { capabilities, .. } = read_message(&mut recv).await.unwrap()
        else {
            panic!("expected ClientHello");
        };
        write_message(
            &mut send,
            &OxMessage::ServerHello {
                version: oxssh_proto::OXSSH_PROTO_VERSION,
                accepted: true,
                duplicate_winner: false,
                capabilities: capabilities.intersect(Capabilities::all()),
                server_time_ms: now_unix_ms(),
                banner: None,
                resumed_session: None,
            },
        )
        .await
        .unwrap();
        // Legacy server calls read_message -> fails on wire tag 77 and closes the connection.
        assert!(read_message(&mut recv).await.is_err());
        conn.close(oxssh_transport::OXSSH_APP_ERR_PROTOCOL.into(), b"unknown tag");
    });

    let pw_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pw_calls_c = Arc::clone(&pw_calls);
    let mut auth = oxssh_transport::OxAuthConfig::new("alice");
    auth.try_agent = false;
    auth.identities_only = true;
    auth.password_auth = true;
    auth.password_provider = Some(Arc::new(move |_, _| {
        pw_calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Some(zeroize::Zeroizing::new("never-prompt".into())) })
    }));
    let (conn, _ep, _sock) = dial_raw_quic_for_test(addr).await;
    let mut opts = oxssh_transport::OxHandshakeOptions::new(auth);
    opts.timeout = Duration::from_secs(5);

    assert!(
        oxssh_transport::OxQuicClient::handshake_and_auth(conn, None, None, opts)
            .await
            .is_err()
    );
    assert_eq!(
        pw_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "client must fail closed without prompting on legacy oxssh/1 servers"
    );
    srv.await.unwrap();
}

async fn deny_challenge(addr: SocketAddr, envelope: Vec<u8>) {
    let (conn, _endpoint, _socket) = dial_raw_quic_for_test(addr).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    write_message(
        &mut send,
        &OxMessage::ZeroRttChallengeHello {
            version: oxssh_proto::OXSSH_PROTO_VERSION,
            capabilities: Capabilities::all(),
            envelope,
        },
    )
    .await
    .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(3), read_message(&mut recv))
        .await
        .unwrap()
        .unwrap();
    match reply {
        OxMessage::ServerHello {
            accepted: false, ..
        } => (),
        OxMessage::ServerHello {
            accepted: true,
            resumed_session: None,
            ..
        } => {
            let auth = tokio::time::timeout(Duration::from_secs(3), read_message(&mut recv))
                .await
                .unwrap()
                .unwrap();
            assert!(matches!(auth, OxMessage::AuthResult { ok: false, .. }));
        }
        other => panic!("expected generic rejection, got {other:?}"),
    }
}
