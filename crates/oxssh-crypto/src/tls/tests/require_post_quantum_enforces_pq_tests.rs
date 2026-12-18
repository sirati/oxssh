use super::*;

#[test]
fn tls_handshake_ask_accept_new_custom_alpn_and_mldsa_host_key() {
    let mut rng = UnwrapErr(SysRng);
    let pq_priv = PrivateKey::random(&mut rng, Algorithm::MlDsa44Ed25519).unwrap();
    let pq_host = HostKeyPair::from_private_key(pq_priv).unwrap();

    // Server offering only HTTP/3 ("h3") ALPN with PQ ML-DSA44-Ed25519 host key.
    let server_opts = ServerTlsOptions {
        alpn_protocols: vec![ALPN_HTTP3.to_vec()],
        server_names: vec!["pq.example".into()],
        enable_zero_rtt: true,
    };
    let server_cfg = Arc::new(build_server_tls_config(&pq_host, &server_opts).unwrap());

    // 1. Unknown host with HostKeyPolicy::Ask and callback returning false -> rejected!
    let (cfg_deny, _) = build_client_tls_config(ClientTlsOptions {
        target_host: "pq.example".into(),
        target_port: 443,
        known_hosts: KnownHostsStore::new(),
        policy: HostKeyPolicy::Ask,
        prompt_callback: Some(Arc::new(|_| false)),
        alpn_protocols: vec![ALPN_HTTP3.to_vec()],
        enable_zero_rtt: true,
    })
    .unwrap();
    let mut c = ClientConnection::new(
        Arc::new(cfg_deny),
        ServerName::try_from("pq.example".to_owned()).unwrap(),
    )
    .unwrap();
    let mut s = ServerConnection::new(server_cfg.clone()).unwrap();
    assert!(drive_tls_handshake(&mut c, &mut s).is_err());

    // 2. Unknown host with HostKeyPolicy::AcceptNew -> accepted with should_persist == true and h3 ALPN!
    let (cfg_tofu, mut rx_tofu) = build_client_tls_config(ClientTlsOptions {
        target_host: "pq.example".into(),
        target_port: 443,
        known_hosts: KnownHostsStore::new(),
        policy: HostKeyPolicy::AcceptNew,
        prompt_callback: None,
        alpn_protocols: vec![ALPN_HTTP3.to_vec()],
        enable_zero_rtt: true,
    })
    .unwrap();
    let mut c = ClientConnection::new(
        Arc::new(cfg_tofu),
        ServerName::try_from("pq.example".to_owned()).unwrap(),
    )
    .unwrap();
    let mut s = ServerConnection::new(server_cfg).unwrap();
    drive_tls_handshake(&mut c, &mut s).unwrap();
    assert_eq!(c.alpn_protocol(), Some(ALPN_HTTP3));

    let verified = rx_tofu.try_recv().unwrap();
    assert_eq!(verified.fingerprint_sha256, pq_host.fingerprint_sha256());
    assert_eq!(verified.verify_result, HostVerifyResult::Unknown);
    assert!(verified.should_persist);
}

#[test]
fn require_post_quantum_enforces_pq_only_tls_and_rejects_classical_only_client() {
    let host = HostKeyPair::generate_ed25519("pq-strict.example").unwrap();
    let server_opts = ServerTlsOptions {
        alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
        server_names: vec!["pq-strict.example".into()],
        enable_zero_rtt: false,
    };
    let pq_only_server =
        Arc::new(build_server_tls_config_with_pq(&host, &server_opts, true).unwrap());

    // 1. Classical-only TLS 1.3 client (X25519/P-256/P-384 only, no ML-KEM) MUST fail!
    let mut classical_provider = rustls_aws_lc::default_provider();
    classical_provider.kx_groups = vec![
        rustls_aws_lc::kx_group::X25519,
        rustls_aws_lc::kx_group::SECP256R1,
        rustls_aws_lc::kx_group::SECP384R1,
    ];
    let classical_provider = Arc::new(classical_provider);
    let (tx, _rx) = mpsc::unbounded_channel();
    let classical_verifier = Arc::new(OxsshServerCertVerifier {
        target_host: "pq-strict.example".into(),
        target_port: 22,
        known_hosts: KnownHostsStore::new(),
        policy: HostKeyPolicy::AcceptNew,
        prompt_callback: None,
        verified_tx: tx,
        supported_algs: classical_provider.signature_verification_algorithms,
    });
    let mut classical_client_cfg = ClientConfig::builder_with_provider(classical_provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(classical_verifier)
        .with_no_client_auth();
    classical_client_cfg.alpn_protocols = vec![ALPN_OXSSH_V1.to_vec()];

    let mut c_classic = ClientConnection::new(
        Arc::new(classical_client_cfg),
        ServerName::try_from("pq-strict.example".to_owned()).unwrap(),
    )
    .unwrap();
    let mut s_classic = ServerConnection::new(pq_only_server.clone()).unwrap();
    assert!(
        drive_tls_handshake(&mut c_classic, &mut s_classic).is_err(),
        "PQ-only TLS 1.3 server must reject classical-only client"
    );

    // 2. PQ-only client (`require_post_quantum = true`) MUST succeed and negotiate PQ hybrid KEX!
    let (pq_client_cfg, mut rx_pq) = build_client_tls_config_with_pq(
        ClientTlsOptions {
            target_host: "pq-strict.example".into(),
            target_port: 22,
            known_hosts: KnownHostsStore::new(),
            policy: HostKeyPolicy::AcceptNew,
            prompt_callback: None,
            alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
            enable_zero_rtt: false,
        },
        true,
    )
    .unwrap();
    let mut c_pq = ClientConnection::new(
        Arc::new(pq_client_cfg),
        ServerName::try_from("pq-strict.example".to_owned()).unwrap(),
    )
    .unwrap();
    let mut s_pq = ServerConnection::new(pq_only_server).unwrap();
    drive_tls_handshake(&mut c_pq, &mut s_pq).unwrap();
    let kx = c_pq.negotiated_key_exchange_group().expect("kx group");
    assert_eq!(kx.name(), rustls::NamedGroup::X25519MLKEM768);
    let verified = rx_pq.try_recv().unwrap();
    assert_eq!(verified.fingerprint_sha256, host.fingerprint_sha256());
}

#[test]
fn pinned_holder_cert_sha256_accepts_exact_and_rejects_one_bit_flip() {
    let (server_cfg, pin) = build_pinned_server_tls_config_with_pq(
        vec![ALPN_OXSSH_V1.to_vec()],
        &["localhost".to_owned()],
        false,
    )
    .expect("build pinned server tls");
    let server_cfg = Arc::new(server_cfg);

    // 1. Exact SHA-256 pin succeeds with ALPN `oxssh/1`.
    let client_ok =
        build_pinned_client_tls_config_with_pq(pin, vec![ALPN_OXSSH_V1.to_vec()], false)
            .expect("build pinned client tls");
    let mut c = ClientConnection::new(
        Arc::new(client_ok),
        ServerName::try_from("localhost".to_owned()).unwrap(),
    )
    .unwrap();
    let mut s = ServerConnection::new(server_cfg.clone()).unwrap();
    drive_tls_handshake(&mut c, &mut s).expect("exact pin handshake must succeed");
    assert_eq!(c.alpn_protocol(), Some(ALPN_OXSSH_V1));

    // 2. Flipping a single bit in expected SHA-256 strictly rejects handshake!
    let mut wrong_pin = pin;
    wrong_pin[17] ^= 0x01;
    let client_bad =
        build_pinned_client_tls_config_with_pq(wrong_pin, vec![ALPN_OXSSH_V1.to_vec()], false)
            .expect("build wrong pinned client tls");
    let mut c = ClientConnection::new(
        Arc::new(client_bad),
        ServerName::try_from("localhost".to_owned()).unwrap(),
    )
    .unwrap();
    let mut s = ServerConnection::new(server_cfg).unwrap();
    assert!(
        drive_tls_handshake(&mut c, &mut s).is_err(),
        "1-bit flipped SHA-256 pin must be rejected"
    );
}
