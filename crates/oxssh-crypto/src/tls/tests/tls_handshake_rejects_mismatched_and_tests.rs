use super::*;

#[test]
fn rejects_duplicate_host_binding_extensions() {
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_owned()]).unwrap();
    for value in [b"first".as_slice(), b"second".as_slice()] {
        params
            .custom_extensions
            .push(CustomExtension::from_oid_content(
                OXSSH_HOST_KEY_EXT_OID,
                encode_der_octet_string(value),
            ));
    }
    let cert = params.self_signed(&key).unwrap();
    let oid = encode_oid_der(OXSSH_HOST_KEY_EXT_OID).unwrap();
    let error = parse_x509_spki_and_extension(cert.der(), &oid).unwrap_err();
    assert!(error.to_string().contains("duplicate OxSSH"));
}

#[test]
fn missing_oxssh_extension_returns_protocol_error_not_host_key_mismatch() {
    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let params = CertificateParams::new(vec!["web.example".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let oid = encode_oid_der(OXSSH_HOST_KEY_EXT_OID).unwrap();

    let parse_err = parse_x509_spki_and_extension(cert.der(), &oid).unwrap_err();
    assert!(
        matches!(parse_err, OxError::Protocol(_)),
        "missing OxSSH extension must return OxError::Protocol, got {parse_err:?}"
    );
    let extract_err = extract_and_verify_host_key_binding(cert.der()).unwrap_err();
    assert!(
        matches!(extract_err, OxError::Protocol(_)),
        "extract_and_verify_host_key_binding must return OxError::Protocol, got {extract_err:?}"
    );
}

#[test]
fn pq_tls13_handshake_verifies_host_key_and_exporter_binding() {
    let host_key = HostKeyPair::generate_ed25519("srv.example").unwrap();
    let server_cfg =
        Arc::new(build_server_tls_config(&host_key, &ServerTlsOptions::default()).unwrap());

    let kh_text = format!(
        "srv.example {}\n",
        host_key.public_key().to_openssh().unwrap()
    );
    let (client_cfg, mut verified_rx) = build_client_tls_config(ClientTlsOptions {
        target_host: "srv.example".into(),
        target_port: 22,
        known_hosts: KnownHostsStore::parse(&kh_text),
        policy: HostKeyPolicy::Yes,
        prompt_callback: None,
        alpn_protocols: default_alpn_protocols(),
        enable_zero_rtt: true,
    })
    .unwrap();

    let server_name = ServerName::try_from("srv.example".to_owned()).unwrap();
    let mut client = ClientConnection::new(Arc::new(client_cfg), server_name).unwrap();
    let mut server = ServerConnection::new(server_cfg).unwrap();

    drive_tls_handshake(&mut client, &mut server).unwrap();

    assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
    assert_eq!(client.alpn_protocol(), Some(ALPN_OXSSH_V1));
    let kx = client.negotiated_key_exchange_group().unwrap();
    assert_eq!(kx.name(), rustls::NamedGroup::X25519MLKEM768);

    // Verified host metadata delivered via lock-free channel.
    let verified = verified_rx.try_recv().unwrap();
    assert_eq!(verified.fingerprint_sha256, host_key.fingerprint_sha256());
    assert_eq!(verified.verify_result, HostVerifyResult::Trusted);
    assert!(!verified.should_persist);

    // Export TLS 1.3 keying material on both sides and test SSH auth binding.
    let mut client_exp = [0u8; 32];
    let mut server_exp = [0u8; 32];
    client
        .export_keying_material(&mut client_exp, OXSSH_TLS_EXPORTER_LABEL, None)
        .unwrap();
    server
        .export_keying_material(&mut server_exp, OXSSH_TLS_EXPORTER_LABEL, None)
        .unwrap();
    assert_eq!(client_exp, server_exp);

    let mut rng = UnwrapErr(SysRng);
    let user_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let sig = sign_tls_binding(
        &user_key,
        &client_exp,
        &verified.fingerprint_sha256,
        "alice",
    )
    .unwrap();
    verify_tls_binding(
        user_key.public_key(),
        &server_exp,
        host_key.fingerprint_sha256(),
        "alice",
        &sig,
    )
    .unwrap();
}

#[test]
fn tls_handshake_rejects_mismatched_and_forged_and_revoked_host_keys() {
    let real_host = HostKeyPair::generate_ed25519("real").unwrap();
    let mitm_host = HostKeyPair::generate_ed25519("mitm").unwrap();

    let kh_text = format!(
        "srv.example {}\n",
        real_host.public_key().to_openssh().unwrap()
    );

    // 1. MITM with different SSH host key MUST fail during TLS handshake.
    let mitm_server_cfg =
        Arc::new(build_server_tls_config(&mitm_host, &ServerTlsOptions::default()).unwrap());
    let (client_cfg, _) = build_client_tls_config(ClientTlsOptions {
        target_host: "srv.example".into(),
        target_port: 22,
        known_hosts: KnownHostsStore::parse(&kh_text),
        policy: HostKeyPolicy::Yes,
        prompt_callback: None,
        alpn_protocols: default_alpn_protocols(),
        enable_zero_rtt: false,
    })
    .unwrap();
    let mut client = ClientConnection::new(
        Arc::new(client_cfg),
        ServerName::try_from("srv.example".to_owned()).unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(mitm_server_cfg).unwrap();
    assert!(drive_tls_handshake(&mut client, &mut server).is_err());

    // 2. MITM copies real_host's public key & fingerprint into a self-signed cert signed
    //    with mitm_host's private key (forged binding) -> MUST fail cryptographic check!
    let attacker_tls_key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let spki_hash = Sha256::digest(attacker_tls_key.subject_public_key_info());
    let bogus_sig =
        sign_domain_message(mitm_host.private_key(), TLS_CERT_BINDING_DOMAIN, &spki_hash).unwrap();
    let payload = encode_host_binding_payload(
        &real_host.openssh_public_key().unwrap(),
        real_host.fingerprint_sha256(),
        &bogus_sig,
    )
    .unwrap();
    let mut forged_params = CertificateParams::new(vec!["srv.example".to_owned()]).unwrap();
    forged_params.custom_extensions = vec![CustomExtension::from_oid_content(
        OXSSH_HOST_KEY_EXT_OID,
        encode_der_octet_string(&payload),
    )];
    let forged_cert = forged_params.self_signed(&attacker_tls_key).unwrap();
    assert!(extract_and_verify_host_key_binding(forged_cert.der().as_ref()).is_err());

    // 3. Revoked host key MUST fail TLS handshake even under HostKeyPolicy::No!
    let revoked_kh = format!(
        "@revoked * {}\n",
        real_host.public_key().to_openssh().unwrap()
    );
    let real_server_cfg =
        Arc::new(build_server_tls_config(&real_host, &ServerTlsOptions::default()).unwrap());
    let (client_cfg, _) = build_client_tls_config(ClientTlsOptions {
        target_host: "srv.example".into(),
        target_port: 22,
        known_hosts: KnownHostsStore::parse(&revoked_kh),
        policy: HostKeyPolicy::No,
        prompt_callback: None,
        alpn_protocols: default_alpn_protocols(),
        enable_zero_rtt: false,
    })
    .unwrap();
    let mut client = ClientConnection::new(
        Arc::new(client_cfg),
        ServerName::try_from("srv.example".to_owned()).unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(real_server_cfg).unwrap();
    assert!(drive_tls_handshake(&mut client, &mut server).is_err());
}

#[test]
fn tls_handshake_accepts_host_certificate_via_cert_authority() {
    let mut rng = UnwrapErr(SysRng);
    let ca_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let host_key = HostKeyPair::generate_ed25519("ca-host").unwrap();

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut builder = CertBuilder::new_with_random_nonce(
        &mut rng,
        host_key.public_key().key_data().clone(),
        now.saturating_sub(60),
        now + 3600,
    )
    .unwrap();
    builder
        .cert_type(CertType::Host)
        .unwrap()
        .valid_principal("ca-srv.internal")
        .unwrap();
    let host_cert = builder.sign(&ca_key).unwrap();
    let host_with_cert = host_key.with_host_certificate(host_cert).unwrap();

    let server_cfg =
        Arc::new(build_server_tls_config(&host_with_cert, &ServerTlsOptions::default()).unwrap());
    let kh = format!(
        "@cert-authority *.internal {}\n",
        ca_key.public_key().to_openssh().unwrap()
    );
    let (client_cfg, mut verified_rx) = build_client_tls_config(ClientTlsOptions {
        target_host: "ca-srv.internal".into(),
        target_port: 22,
        known_hosts: KnownHostsStore::parse(&kh),
        policy: HostKeyPolicy::Yes,
        prompt_callback: None,
        alpn_protocols: default_alpn_protocols(),
        enable_zero_rtt: false,
    })
    .unwrap();

    let mut client = ClientConnection::new(
        Arc::new(client_cfg),
        ServerName::try_from("ca-srv.internal".to_owned()).unwrap(),
    )
    .unwrap();
    let mut server = ServerConnection::new(server_cfg).unwrap();
    drive_tls_handshake(&mut client, &mut server).unwrap();

    let verified = verified_rx.try_recv().unwrap();
    assert_eq!(verified.verify_result, HostVerifyResult::Trusted);
}

#[test]
fn stateless_reset_key_is_created_0600_and_persisted() {
    let mut r = [0u8; 8];
    rand::rng().fill_bytes(&mut r);
    let dir = std::env::temp_dir().join(format!("oxssh-srk-{}", hex::encode(r)));

    let k1 = load_or_create_stateless_reset_key(&dir).unwrap();
    let k2 = load_or_create_stateless_reset_key(&dir).unwrap();
    assert_eq!(k1, k2);
    assert_ne!(k1, [0u8; 64]);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join(STATELESS_RESET_KEY_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let _ = fs::remove_dir_all(&dir);
}
