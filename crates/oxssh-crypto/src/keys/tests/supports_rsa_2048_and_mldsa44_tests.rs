use super::*;

#[test]
fn rejects_small_order_ed25519_keys() {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    for bytes in [identity, [0; 32]] {
        let key = ssh_key::public::Ed25519PublicKey(bytes);
        assert!(validate_key_data(&KeyData::Ed25519(key)).is_err());
        let sk = ssh_key::public::SkEd25519::new(key, "ssh:");
        assert!(validate_key_data(&KeyData::SkEd25519(sk)).is_err());
    }
}

#[test]
fn secret_creation_never_replaces_existing_key() {
    let dir = unique_temp_dir("key-create");
    let path = dir.join("key");
    assert!(create_secret_atomic(&path, b"first").unwrap());
    assert!(!create_secret_atomic(&path, b"second").unwrap());
    assert_eq!(fs::read(path).unwrap(), b"first");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn concurrent_host_key_creation_returns_one_identity() {
    let dir = unique_temp_dir("concurrent-host");
    let path = dir.join("host");
    let barrier = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        let workers: Vec<_> = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    HostKeyPair::load_or_generate(&path).unwrap()
                })
            })
            .collect();
        let keys: Vec<_> = workers.into_iter().map(|w| w.join().unwrap()).collect();
        let persisted = HostKeyPair::load(&path, None).unwrap();
        for key in keys {
            assert_eq!(key.public_key(), persisted.public_key());
        }
        assert_eq!(
            load_public_key(dir.join("host.pub")).unwrap(),
            *persisted.public_key()
        );
    });
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn host_key_load_or_generate_persists_with_0600_and_deterministic_x25519() {
    let dir = unique_temp_dir("hostkey");
    let path = dir.join("ssh_host_ed25519_key");

    let hk1 = HostKeyPair::load_or_generate(&path).unwrap();
    assert!(path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Reloading yields identical fingerprint and deterministic X25519 keypair.
    let hk2 = HostKeyPair::load_or_generate(&path).unwrap();
    assert_eq!(hk1.fingerprint_sha256(), hk2.fingerprint_sha256());
    assert_eq!(hk1.x25519_public_bytes(), hk2.x25519_public_bytes());
    assert_eq!(hk1.x25519_secret_bytes(), hk2.x25519_secret_bytes());

    // Round-trip 0-RTT envelope with derived X25519 pair!
    let pt = ZeroRttPlaintext {
        handshake_id: HandshakeId([7u8; 16]),
        attempt_idx: 0,
        timestamp_ms: 1_700_000_000_000,
        client_nonce: [9u8; 16],
        username: "alice".into(),
        intent: ZeroRttIntent::FreshConnect {
            public_key_openssh: hk1.openssh_public_key().unwrap(),
            signature_blob: vec![1, 2, 3],
            initial_command: Some("uptime".into()),
            pty: None,
        },
    };
    let env = seal_zero_rtt(&pt, &hk1.x25519_public_bytes()).unwrap();
    let opened = open_zero_rtt(&env, hk2.x25519_secret_bytes()).unwrap();
    assert_eq!(opened, pt);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tls_binding_sign_verify_and_anti_replay() {
    let mut rng = UnwrapErr(SysRng);
    let privkey = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let pubkey = privkey.public_key();
    let exporter = [0x42u8; 32];
    let fp = "SHA256:abcdef1234567890";

    let sig = sign_tls_binding(&privkey, &exporter, fp, "alice").unwrap();
    verify_tls_binding(pubkey, &exporter, fp, "alice", &sig).unwrap();

    // Different exporter secret MUST fail (cross-connection replay).
    let mut other_exporter = exporter;
    other_exporter[0] ^= 0xff;
    assert!(verify_tls_binding(pubkey, &other_exporter, fp, "alice", &sig).is_err());

    // Different host fingerprint MUST fail (MITM relay).
    assert!(verify_tls_binding(pubkey, &exporter, "SHA256:other", "alice", &sig).is_err());

    // Different username MUST fail.
    assert!(verify_tls_binding(pubkey, &exporter, fp, "bob", &sig).is_err());

    // Different key MUST fail.
    let other_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    assert!(verify_tls_binding(other_key.public_key(), &exporter, fp, "alice", &sig).is_err());
}

#[test]
fn zero_rtt_fresh_sign_verify_and_tamper_rejection() {
    let mut rng = UnwrapErr(SysRng);
    let privkey = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let pubkey = privkey.public_key();
    let hid = HandshakeId([0x11u8; 16]);
    let nonce = [0x22u8; 16];
    let srv_pub = [0x33u8; 32];
    let ts = 1_700_000_123_456u64;

    let sig = sign_zero_rtt_fresh(&privkey, hid, 0, ts, &nonce, &srv_pub, "alice").unwrap();
    verify_zero_rtt_fresh(pubkey, hid, 0, ts, &nonce, &srv_pub, "alice", &sig).unwrap();

    // Wrong attempt_idx fails.
    assert!(verify_zero_rtt_fresh(pubkey, hid, 1, ts, &nonce, &srv_pub, "alice", &sig).is_err());
    // Wrong server X25519 pubkey fails.
    assert!(verify_zero_rtt_fresh(pubkey, hid, 0, ts, &nonce, &[0x44u8; 32], "alice", &sig).is_err());
    // Wrong timestamp fails.
    assert!(verify_zero_rtt_fresh(pubkey, hid, 0, ts + 1, &nonce, &srv_pub, "alice", &sig).is_err());
}

#[test]
fn rejects_dsa_and_rsa_below_2048() {
    // Construct a synthetic DSA public key and ensure validation rejects it.
    let dsa_pk = ssh_key::public::DsaPublicKey::new(
        Mpint::from_bytes(&[1u8; 128]).unwrap(),
        Mpint::from_bytes(&[1u8; 20]).unwrap(),
        Mpint::from_bytes(&[2u8; 128]).unwrap(),
        Mpint::from_bytes(&[3u8; 128]).unwrap(),
    )
    .unwrap();
    let dsa_openssh = PublicKey::from(KeyData::Dsa(dsa_pk)).to_openssh().unwrap();
    assert!(parse_openssh_pubkey(&dsa_openssh).is_err());

    // Construct a 1024-bit RSA public key and ensure validation rejects it.
    let mut n_1024 = vec![0x80u8; 128]; // 128 * 8 = 1024 bits
    n_1024[127] = 0x01;
    let rsa_1024 = RsaPublicKey::new(
        Mpint::from_bytes(&[1, 0, 1]).unwrap(),
        Mpint::from_bytes(&n_1024).unwrap(),
    )
    .unwrap();
    assert_eq!(rsa_modulus_bits(&rsa_1024), 1024);
    let rsa_1024_openssh = PublicKey::from(KeyData::Rsa(rsa_1024)).to_openssh().unwrap();
    assert!(parse_openssh_pubkey(&rsa_1024_openssh).is_err());

    // Construct a 2048-bit RSA public key and ensure validation accepts it.
    let mut n_2048 = vec![0x80u8; 256]; // 256 * 8 = 2048 bits
    n_2048[255] = 0x01;
    let rsa_2048 = RsaPublicKey::new(
        Mpint::from_bytes(&[1, 0, 1]).unwrap(),
        Mpint::from_bytes(&n_2048).unwrap(),
    )
    .unwrap();
    assert_eq!(rsa_modulus_bits(&rsa_2048), 2048);
    let rsa_2048_openssh = PublicKey::from(KeyData::Rsa(rsa_2048)).to_openssh().unwrap();
    assert!(parse_openssh_pubkey(&rsa_2048_openssh).is_ok());
}

#[test]
fn supports_rsa_2048_and_mldsa44_ed25519_and_ecdsa_p256_sign_verify() {
    let mut rng = UnwrapErr(SysRng);

    // RSA 2048
    let rsa_kp = RsaKeypair::random(&mut rng, 2048).unwrap();
    let rsa_priv = PrivateKey::new(KeypairData::Rsa(rsa_kp), "rsa-test").unwrap();
    let sig = sign_tls_binding(&rsa_priv, &[1u8; 32], "SHA256:fp", "alice").unwrap();
    verify_tls_binding(rsa_priv.public_key(), &[1u8; 32], "SHA256:fp", "alice", &sig).unwrap();

    // ML-DSA44-Ed25519 composite PQ key
    let pq_priv = PrivateKey::random(&mut rng, Algorithm::MlDsa44Ed25519).unwrap();
    let pq_pub_str = pq_priv.public_key().to_openssh().unwrap();
    let pq_pub = parse_openssh_pubkey(&pq_pub_str).unwrap();
    let pq_sig = sign_tls_binding(&pq_priv, &[2u8; 32], "SHA256:fp", "alice").unwrap();
    verify_tls_binding(&pq_pub, &[2u8; 32], "SHA256:fp", "alice", &pq_sig).unwrap();

    // ECDSA P-256, P-384, and P-521 via aws-lc-rs
    let aws_p256 = AwsEcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let priv256: [u8; 32] = aws_p256
        .private_key()
        .as_be_bytes()
        .unwrap()
        .as_ref()
        .try_into()
        .unwrap();
    let pub256 = match EcdsaPublicKey::from_sec1_bytes(aws_p256.public_key().as_ref()).unwrap() {
        EcdsaPublicKey::NistP256(p) => p,
        _ => unreachable!(),
    };
    let ec256_priv = PrivateKey::new(
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 {
            public: pub256,
            private: EcdsaPrivateKey::from(priv256),
        }),
        "p256",
    )
    .unwrap();
    let sig256 = sign_tls_binding(&ec256_priv, &[3u8; 32], "SHA256:fp", "alice").unwrap();
    verify_tls_binding(ec256_priv.public_key(), &[3u8; 32], "SHA256:fp", "alice", &sig256).unwrap();

    let aws_p384 = AwsEcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING).unwrap();
    let priv384: [u8; 48] = aws_p384
        .private_key()
        .as_be_bytes()
        .unwrap()
        .as_ref()
        .try_into()
        .unwrap();
    let pub384 = match EcdsaPublicKey::from_sec1_bytes(aws_p384.public_key().as_ref()).unwrap() {
        EcdsaPublicKey::NistP384(p) => p,
        _ => unreachable!(),
    };
    let ec384_priv = PrivateKey::new(
        KeypairData::Ecdsa(EcdsaKeypair::NistP384 {
            public: pub384,
            private: EcdsaPrivateKey::from(priv384),
        }),
        "p384",
    )
    .unwrap();
    let sig384 = sign_tls_binding(&ec384_priv, &[4u8; 32], "SHA256:fp", "alice").unwrap();
    verify_tls_binding(ec384_priv.public_key(), &[4u8; 32], "SHA256:fp", "alice", &sig384).unwrap();

    let aws_p521 = AwsEcdsaKeyPair::generate(&ECDSA_P521_SHA512_FIXED_SIGNING).unwrap();
    let priv521_raw = aws_p521.private_key().as_be_bytes().unwrap();
    let mut priv521 = [0u8; 66];
    let src = priv521_raw.as_ref();
    priv521[66 - src.len()..].copy_from_slice(src);
    let pub521 = match EcdsaPublicKey::from_sec1_bytes(aws_p521.public_key().as_ref()).unwrap() {
        EcdsaPublicKey::NistP521(p) => p,
        _ => unreachable!(),
    };
    let ec521_priv = PrivateKey::new(
        KeypairData::Ecdsa(EcdsaKeypair::NistP521 {
            public: pub521,
            private: EcdsaPrivateKey::from(priv521),
        }),
        "p521",
    )
    .unwrap();
    let sig521 = sign_tls_binding(&ec521_priv, &[5u8; 32], "SHA256:fp", "alice").unwrap();
    verify_tls_binding(ec521_priv.public_key(), &[5u8; 32], "SHA256:fp", "alice", &sig521).unwrap();
}

#[test]
fn parse_and_verify_openssh_certificate_roundtrip() {
    let mut rng = UnwrapErr(SysRng);
    let ca_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let user_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();

    let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
        &mut rng,
        user_key.public_key().key_data().clone(),
        100,
        200,
    )
    .unwrap();
    builder
        .cert_type(CertType::User)
        .unwrap()
        .valid_principal("alice")
        .unwrap();
    let cert = builder.sign(&ca_key).unwrap();
    let cert_openssh = cert.to_openssh().unwrap();

    let parsed = parse_openssh_pubkey(&cert_openssh).unwrap();
    assert!(parsed.key_data().is_certificate());
    assert_eq!(format_openssh_pubkey(&parsed).unwrap(), cert_openssh);

    // TLS binding signature created by the subject private key verifies against the parsed cert PublicKey.
    let sig = sign_tls_binding(&user_key, &[9u8; 32], "SHA256:host", "alice").unwrap();
    verify_tls_binding(&parsed, &[9u8; 32], "SHA256:host", "alice", &sig).unwrap();
}
