use super::*;

#[test]
fn escaped_quotes_ipv4_mapped_v6_and_conflicting_force_command_and_text_krl() {
    let mut rng = UnwrapErr(SysRng);
    let k = gen_key();
    let ks = k.public_key().to_openssh().unwrap();

    // Escaped quotes, commas, and spaces inside command= plus no-pty / no-X11-forwarding / no-agent-forwarding.
    let line = format!(
        r#"command="echo \"hi, there\"",from="10.0.0.0/8,!10.0.0.5",no-pty,no-agent-forwarding,no-X11-forwarding {ks}"#
    );
    let v = AuthorizedKeysVerifier::parse(&line);

    // IPv4-mapped IPv6 `::ffff:10.0.0.1` allowed; `::ffff:10.0.0.5` negated & denied!
    let perms = v
        .authorize_at(
            "alice",
            k.public_key(),
            "::ffff:10.0.0.1".parse().unwrap(),
            100,
        )
        .unwrap();
    assert_eq!(perms.force_command.as_deref(), Some(r#"echo "hi, there""#));
    assert!(!perms.allow_pty);
    assert!(!perms.allow_agent_forwarding);
    assert!(!perms.allow_x11_forwarding);
    assert!(perms.allow_port_forwarding);

    assert!(
        v.authorize_at(
            "alice",
            k.public_key(),
            "::ffff:10.0.0.5".parse().unwrap(),
            100
        )
        .is_err()
    );

    // Conflicting force-command between authorized_keys and cert MUST fail closed!
    let ca = gen_key();
    let ca_str = ca.public_key().to_openssh().unwrap();
    let mut cb =
        CertBuilder::new_with_random_nonce(&mut rng, k.public_key().key_data().clone(), 100, 200)
            .unwrap();
    cb.cert_type(CertType::User)
        .unwrap()
        .serial(7)
        .unwrap()
        .key_id("user-7")
        .unwrap()
        .valid_principal("alice")
        .unwrap()
        .critical_option("force-command", "/bin/other")
        .unwrap();
    let cert = cb.sign(&ca).unwrap();
    let cert_pk = PublicKey::new(KeyData::Certificate(Box::new(cert.clone())), "cert");

    let v_conflict = AuthorizedKeysVerifier::parse(&format!(
        "cert-authority,command=\"/bin/expected\" {ca_str}\n"
    ));
    assert!(
        v_conflict
            .authorize_at("alice", &cert_pk, "127.0.0.1".parse().unwrap(), 150)
            .is_err()
    );

    // Host certificate MUST be rejected for user auth!
    let mut hb =
        CertBuilder::new_with_random_nonce(&mut rng, k.public_key().key_data().clone(), 100, 200)
            .unwrap();
    hb.cert_type(CertType::Host)
        .unwrap()
        .valid_principal("alice")
        .unwrap();
    let host_cert = hb.sign(&ca).unwrap();
    let host_cert_pk = PublicKey::new(KeyData::Certificate(Box::new(host_cert)), "host");
    let v_ca = AuthorizedKeysVerifier::parse(&format!("cert-authority {ca_str}\n"));
    assert!(
        v_ca.authorize_at("alice", &host_cert_pk, "127.0.0.1".parse().unwrap(), 150)
            .is_err()
    );

    // Text RevokedKeys parsing (fingerprint, serial range, key_id).
    let ca_fp = ssh_fingerprint_sha256(ca.public_key());
    let text_krl = format!("# revoked\nserial: {ca_fp} 5-10\nid: {ca_fp} other-id\n");
    let rk = RevokedKeys::parse_text(&text_krl).unwrap();
    assert!(rk.is_certificate_revoked(&cert));
    assert!(!rk.is_key_revoked(k.public_key()));

    // Binary KRL with SHA-256 fingerprint section + cert serial bitmap section.
    let mut krl = Vec::new();
    krl.extend_from_slice(KRL_MAGIC);
    1u32.encode(&mut krl).unwrap();
    2u64.encode(&mut krl).unwrap();
    150u64.encode(&mut krl).unwrap();
    0u64.encode(&mut krl).unwrap();
    Vec::<u8>::new().encode(&mut krl).unwrap();
    "bitmap-test".encode(&mut krl).unwrap();

    // Cert section with bitmap revoking serial 7 (offset=5, bit 2 => 0b0000_0100 = 4)
    KRL_SECTION_CERTIFICATES.encode(&mut krl).unwrap();
    let mut csec = Vec::new();
    ca.public_key()
        .to_bytes()
        .unwrap()
        .encode(&mut csec)
        .unwrap();
    Vec::<u8>::new().encode(&mut csec).unwrap();
    KRL_SECTION_CERT_SERIAL_BITMAP.encode(&mut csec).unwrap();
    let mut sub = Vec::new();
    5u64.encode(&mut sub).unwrap();
    ssh_encoding::Mpint::from_bytes(&[0b0000_0100])
        .unwrap()
        .encode(&mut sub)
        .unwrap();
    sub.encode(&mut csec).unwrap();
    csec.encode(&mut krl).unwrap();

    let parsed_bm = RevokedKeys::parse_bytes(&krl).unwrap();
    assert!(parsed_bm.is_certificate_revoked(&cert));
}
