use super::*;

#[test]
fn user_certificate_validation_critical_options_extensions_and_krl() {
    let mut rng = UnwrapErr(SysRng);
    let ca_key = gen_key();
    let user_key = gen_key();
    let ca_pub_str = ca_key.public_key().to_openssh().unwrap();

    // Build valid user cert with force-command, source-address, and permit-pty + permit-port-forwarding.
    let mut b = CertBuilder::new_with_random_nonce(
        &mut rng,
        user_key.public_key().key_data().clone(),
        1_000,
        2_000,
    )
    .unwrap();
    b.cert_type(CertType::User)
        .unwrap()
        .serial(42)
        .unwrap()
        .key_id("alice-laptop-42")
        .unwrap()
        .valid_principal("deploy")
        .unwrap()
        .critical_option("force-command", "/bin/deploy")
        .unwrap()
        .critical_option("source-address", "192.0.2.0/24")
        .unwrap()
        .extension("permit-pty", "")
        .unwrap()
        .extension("permit-port-forwarding", "")
        .unwrap();
    let cert = b.sign(&ca_key).unwrap();
    let cert_pk = PublicKey::new(KeyData::Certificate(Box::new(cert.clone())), "cert");

    let ak_text =
        format!("cert-authority,principals=\"deploy,ops\",no-port-forwarding {ca_pub_str}\n");
    let verifier = AuthorizedKeysVerifier::parse(&ak_text);

    // Allowed IP, matching principal, within window -> intersection denies port-forwarding!
    let perms = verifier
        .authorize_at("alice", &cert_pk, "192.0.2.55".parse().unwrap(), 1_500)
        .unwrap();
    assert_eq!(perms.force_command.as_deref(), Some("/bin/deploy"));
    assert!(perms.allow_pty);
    assert!(!perms.allow_port_forwarding); // denied by authorized_keys intersection
    assert!(!perms.allow_agent_forwarding); // absent from cert extensions
    assert!(!perms.allow_x11_forwarding);
    assert_eq!(perms.cert_serial, Some(42));

    // Disallowed IP fails `source-address`.
    assert!(
        verifier
            .authorize_at("alice", &cert_pk, "198.51.100.1".parse().unwrap(), 1_500)
            .is_err()
    );

    // Expired timestamp fails.
    assert!(
        verifier
            .authorize_at("alice", &cert_pk, "192.0.2.55".parse().unwrap(), 2_001)
            .is_err()
    );

    // Unknown critical option MUST reject fail-closed!
    let mut b_bad = CertBuilder::new_with_random_nonce(
        &mut rng,
        user_key.public_key().key_data().clone(),
        1_000,
        2_000,
    )
    .unwrap();
    b_bad
        .cert_type(CertType::User)
        .unwrap()
        .valid_principal("deploy")
        .unwrap()
        .critical_option("unknown-critical-feature", "1")
        .unwrap();
    let bad_cert = b_bad.sign(&ca_key).unwrap();
    let bad_cert_pk = PublicKey::new(KeyData::Certificate(Box::new(bad_cert)), "bad");
    assert!(
        verifier
            .authorize_at("alice", &bad_cert_pk, "192.0.2.55".parse().unwrap(), 1_500)
            .is_err()
    );

    // Revocation via RevokedKeys (fingerprint + serial + binary KRL)!
    let mut revoked_text = RevokedKeys::new();
    revoked_text.revoke_cert_serial(ssh_fingerprint_sha256(ca_key.public_key()), 42);
    let v_revoked = verifier.clone().with_revoked_keys(revoked_text);
    assert!(
        v_revoked
            .authorize_at("alice", &cert_pk, "192.0.2.55".parse().unwrap(), 1_500)
            .is_err()
    );

    // Construct a synthetic binary SSHKRL revoking `user_key` explicitly.
    let mut krl_bytes = Vec::new();
    krl_bytes.extend_from_slice(KRL_MAGIC);
    1u32.encode(&mut krl_bytes).unwrap(); // format version
    1u64.encode(&mut krl_bytes).unwrap(); // krl version
    1_500u64.encode(&mut krl_bytes).unwrap(); // generated_date
    0u64.encode(&mut krl_bytes).unwrap(); // flags
    Vec::<u8>::new().encode(&mut krl_bytes).unwrap(); // reserved
    "test-krl".encode(&mut krl_bytes).unwrap(); // comment
    // Explicit key section
    KRL_SECTION_EXPLICIT_KEY.encode(&mut krl_bytes).unwrap();
    let mut sec = Vec::new();
    user_key
        .public_key()
        .to_bytes()
        .unwrap()
        .encode(&mut sec)
        .unwrap();
    sec.encode(&mut krl_bytes).unwrap();

    let parsed_krl = RevokedKeys::parse_bytes(&krl_bytes).unwrap();
    assert!(parsed_krl.is_key_revoked(user_key.public_key()));
    assert!(parsed_krl.is_certificate_revoked(&cert));
    let v_krl = verifier.with_revoked_keys(parsed_krl);
    assert!(
        v_krl
            .authorize_at("alice", &cert_pk, "192.0.2.55".parse().unwrap(), 1_500)
            .is_err()
    );
}
