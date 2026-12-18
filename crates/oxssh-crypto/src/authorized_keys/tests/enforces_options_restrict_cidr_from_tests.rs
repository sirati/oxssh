use super::*;

#[test]
fn wildcard_user_certificate_requires_unrestricted_per_account_ca() {
    let ca = gen_key();
    let mut builder = CertBuilder::new_with_random_nonce(
        &mut UnwrapErr(SysRng),
        gen_key().public_key().key_data().clone(),
        100,
        200,
    )
    .unwrap();
    builder
        .cert_type(CertType::User)
        .unwrap()
        .all_principals_valid()
        .unwrap();
    let cert = builder.sign(&ca).unwrap();
    let key = ca.public_key().to_openssh().unwrap();
    let global = AuthorizedKeysVerifier::new()
        .with_trusted_user_cas(vec![ca.public_key().clone()])
        .unwrap();
    let restricted =
        AuthorizedKeysVerifier::parse(&format!("cert-authority,principals=\"deploy\" {key}"));
    assert_eq!(restricted.entries().len(), 1);
    let local = AuthorizedKeysVerifier::parse(&format!("cert-authority {key}"));
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for verifier in [global, restricted] {
        assert!(
            verifier
                .authorize_certificate_at("alice", &cert, peer, 150)
                .is_err()
        );
    }
    local
        .authorize_certificate_at("alice", &cert, peer, 150)
        .unwrap();
}

#[test]
fn fail_closed_on_unknown_option() {
    let k = gen_key();
    let ks = k.public_key().to_openssh().unwrap();

    // Unknown flag option MUST fail.
    assert!(parse_authorized_keys_line(&format!("unknown-magic-opt {ks}")).is_err());
    // Unknown key=value option MUST fail.
    assert!(parse_authorized_keys_line(&format!("foo=\"bar\",no-pty {ks}")).is_err());
    // Unterminated quote MUST fail.
    assert!(parse_authorized_keys_line(&format!("command=\"unterminated {ks}")).is_err());

    // When parsed as a file, the bad line is rejected and does NOT grant access!
    let verifier = AuthorizedKeysVerifier::parse(&format!("unknown-opt {ks}\n"));
    assert!(verifier.entries().is_empty());
    assert!(
        verifier
            .authorize("alice", k.public_key(), IpAddr::V4(Ipv4Addr::LOCALHOST))
            .is_err()
    );
}

#[test]
fn enforces_options_restrict_cidr_from_permitopen_and_expiry() {
    let k = gen_key();
    let ks = k.public_key().to_openssh().unwrap();

    // Expiry time: 2030-01-01 00:00:00 UTC = 1893456000
    assert_eq!(parse_expiry_time("20300101").unwrap(), 1_893_456_000);
    assert_eq!(parse_expiry_time("20300101123045Z").unwrap(), 1_893_501_045);

    let line = format!(
        r#"restrict,pty,port-forwarding,command="/usr/bin/rrsync -ro /srv",from="10.0.0.0/8,!10.0.0.5,2001:db8::/32",permitopen="127.0.0.1:8080",permitopen="[::1]:5432",permitlisten="9000",expiry-time="20300101",no-touch-required,verify-required {ks}"#
    );
    let verifier = AuthorizedKeysVerifier::parse(&line);
    assert_eq!(verifier.entries().len(), 1);

    // Allowed IPv4 before expiry.
    let perms = verifier
        .authorize_at(
            "alice",
            k.public_key(),
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            1_800_000_000,
        )
        .unwrap();
    assert_eq!(
        perms.force_command.as_deref(),
        Some("/usr/bin/rrsync -ro /srv")
    );
    assert!(perms.allow_pty);
    assert!(perms.allow_port_forwarding);
    assert!(!perms.allow_agent_forwarding);
    assert!(!perms.allow_x11_forwarding);
    assert!(perms.no_touch_required);
    assert!(perms.verify_required);
    assert!(perms.is_open_permitted("127.0.0.1", 8080));
    assert!(perms.is_open_permitted("::1", 5432));
    assert!(!perms.is_open_permitted("127.0.0.1", 9999));
    assert!(perms.is_listen_permitted("0.0.0.0", 9000));
    assert!(!perms.is_listen_permitted("0.0.0.0", 9001));

    // Negated IPv4 10.0.0.5 MUST be denied!
    assert!(
        verifier
            .authorize_at(
                "alice",
                k.public_key(),
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
                1_800_000_000,
            )
            .is_err()
    );

    // IPv6 inside 2001:db8::/32 allowed; outside denied.
    assert!(
        verifier
            .authorize_at(
                "alice",
                k.public_key(),
                "2001:db8::42".parse().unwrap(),
                1_800_000_000,
            )
            .is_ok()
    );
    assert!(
        verifier
            .authorize_at(
                "alice",
                k.public_key(),
                "2001:db9::1".parse().unwrap(),
                1_800_000_000,
            )
            .is_err()
    );

    // Expired after 2030-01-01 MUST be denied!
    assert!(
        verifier
            .authorize_at(
                "alice",
                k.public_key(),
                IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
                1_893_456_000,
            )
            .is_err()
    );
}
