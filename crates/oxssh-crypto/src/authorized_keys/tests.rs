use super::*;
use ssh_encoding::Encode;
use ssh_key::PrivateKey;
use ssh_key::certificate::Builder as CertBuilder;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;

fn gen_key() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
}

mod enforces_options_restrict_cidr_from_tests;
mod escaped_quotes_ipv4_mapped_v6_tests;
mod user_certificate_validation_critical_options_tests;

#[test]
fn unsupported_sha1_revocations_are_not_silently_discarded() {
    let mut krl = KRL_MAGIC.to_vec();
    krl.extend_from_slice(&KRL_FORMAT_VERSION.to_be_bytes());
    krl.extend_from_slice(&[0; 32]);
    RevokedKeys::parse_bytes(&krl).unwrap();
    krl.push(KRL_SECTION_FINGERPRINT_SHA1);
    krl.extend_from_slice(&24_u32.to_be_bytes());
    krl.extend_from_slice(&20_u32.to_be_bytes());
    krl.extend_from_slice(&[0; 20]);
    assert!(RevokedKeys::parse_bytes(&krl).is_err());
}

#[test]
fn certificate_revocation_is_distinct_from_subject_revocation() {
    let ca = gen_key();
    let user = gen_key();
    let sign = |serial| {
        let mut rng = UnwrapErr(SysRng);
        let mut b = CertBuilder::new_with_random_nonce(
            &mut rng,
            user.public_key().key_data().clone(),
            1000,
            2000,
        )
        .unwrap();
        b.valid_principal("user").unwrap().serial(serial).unwrap();
        b.sign(&ca).unwrap()
    };
    let first = sign(1);
    let other = sign(2);
    let list = RevokedKeys::parse_text(&first.to_openssh().unwrap()).unwrap();
    assert!(list.is_certificate_revoked(&first));
    assert!(!list.is_certificate_revoked(&other));
    assert!(!list.is_key_revoked(user.public_key()));
}

#[test]
fn authorize_with_constraints_captures_from_expiry_and_cert_identity() {
    let user = gen_key();
    let ak_line = format!(
        "from=\"10.0.0.0/8\",expiry-time=\"20300101\" {}",
        user.public_key().to_openssh().unwrap()
    );
    let verifier = AuthorizedKeysVerifier::parse(&ak_line);
    let ok_ip: IpAddr = "10.1.2.3".parse().unwrap();
    let bad_ip: IpAddr = "192.168.1.5".parse().unwrap();
    let now_unix = 1_700_000_000u64;

    let (_perms, c) = verifier
        .authorize_with_constraints_at("alice", user.public_key(), ok_ip, now_unix)
        .expect("authorize plain key with from and expiry");
    assert!(c.permits_peer_ip(ok_ip));
    assert!(!c.permits_peer_ip(bad_ip));
    assert!(c.expires_at.is_some());
    assert!(!c.is_expired_at(now_unix));
    assert!(c.is_expired_at(c.expires_at.unwrap()));
    assert_eq!(
        c.key_fingerprint.as_deref(),
        Some(ssh_fingerprint_sha256(user.public_key()).as_str())
    );

    // Certificate with source-address and valid_before under cert-authority line.
    let ca = gen_key();
    let mut rng = UnwrapErr(SysRng);
    let mut b = CertBuilder::new_with_random_nonce(
        &mut rng,
        user.public_key().key_data().clone(),
        now_unix - 60,
        now_unix + 300,
    )
    .unwrap();
    b.valid_principal("alice")
        .unwrap()
        .serial(77)
        .unwrap()
        .key_id("short-lived-cert")
        .unwrap()
        .critical_option("source-address", "10.2.0.0/16")
        .unwrap()
        .extension("permit-port-forwarding", "")
        .unwrap();
    let cert = b.sign(&ca).unwrap();
    let ca_line = format!(
        "cert-authority,from=\"10.0.0.0/8\",expiry-time=\"20300101\" {}",
        ca.public_key().to_openssh().unwrap()
    );
    let cert_verifier = AuthorizedKeysVerifier::parse(&ca_line);
    let cert_ok_ip: IpAddr = "10.2.3.4".parse().unwrap();
    let cert_outside_ip: IpAddr = "10.3.3.4".parse().unwrap();
    let (_cperms, cc) = cert_verifier
        .authorize_certificate_with_constraints_at("alice", &cert, cert_ok_ip, now_unix)
        .expect("authorize cert with constraints");
    assert!(cc.permits_peer_ip(cert_ok_ip));
    assert!(!cc.permits_peer_ip(cert_outside_ip));
    assert!(!cc.permits_peer_ip(bad_ip));
    // Earliest expiry must be cert.valid_before (now_unix + 300), earlier than 20300101!
    assert_eq!(cc.expires_at, Some(now_unix + 300));
    assert!(cc.is_expired_at(now_unix + 300));
    assert_eq!(cc.cert_serial, Some(77));
    assert_eq!(cc.cert_key_id.as_deref(), Some("short-lived-cert"));
    assert_eq!(
        cc.cert_ca_fingerprint.as_deref(),
        Some(ssh_fingerprint_sha256(ca.public_key()).as_str())
    );
}
