use super::*;
use ssh_key::certificate::Builder as CertBuilder;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};

fn gen_key() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
}

#[test]
fn plain_bracketed_port_wildcard_and_negation() {
    let k1 = gen_key();
    let k2 = gen_key();
    let k1_str = k1.public_key().to_openssh().unwrap();
    let k2_str = k2.public_key().to_openssh().unwrap();

    let content = format!(
        "# comment\n\
             example.com,192.0.2.10 {k1_str}\n\
             [custom.example]:2222 {k1_str}\n\
             *.prod.local,!bad.prod.local {k2_str}\n"
    );
    let store = KnownHostsStore::parse(&content);

    assert_eq!(
        verify_host_key(&store, "example.com", 22, k1.public_key()),
        HostVerifyResult::Trusted
    );
    assert_eq!(
        verify_host_key(&store, "EXAMPLE.COM", 22, k1.public_key()),
        HostVerifyResult::Trusted
    );
    assert_eq!(
        verify_host_key(&store, "192.0.2.10", 22, k1.public_key()),
        HostVerifyResult::Trusted
    );
    assert_eq!(
        verify_host_key(&store, "custom.example", 2222, k1.public_key()),
        HostVerifyResult::Trusted
    );
    assert_eq!(
        verify_host_key(&store, "custom.example", 22, k1.public_key()),
        HostVerifyResult::Unknown
    );
    assert_eq!(
        verify_host_key(&store, "web1.prod.local", 22, k2.public_key()),
        HostVerifyResult::Trusted
    );
    assert_eq!(
        verify_host_key(&store, "bad.prod.local", 22, k2.public_key()),
        HostVerifyResult::Unknown
    );

    // Mismatch when wrong key presented for known host.
    assert!(matches!(
        verify_host_key(&store, "example.com", 22, k2.public_key()),
        HostVerifyResult::Mismatch { .. }
    ));
}

#[test]
fn hashed_known_hosts_and_append_roundtrip() {
    let mut r = [0u8; 8];
    rand::rng().fill_bytes(&mut r);
    let dir = std::env::temp_dir().join(format!("oxssh-kh-{}", hex::encode(r)));
    let path = dir.join("known_hosts");

    let k1 = gen_key();
    let k2 = gen_key();

    for host in [
        "*",
        "*.example",
        "host?",
        "!host",
        "#host",
        "@revoked",
        "host,other",
    ] {
        assert!(append_known_host(&path, host, 22, k1.public_key(), false).is_err());
    }
    assert!(!path.exists());

    append_known_host(&path, "hashed.example.org", 22, k1.public_key(), true).unwrap();
    append_known_host(&path, "alt.example.org", 2222, k2.public_key(), true).unwrap();

    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("|1|"));
    assert!(!text.contains("hashed.example.org"));
    assert!(!text.contains("alt.example.org"));

    let store = KnownHostsStore::from_file(&path).unwrap();
    assert_eq!(
        verify_host_key(&store, "hashed.example.org", 22, k1.public_key()),
        HostVerifyResult::Trusted
    );
    assert_eq!(
        verify_host_key(&store, "alt.example.org", 2222, k2.public_key()),
        HostVerifyResult::Trusted
    );
    assert_eq!(
        verify_host_key(&store, "alt.example.org", 22, k2.public_key()),
        HostVerifyResult::Unknown
    );
    assert!(matches!(
        verify_host_key(&store, "hashed.example.org", 22, k2.public_key()),
        HostVerifyResult::Mismatch { .. }
    ));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn revocation_takes_priority_over_algorithm_rejection() {
    let key = PublicKey::from(ssh_key::public::Ed25519PublicKey([0; 32]));
    let store = KnownHostsStore::parse(&format!("@revoked * {}", key.to_openssh().unwrap()));
    assert_eq!(store.verify("host", 22, &key), HostVerifyResult::Revoked);
}

#[test]
fn cert_authority_and_revoked_host_keys() {
    let mut rng = UnwrapErr(SysRng);
    let ca_key = gen_key();
    let host_key = gen_key();
    let other_ca = gen_key();

    let mut builder = CertBuilder::new_with_random_nonce(
        &mut rng,
        host_key.public_key().key_data().clone(),
        1_000,
        2_000,
    )
    .unwrap();
    builder
        .cert_type(CertType::Host)
        .unwrap()
        .key_id("srv1-host-cert")
        .unwrap()
        .valid_principal("srv1.internal")
        .unwrap();
    let host_cert = builder.sign(&ca_key).unwrap();
    let cert_pubkey = PublicKey::new(KeyData::Certificate(Box::new(host_cert)), "host-cert");

    let ca_pub_str = ca_key.public_key().to_openssh().unwrap();
    let kh = format!("@cert-authority *.internal {ca_pub_str}\n");
    let store = KnownHostsStore::parse(&kh);

    let raw = verify_host_key_at(&store, "srv1.internal", 2222, host_key.public_key(), 1_500);
    assert!(matches!(
        HostKeyPolicy::AcceptNew.evaluate(&raw),
        HostPolicyDecision::Reject(_)
    ));
    let pinned = KnownHostsStore::parse(&format!(
        "{kh}[srv1.internal]:2222 {}\n",
        host_key.public_key().to_openssh().unwrap()
    ));
    assert_eq!(
        verify_host_key_at(&pinned, "srv1.internal", 2222, host_key.public_key(), 1_500),
        HostVerifyResult::Trusted
    );

    // Valid within validity window and matching principal (both port 22 and custom port 2222).
    assert_eq!(
        verify_host_key_at(&store, "srv1.internal", 22, &cert_pubkey, 1_500),
        HostVerifyResult::Trusted
    );
    assert_eq!(
        verify_host_key_at(&store, "srv1.internal", 2222, &cert_pubkey, 1_500),
        HostVerifyResult::Trusted
    );
    // Expired cert fails.
    assert!(matches!(
        verify_host_key_at(&store, "srv1.internal", 22, &cert_pubkey, 2_500),
        HostVerifyResult::Mismatch { .. }
    ));
    // Wrong hostname fails principal check.
    assert!(matches!(
        verify_host_key_at(&store, "srv2.internal", 22, &cert_pubkey, 1_500),
        HostVerifyResult::Mismatch { .. }
    ));

    // Revoking the host key overrides `@cert-authority` trust!
    let host_pub_str = host_key.public_key().to_openssh().unwrap();
    let kh_revoked = format!(
        "@cert-authority *.internal {ca_pub_str}\n\
             @revoked * {host_pub_str}\n"
    );
    let revoked_store = KnownHostsStore::parse(&kh_revoked);
    assert_eq!(
        verify_host_key_at(&revoked_store, "srv1.internal", 22, &cert_pubkey, 1_500),
        HostVerifyResult::Revoked
    );
    assert_eq!(
        verify_host_key_at(
            &revoked_store,
            "srv1.internal",
            22,
            host_key.public_key(),
            1_500
        ),
        HostVerifyResult::Revoked
    );

    // Revoking the CA key also revokes certificates issued by that CA!
    let kh_ca_revoked = format!(
        "@cert-authority *.internal {ca_pub_str}\n\
             @revoked * {ca_pub_str}\n"
    );
    let ca_revoked_store = KnownHostsStore::parse(&kh_ca_revoked);
    assert_eq!(
        verify_host_key_at(&ca_revoked_store, "srv1.internal", 22, &cert_pubkey, 1_500),
        HostVerifyResult::Revoked
    );

    // Policy checks: Revoked is ALWAYS rejected, even under HostKeyPolicy::No!
    assert!(matches!(
        HostKeyPolicy::No.evaluate(&HostVerifyResult::Revoked),
        HostPolicyDecision::Reject(_)
    ));
    assert_eq!(
        HostKeyPolicy::AcceptNew.evaluate(&HostVerifyResult::Unknown),
        HostPolicyDecision::AllowAndPersist
    );
    assert_eq!(
        HostKeyPolicy::Ask.evaluate(&HostVerifyResult::Unknown),
        HostPolicyDecision::PromptUser
    );
    assert!(matches!(
        HostKeyPolicy::Yes.evaluate(&HostVerifyResult::Unknown),
        HostPolicyDecision::Reject(_)
    ));
    let _ = other_ca;
}
mod host_trust;
