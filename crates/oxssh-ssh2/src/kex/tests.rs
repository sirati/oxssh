use super::*;

#[test]
fn default_preferred_places_post_quantum_and_aead_first() {
    let pref = default_preferred();
    assert_eq!(pref.kex[0], kex::MLKEM768X25519_SHA256);
    assert_eq!(pref.kex[1], kex::SNTRUP761X25519_SHA512_OPENSSH);
    assert!(pref.kex.contains(&kex::CURVE25519));
    assert!(pref.kex.contains(&kex::CURVE25519_PRE_RFC_8731));
    assert!(pref.kex.contains(&kex::ECDH_SHA2_NISTP256));
    assert!(pref.kex.contains(&kex::ECDH_SHA2_NISTP384));
    assert!(pref.kex.contains(&kex::ECDH_SHA2_NISTP521));
    assert!(pref.kex.contains(&kex::DH_G16_SHA512));
    assert!(pref.kex.contains(&kex::DH_G18_SHA512));
    assert!(pref.kex.contains(&kex::DH_G14_SHA256));
    assert!(
        pref.kex
            .contains(&kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT)
    );
    assert!(
        pref.kex
            .contains(&kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER)
    );

    assert_eq!(pref.cipher[0], cipher::CHACHA20_POLY1305);
    assert_eq!(pref.cipher[1], cipher::AES_256_GCM);
    assert_eq!(pref.cipher[2], cipher::AES_128_GCM);
    assert_eq!(pref.cipher[3], cipher::AES_256_CTR);

    // No weak SHA-1 RSA or DSA in host key preference list.
    assert!(!pref.key.contains(&Algorithm::Dsa));
    assert!(!pref.key.contains(&Algorithm::Rsa { hash: None }));
    assert!(pref.key.contains(&Algorithm::Ed25519));
    assert!(pref.key.contains(&Algorithm::MlDsa44Ed25519));
    assert!(pref.key.contains(&Algorithm::MlDsa87P384));
    assert!(pref.host_key_certificates.is_empty());
}

#[test]
fn pq_only_excludes_classical_kex() {
    let pref = post_quantum_only_preferred();
    assert!(pref.kex.contains(&kex::MLKEM768X25519_SHA256));
    assert!(pref.kex.contains(&kex::SNTRUP761X25519_SHA512_OPENSSH));
    assert!(!pref.kex.contains(&kex::CURVE25519));
    assert!(!pref.kex.contains(&kex::DH_G14_SHA256));
}

#[test]
fn overrides_respect_algorithm_restrictions() {
    for (option, value) in [
        ("macs", "hmac-sha1"),
        ("macs", "hmac-sha1-etm@openssh.com"),
        ("kexalgorithms", "diffie-hellman-group14-sha1"),
    ] {
        let options = BTreeMap::from([(option.into(), value.into())]);
        assert!(apply_compat_overrides(default_preferred(), &options).is_err());
    }
    for (name, cert) in [
        ("ssh-ed25519", false),
        ("ssh-ed25519-cert-v01@openssh.com", true),
    ] {
        let options = BTreeMap::from([("hostkeyalgorithms".into(), name.into())]);
        let pref = apply_compat_overrides(preferred_algorithms(false, true), &options).unwrap();
        assert_eq!(pref.key.is_empty(), cert);
        assert_eq!(pref.host_key_certificates.is_empty(), !cert);
    }
}

#[test]
fn pq_policy_filters_custom_preferences_and_requires_real_kex() {
    let mut pref = default_preferred();
    require_pq_kex(&mut pref).unwrap();
    assert_eq!(pref.kex.as_ref(), OXSSH_PQ_ONLY_KEX_ORDER);
    pref.kex = Cow::Owned(vec![kex::CURVE25519, kex::EXTENSION_SUPPORT_AS_CLIENT]);
    assert!(require_pq_kex(&mut pref).is_err());
}

#[test]
fn host_cert_advertising_and_compat_overrides() {
    let pref = preferred_algorithms(false, true);
    assert!(pref.host_key_certificates.contains(&Algorithm::Ed25519));

    let mut overrides = BTreeMap::new();
    overrides.insert(
        "kexalgorithms".into(),
        "sntrup761x25519-sha512@openssh.com,curve25519-sha256".into(),
    );
    overrides.insert("ciphers".into(), "aes256-gcm@openssh.com".into());
    let custom = apply_compat_overrides(default_preferred(), &overrides).unwrap();
    assert_eq!(custom.kex[0], kex::SNTRUP761X25519_SHA512_OPENSSH);
    assert_eq!(custom.kex[1], kex::CURVE25519);
    assert!(
        custom
            .kex
            .contains(&kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT)
    );
    assert_eq!(custom.cipher.as_ref(), &[cipher::AES_256_GCM]);

    // Weak overrides must be rejected.
    let mut bad = BTreeMap::new();
    bad.insert("hostkeyalgorithms".into(), "ssh-rsa".into());
    assert!(apply_compat_overrides(default_preferred(), &bad).is_err());
}
