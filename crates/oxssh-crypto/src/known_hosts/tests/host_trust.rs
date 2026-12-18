use super::*;
use std::collections::BTreeMap;

fn apply(store: &mut KnownHostsStore, name: &str, value: &str) {
    store
        .set_host_trust_options(&BTreeMap::from([(name.into(), value.into())]), None)
        .unwrap();
}

#[test]
fn configured_rsa_threshold_overrides_matching_pin_and_lax_policy() {
    use ssh_key::private::{KeypairData, RsaKeypair};
    let mut rng = UnwrapErr(SysRng);
    let key = PrivateKey::new(
        KeypairData::Rsa(RsaKeypair::random(&mut rng, 2048).unwrap()),
        "test",
    )
    .unwrap();
    let mut store =
        KnownHostsStore::parse(&format!("host {}", key.public_key().to_openssh().unwrap()));
    assert_eq!(
        store.verify("host", 22, key.public_key()),
        HostVerifyResult::Trusted
    );
    apply(&mut store, "requiredrsasize", "3072");
    assert!(matches!(
        HostKeyPolicy::No.evaluate(&store.verify("host", 22, key.public_key())),
        HostPolicyDecision::Reject(_)
    ));
}

#[test]
fn certificate_authority_signature_must_match_policy() {
    let signer = gen_key();
    let subject = gen_key();
    let mut builder = CertBuilder::new_with_random_nonce(
        &mut UnwrapErr(SysRng),
        subject.public_key().key_data().clone(),
        1000,
        2000,
    )
    .unwrap();
    builder
        .cert_type(CertType::Host)
        .unwrap()
        .key_id("example")
        .unwrap()
        .valid_principal("host")
        .unwrap();
    let cert = PublicKey::new(
        KeyData::Certificate(Box::new(builder.sign(&signer).unwrap())),
        "fixture",
    );
    let mut store = KnownHostsStore::parse(&format!(
        "@cert-authority host {}",
        signer.public_key().to_openssh().unwrap()
    ));
    for (spec, ok) in [
        ("ssh-ed25519", true),
        ("rsa-sha2-256", false),
        ("-ssh-ed*", false),
        ("+rsa-sha2-256", true),
    ] {
        apply(&mut store, "casignaturealgorithms", spec);
        assert_eq!(
            store.verify_at("host", 22, &cert, 1500) == HostVerifyResult::Trusted,
            ok,
            "{spec}"
        );
    }
}

#[cfg(unix)]
#[test]
fn revocations_are_rechecked_and_invalid_or_missing_files_fail_closed() {
    use std::process::Command;
    let key = gen_key();
    let raw = key.public_key().to_openssh().unwrap();
    let mut store = KnownHostsStore::parse(&format!("host {raw}"));
    let dir = std::env::temp_dir().join(format!("ox-host-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("deny");
    apply(&mut store, "revokedhostkeys", path.to_str().unwrap());
    assert!(
        store
            .check_host_key_at("host", 22, key.public_key(), 1)
            .is_err()
    );
    std::fs::write(&path, "").unwrap();
    let retry = store.clone();
    assert_eq!(
        store.verify("host", 22, key.public_key()),
        HostVerifyResult::Trusted
    );
    std::fs::write(&path, "broken").unwrap();
    assert!(
        retry
            .check_host_key_at("host", 22, key.public_key(), 1)
            .is_err()
    );
    std::fs::write(&path, &raw).unwrap();
    assert_eq!(
        retry.verify("host", 22, key.public_key()),
        HostVerifyResult::Revoked
    );
    let krl = dir.join("revoke.krl");
    if Command::new("ssh-keygen")
        .args(["-q", "-k", "-f"])
        .arg(&krl)
        .arg(&path)
        .status()
        .is_ok_and(|s| s.success())
    {
        apply(&mut store, "revokedhostkeys", krl.to_str().unwrap());
        assert_eq!(
            store.verify("host", 22, key.public_key()),
            HostVerifyResult::Revoked
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn helper_lookup_enforces_phase_expansion_and_revocation_precedence() {
    let key = gen_key();
    let identity = key.public_key().to_openssh().unwrap();
    let mut store = KnownHostsStore::new();
    let options = BTreeMap::from([("knownhostscommand".into(), "/bin/sh".into())]);
    let script = r#"case "$1" in
      ORDER) [ "$3" = '(NONE)' ] && printf '@cert-authority %%s %%s\n%%s %%s\n' "$2" "$6" "$2" "$6" ;;
      HOSTNAME) [ "$3" = 'ssh-ed25519' ] && [ "$5" = "$7" ] && printf '%%s %%s %%s\n' "$2" "$3" "$4" ;;
      *) exit 1 ;;
    esac"#;
    let mut args: Vec<_> = [
        "/bin/sh", "-c", script, "lookup", "%I", "%H", "%t", "%K", "%f",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    args.extend([identity.clone(), ssh_fingerprint_sha256(key.public_key())]);
    store.set_host_trust_options(&options, Some(args)).unwrap();
    store.prepare_host_key_order("host", 2222).unwrap();
    assert!(store.advertises_host_certificates());
    assert!(store.entries().is_empty());
    let mut keys = [
        Algorithm::Rsa {
            hash: Some(HashAlg::Sha256),
        },
        Algorithm::Ed25519,
    ];
    store.order_host_keys(&mut keys);
    assert_eq!(keys[0], Algorithm::Ed25519);
    assert_eq!(
        store.verify("host", 2222, key.public_key()),
        HostVerifyResult::Trusted
    );
    store.extend_from_str(&format!("@revoked * {identity}"));
    assert_eq!(
        store.verify("host", 2222, key.public_key()),
        HostVerifyResult::Revoked
    );
    for args in [
        vec!["/bin/false".to_owned()],
        vec!["/bin/sh".into(), "-c".into(), "echo bad".into()],
    ] {
        store.set_host_trust_options(&options, Some(args)).unwrap();
        assert!(
            store
                .check_host_key_at("host", 22, key.public_key(), 1)
                .is_err()
        );
    }
}
