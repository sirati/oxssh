use super::*;
use ssh_key::{PrivateKey, certificate::Builder, getrandom::SysRng, rand_core::UnwrapErr};

fn identity() -> UserAccountSummary {
    let identity = UserIdentity::current().unwrap();
    UserAccountSummary {
        username: identity.username,
        uid: identity.uid,
        gid: identity.gid,
        supplementary_gids: identity.supplementary_gids,
        home_dir: identity.home_dir,
        shell: identity.shell,
        groups: vec![],
    }
}

fn keys() -> (PublicKey, Certificate) {
    let mut rng = UnwrapErr(SysRng);
    let signer = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let user = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
    let mut cert =
        Builder::new_with_random_nonce(&mut rng, user.public_key().key_data().clone(), 1000, 2000)
            .unwrap();
    cert.serial(3)
        .unwrap()
        .key_id("ops %u")
        .unwrap()
        .valid_principal("ops")
        .unwrap()
        .extension("permit-pty", "")
        .unwrap()
        .extension("permit-port-forwarding", "")
        .unwrap();
    (signer.public_key().clone(), cert.sign(&signer).unwrap())
}

#[test]
fn global_principals_are_authoritative_and_intersect_certificate_options() {
    let (ca, cert) = keys();
    let account = identity();
    let dir = std::env::temp_dir().join(format!("oxp-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("principals");
    let policy = ServerKeyPolicy {
        authorized_principals_file: Some(path.to_string_lossy().to_string()),
        ..Default::default()
    };
    let ip = "127.0.0.1".parse().unwrap();
    let check = |options| {
        let v = AuthorizedKeysVerifier::new()
            .with_trusted_user_cas(vec![ca.clone()])
            .unwrap()
            .with_user_key_policy(Policy {
                options,
                account: account.clone(),
                strict_modes: false,
            })
            .unwrap();
        v.authorize_certificate_at(&account.username, &cert, ip, 1500)
    };
    assert!(check(policy.clone()).is_err());
    std::fs::write(&path, "from=\"10.1.0.0/16\" ops\n").unwrap();
    assert!(check(policy.clone()).is_err());
    std::fs::write(&path, "restrict,command=\"echo hello\" ops\n").unwrap();
    let perms = check(policy.clone()).unwrap();
    assert_eq!(perms.force_command.as_deref(), Some("echo hello"));
    assert!(!perms.allow_pty && !perms.allow_port_forwarding);
    assert!(
        check(ServerKeyPolicy {
            ca_signature_algorithms: Some("-ssh-ed25519".into()),
            ..policy.clone()
        })
        .is_err()
    );
    assert!(
        check(ServerKeyPolicy {
            pubkey_accepted_algorithms: Some("ssh-ed25519".into()),
            ..policy
        })
        .is_err()
    );
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn principal_command_uses_configured_user_and_preserves_argv_boundaries() {
    let (ca, cert) = keys();
    let account = identity();
    assert_eq!(
        expand_argument("%i %% %s", &account, Some(&cert)).unwrap(),
        "ops %u % 3"
    );
    assert!(expand_argument("%Q", &account, Some(&cert)).is_err());
    let check = |cmd: &str, user: &str| {
        let policy = ServerKeyPolicy {
            authorized_principals_command: Some(cmd.into()),
            authorized_principals_command_user: Some(user.into()),
            ..Default::default()
        };
        let v = AuthorizedKeysVerifier::new()
            .with_trusted_user_cas(vec![ca.clone()])
            .unwrap()
            .with_user_key_policy(Policy {
                options: policy,
                account: account.clone(),
                strict_modes: true,
            })
            .unwrap();
        v.authorize_certificate_at(&account.username, &cert, "127.0.0.1".parse().unwrap(), 1500)
    };
    let cmd = r#"/bin/sh -c "test \"$1\" = 'ops %u' && echo ops" sh %i"#;
    let cmd = cmd.replace("ops %u", "ops %%u");
    assert!(check(&cmd, &account.username).is_ok());
    assert!(check("/bin/sh -c \"echo ops; exit 1\"", &account.username).is_err());
    assert!(check(&cmd, "nonexistent-principals-command-account").is_err());
}

#[test]
fn authentication_key_policy_applies_to_bare_and_certificate_keys() {
    let (ca, cert) = keys();
    let account = identity();
    let p = Policy {
        options: ServerKeyPolicy {
            pubkey_accepted_algorithms: Some("ssh-ed25519-cert-v01@openssh.com".into()),
            ..Default::default()
        },
        account,
        strict_modes: false,
    };
    assert!(p.check(ca.key_data(), None).is_err());
    assert!(p.check(cert.public_key(), Some(&cert)).is_ok());
}

#[cfg(unix)]
#[test]
fn read_principals_rejects_symlinks() {
    let account = identity();
    let dir = std::env::temp_dir().join(format!("oxp-sym-{}", rand::random::<u64>()));
    std::fs::create_dir(&dir).unwrap();
    let target = dir.join("real_principals");
    let link = dir.join("link_principals");
    std::fs::write(&target, "ops\n").unwrap();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let policy = Policy {
        options: ServerKeyPolicy::default(),
        account,
        strict_modes: false,
    };
    let err = policy
        .read_principals(&link.to_string_lossy())
        .expect_err("symlink principal file must be rejected");
    assert!(matches!(err, OxError::PermissionDenied(_)), "got: {err:?}");
    assert_eq!(
        policy.read_principals(&target.to_string_lossy()).unwrap(),
        Some("ops\n".into())
    );

    std::fs::remove_file(link).unwrap();
    std::fs::remove_file(target).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
