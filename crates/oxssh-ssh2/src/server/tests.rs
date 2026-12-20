use super::*;
use ssh_key::private::{Ed25519Keypair, KeypairData};

#[tokio::test]
async fn root_policy_applies_to_none_and_keyboard_interactive() {
    use russh::server::Handler;
    let host = HostKeyPair::generate_ed25519("test").unwrap();
    for policy in [
        PermitRootLogin::No,
        PermitRootLogin::ProhibitPassword,
        PermitRootLogin::ForcedCommandsOnly,
        PermitRootLogin::Yes,
    ] {
        let auth = Ssh2ServerAuth {
            allow_none: true,
            ..Default::default()
        }
        .with_kbd_interactive_verifier(Arc::new(|_, _, _, _| {
            Box::pin(async { Ok(KbdInteractiveStep::Accept(default_authorized_permissions())) })
        }));
        let mut cfg = Ssh2ServerConfig::from_host_key_pair(&host, auth).with_server_policy(
            Arc::new(ServerConfig {
                permit_root_login: policy,
                kbd_interactive_authentication: true,
                ..Default::default()
            }),
        );
        cfg.auth_rejection_time = Duration::ZERO;
        let (server, _backend) = Ssh2Server::new(cfg).unwrap();
        let none = server.make_handler(None).auth_none("root").await.unwrap();
        let kbd = server
            .make_handler(None)
            .auth_keyboard_interactive("root", "", None)
            .await
            .unwrap();
        assert_eq!(matches!(none, Auth::Accept), policy == PermitRootLogin::Yes);
        assert_eq!(matches!(kbd, Auth::Accept), policy == PermitRootLogin::Yes);
        if policy != PermitRootLogin::Yes {
            assert!(matches!(
                none,
                Auth::Reject { proceed_with_methods: Some(ref m), .. }
                    if !m.contains(&MethodKind::Password)
                        && !m.contains(&MethodKind::KeyboardInteractive)
            ));
        }
    }
}

#[test]
fn ca_probe_certificate_distinguishes_plain_vs_ca_verifiers() {
    let probe = build_ca_probe_certificate().expect("CA probe cert must build");

    let user_sk = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[1u8; 32])),
        "",
    )
    .unwrap();
    let ca_sk = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[2u8; 32])),
        "",
    )
    .unwrap();

    let plain =
        AuthorizedKeysVerifier::parse(&format!("{}\n", user_sk.public_key().to_openssh().unwrap()));
    assert!(
        !verifier_has_user_cas(&plain, None, Some(&probe)),
        "plain authorized_keys must not be treated as CA-enabled"
    );

    let inline_ca = AuthorizedKeysVerifier::parse(&format!(
        "cert-authority {}\n",
        ca_sk.public_key().to_openssh().unwrap()
    ));
    assert!(
        verifier_has_user_cas(&inline_ca, None, Some(&probe)),
        "inline cert-authority line must be detected as CA-enabled"
    );

    let global_ca = AuthorizedKeysVerifier::new()
        .with_trusted_user_cas(vec![ca_sk.public_key().clone()])
        .unwrap();
    assert!(
        verifier_has_user_cas(&global_ca, None, Some(&probe)),
        "TrustedUserCAKeys verifier must be detected as CA-enabled"
    );
}

#[tokio::test]
async fn login_cannot_cross_a_live_policy_reload() {
    use russh::server::Handler;
    let host = HostKeyPair::generate_ed25519("reload").unwrap();
    let policy = Arc::new(ServerConfig {
        password_authentication: true,
        ..Default::default()
    });
    let (tx, rx) = watch::channel(policy.clone());
    let auth = Ssh2ServerAuth::default().with_password_verifier(Arc::new(|_, _, _| {
        Box::pin(async { Ok(Some(default_authorized_permissions())) })
    }));
    let mut cfg = Ssh2ServerConfig::from_host_key_pair(&host, auth);
    cfg.live_server_policy = Some(rx);
    let (server, _backend) = Ssh2Server::new(cfg).unwrap();
    let mut old = server.make_handler(None);
    tx.send_replace(Arc::new((*policy).clone()));
    assert!(matches!(
        old.auth_password("alice", "secret").await,
        Err(russh::Error::Disconnect)
    ));
    assert!(matches!(
        server
            .make_handler(None)
            .auth_password("alice", "secret")
            .await,
        Ok(Auth::Accept)
    ));
}

#[tokio::test]
async fn pam_policy_requires_account_hook() {
    use russh::server::Handler;
    let host = HostKeyPair::generate_ed25519("test").unwrap();
    let auth = Ssh2ServerAuth::default().with_password_verifier(Arc::new(|_, _, _| {
        Box::pin(async { Ok(Some(default_authorized_permissions())) })
    }));
    let mut cfg = Ssh2ServerConfig::from_host_key_pair(&host, auth).with_server_policy(Arc::new(
        ServerConfig {
            password_authentication: true,
            use_pam: true,
            ..Default::default()
        },
    ));
    cfg.auth_rejection_time = Duration::ZERO;
    let (server, _backend) = Ssh2Server::new(cfg).unwrap();
    assert!(matches!(
        server
            .make_handler(None)
            .auth_password("alice", "secret")
            .await,
        Err(russh::Error::Disconnect)
    ));
}

#[tokio::test]
async fn keyboard_interactive_is_independent_of_password() {
    use russh::server::Handler;
    let host = HostKeyPair::generate_ed25519("test").unwrap();
    let auth = Ssh2ServerAuth::default()
        .with_password_verifier(Arc::new(|_, _, _| {
            Box::pin(async { panic!("disabled password verifier called") })
        }))
        .with_kbd_interactive_verifier(Arc::new(|_, _, _, _| {
            Box::pin(async { Ok(KbdInteractiveStep::Accept(default_authorized_permissions())) })
        }));
    let policy = ServerConfig {
        kbd_interactive_authentication: true,
        password_authentication: false,
        ..Default::default()
    };
    let mut cfg =
        Ssh2ServerConfig::from_host_key_pair(&host, auth).with_server_policy(Arc::new(policy));
    cfg.auth_rejection_time = Duration::ZERO;
    let (server, _backend) = Ssh2Server::new(cfg).unwrap();
    let mut handler = server.make_handler(None);
    assert!(matches!(handler.auth_none("alice").await.unwrap(),
        Auth::Reject{proceed_with_methods: Some(m), ..} if *m==[MethodKind::KeyboardInteractive]));
    assert!(matches!(
        handler.auth_password("alice", "secret").await.unwrap(),
        Auth::Reject { .. }
    ));
    assert!(matches!(
        handler
            .auth_keyboard_interactive("alice", "", None)
            .await
            .unwrap(),
        Auth::Accept
    ));
}

#[tokio::test]
async fn rejected_offer_budget_obeys_zero_and_threshold() {
    let host = HostKeyPair::generate_ed25519("probe-budget").unwrap();
    for max in [0, 1, 6] {
        let mut policy = ServerConfig {
            max_auth_tries: 1,
            ..Default::default()
        };
        policy.key_policy.pubkey_auth_options = Some(format!("max-pk-ok:{max}"));
        let mut cfg = Ssh2ServerConfig::from_host_key_pair(&host, Default::default())
            .with_server_policy(Arc::new(policy));
        cfg.auth_rejection_time = Duration::ZERO;
        let (server, _backend) = Ssh2Server::new(cfg).unwrap();
        let mut handler = server.make_handler(None);
        let eff = handler.resolve_policy("alice");
        let now = tokio::time::Instant::now();
        for _ in 0..max {
            assert!(matches!(
                handler
                    .reject_pubkey_probe("alice", now, eff.as_ref())
                    .await
                    .unwrap(),
                Auth::Reject { .. }
            ));
            assert_eq!(handler.failed_auth_attempts, 0);
        }
        assert!(matches!(
            handler.reject_pubkey_probe("alice", now, eff.as_ref()).await,
            Err(russh::Error::Disconnect)
        ));
    }
}
