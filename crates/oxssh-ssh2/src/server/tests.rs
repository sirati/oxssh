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
