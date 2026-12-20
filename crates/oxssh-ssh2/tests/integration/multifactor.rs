use super::*;
use oxssh_config::ServerConfig;
use oxssh_ssh2::{AuthOutcome, InMemoryIdentity, russh::MethodKind, server::ConnectionAuth};

struct Fixture {
    server: Ssh2Server,
    backend: Ssh2ServerBackend,
    client: Ssh2ClientConfig,
    checked: Arc<AtomicUsize>,
}

impl Fixture {
    fn new(methods: &[&str], keys: &[&PrivateKey], accept_account: bool) -> Self {
        let host = HostKeyPair::generate_ed25519("mfa").unwrap();
        let lines = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let restriction = if i == 0 {
                    "restrict,command=\"limited\" "
                } else {
                    ""
                };
                format!("{restriction}{}", k.public_key().to_openssh().unwrap())
            })
            .collect::<Vec<_>>()
            .join("\n");
        let auth = Ssh2ServerAuth::authorized_keys(AuthorizedKeysVerifier::parse(&lines))
            .with_password_verifier(Arc::new(|_, password, _| {
                Box::pin(
                    async move { Ok((*password == "pw").then(default_authorized_permissions)) },
                )
            }))
            .with_kbd_interactive_verifier(Arc::new(|_, _, _, answers| {
                Box::pin(async move {
                    Ok(match answers {
                        None => KbdInteractiveStep::Prompt {
                            name: "OTP".into(),
                            instructions: String::new(),
                            prompts: vec![("Code".into(), false)],
                        },
                        Some(res) if res == ["123456"] => {
                            KbdInteractiveStep::Accept(default_authorized_permissions())
                        }
                        _ => KbdInteractiveStep::Reject,
                    })
                })
            }));
        let policy = ServerConfig {
            authentication_methods: methods.iter().map(|m| m.to_string()).collect(),
            use_pam: true,
            password_authentication: true,
            kbd_interactive_authentication: true,
            pubkey_authentication: true,
            ..Default::default()
        };
        let mut cfg = Ssh2ServerConfig::from_host_key_pair(&host, auth.clone())
            .with_server_policy(Arc::new(policy));
        cfg.auth_rejection_time = Duration::ZERO;
        let checked = Arc::new(AtomicUsize::new(0));
        cfg.auth_factory = Some(Arc::new({
            let checked = checked.clone();
            move |_, _| {
                let checks = checked.clone();
                ConnectionAuth {
                    password: auth.password.clone(),
                    kbd_interactive: auth.kbd_interactive.clone(),
                    account: Some(Arc::new(move |_, _| {
                        checks.fetch_add(1, Ordering::SeqCst);
                        Box::pin(async move { Ok(accept_account) })
                    })),
                }
            }
        }));
        let (server, backend) = Ssh2Server::new(cfg).unwrap();
        let mut client = Ssh2ClientConfig::new("127.0.0.1", 22);
        client.host_key_policy = HostKeyPolicy::Yes;
        client.known_hosts = known_hosts_for("127.0.0.1", 22, host.private_key());
        Self {
            server,
            backend,
            client,
            checked,
        }
    }

    async fn connect(&self) -> Ssh2Client {
        let (local, remote) = tokio::io::duplex(128 * 1024);
        let server = self.server.clone();
        tokio::spawn(async move {
            if let Ok(session) = server.serve_stream(remote, None).await {
                let _ = session.await;
            }
        });
        Ssh2Client::connect_stream(local, self.client.clone())
            .await
            .unwrap()
    }

    async fn assert_restricted(&mut self) {
        let ev = tokio::time::timeout(Duration::from_secs(3), self.backend.next_event())
            .await
            .unwrap();
        let Some(Ssh2ServerEvent::Authenticated {
            permissions, user, ..
        }) = ev
        else {
            panic!("missing authentication event")
        };
        assert_eq!(user, "alice");
        assert!(!permissions.allow_pty);
        assert_eq!(permissions.force_command.as_deref(), Some("limited"));
        assert_eq!(self.checked.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn ordered_alternatives_preserve_permissions_and_bind_user() {
    let a = gen_ed25519();
    let mut fx = Fixture::new(
        &["publickey,password", "publickey,keyboard-interactive:pam"],
        &[&a],
        true,
    );
    let c = fx.connect().await;
    let first = c.authenticate_none("alice").await.unwrap();
    assert!(
        matches!(first, AuthOutcome::Rejected { remaining_methods } if remaining_methods==[MethodKind::PublicKey])
    );
    assert!(
        !c.authenticate_password("alice", "pw")
            .await
            .unwrap()
            .is_success()
    );
    let partial = c.authenticate_private_key("alice", a, None).await.unwrap();
    assert!(
        matches!(partial, AuthOutcome::PartialSuccess { remaining_methods } if remaining_methods==[MethodKind::Password,MethodKind::KeyboardInteractive])
    );
    assert!(
        !c.authenticate_password("mallory", "pw")
            .await
            .unwrap()
            .is_success()
    );
    assert!(
        !c.authenticate_password("alice", "wrong")
            .await
            .unwrap()
            .is_success()
    );
    assert_eq!(fx.checked.load(Ordering::SeqCst), 0);
    assert!(
        c.authenticate_password("alice", "pw")
            .await
            .unwrap()
            .is_success()
    );
    fx.assert_restricted().await;
    c.disconnect().await.unwrap();
}

#[tokio::test]
async fn repeated_publickey_needs_distinct_subjects() {
    let a = gen_ed25519();
    let b = gen_ed25519();
    let mut fx = Fixture::new(&["publickey,publickey"], &[&a, &b], true);
    let c = fx.connect().await;
    let first = c
        .authenticate_private_key("alice", a.clone(), None)
        .await
        .unwrap();
    assert!(
        matches!(first, AuthOutcome::PartialSuccess{remaining_methods} if remaining_methods==[MethodKind::PublicKey])
    );
    assert!(
        !c.authenticate_private_key("alice", a, None)
            .await
            .unwrap()
            .is_success()
    );
    assert!(
        c.authenticate_private_key("alice", b, None)
            .await
            .unwrap()
            .is_success()
    );
    fx.assert_restricted().await;
    c.disconnect().await.unwrap();
}

#[tokio::test]
async fn client_restarts_selection_for_password_then_two_keys_then_pam() {
    let a = gen_ed25519();
    let b = gen_ed25519();
    let mut fx = Fixture::new(
        &["password,publickey,publickey,keyboard-interactive:pam"],
        &[&a, &b],
        true,
    );
    let c = fx.connect().await;
    let mut cfg = Ssh2AuthConfig::with_private_key("alice", a);
    cfg.in_memory_keys.push(InMemoryIdentity::key(b));
    cfg.password_auth = true;
    cfg.password = Some(Zeroizing::new("pw".into()));
    cfg.kbd_interactive_auth = true;
    cfg.kbd_interactive_handler = Some(Arc::new(|_| {
        Box::pin(async { Some(vec!["123456".to_owned()]) })
    }));
    let summary = c.authenticate(&cfg).await.unwrap();
    assert_eq!(summary.method, "keyboard-interactive");
    fx.assert_restricted().await;
    c.disconnect().await.unwrap();
}

#[tokio::test]
async fn account_denial_prevents_success_after_valid_proof() {
    let a = gen_ed25519();
    let fx = Fixture::new(&["any"], &[&a], false);
    let c = fx.connect().await;
    assert!(!matches!(
        c.authenticate_private_key("alice", a, None).await,
        Ok(AuthOutcome::Success)
    ));
    assert_eq!(fx.checked.load(Ordering::SeqCst), 1);
}

#[cfg(unix)]
#[path = "multifactor/openssh.rs"]
mod openssh;
#[path = "multifactor/key_policy.rs"]
mod key_policy;

#[tokio::test]
async fn explicit_client_order_is_honored_when_multiple_methods_can_succeed() {
    let a = gen_ed25519();
    let mut fx = Fixture::new(&["any"], &[&a], true);
    let options = std::collections::BTreeMap::from([(
        "preferredauthentications".into(),
        "password,publickey".into(),
    )]);
    fx.client.known_hosts.set_ssh2_algorithms(&options);
    let c = fx.connect().await;
    let mut cfg = Ssh2AuthConfig::with_private_key("alice", a);
    cfg.password_auth = true;
    cfg.password = Some(Zeroizing::new("pw".into()));
    let summary = c.authenticate(&cfg).await.unwrap();
    assert_eq!(summary.method, "password");
    assert_eq!(fx.checked.load(Ordering::SeqCst), 1);
    c.disconnect().await.unwrap();
}

#[tokio::test]
async fn empty_server_methods_fails_closed_without_prompting_for_password() {
    let host = HostKeyPair::generate_ed25519("empty-methods").unwrap();
    let mut cfg = Ssh2ServerConfig::from_host_key_pair(&host, Ssh2ServerAuth::default());
    cfg.auth_rejection_time = Duration::ZERO;
    let (server, _rx) = Ssh2Server::new(cfg).unwrap();
    let (c_stream, s_stream) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let _ = server.serve_stream(s_stream, None).await;
    });
    let mut c_cfg = Ssh2ClientConfig::new("fixture.example", 22);
    c_cfg.host_key_policy = HostKeyPolicy::AcceptNew;
    let client = Ssh2Client::connect_stream(c_stream, c_cfg).await.unwrap();
    let pw_calls = Arc::new(AtomicUsize::new(0));
    let pw_calls_c = Arc::clone(&pw_calls);
    let mut auth = Ssh2AuthConfig::new("alice");
    auth.try_agent = false;
    auth.password_auth = true;
    auth.password_provider = Some(Arc::new(move |_, _| {
        pw_calls_c.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Some(Zeroizing::new("never".into())) })
    }));
    let err = client.authenticate(&auth).await.expect_err("must reject");
    assert_eq!(pw_calls.load(Ordering::SeqCst), 0);
    assert!(err.to_string().contains("Permission denied"));
}
