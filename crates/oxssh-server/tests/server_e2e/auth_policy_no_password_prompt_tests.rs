use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn probe_connect_params(
    port: u16,
    user: &str,
    mode: TransportMode,
    pw_calls: Arc<AtomicUsize>,
    kbd_calls: Arc<AtomicUsize>,
    seen_host: Arc<tokio::sync::watch::Sender<String>>,
    pw_reply: Option<&str>,
) -> ConnectParams {
    let mut auth = UnifiedAuthConfig::new(user);
    auth.try_agent = false;
    auth.identities_only = true;
    auth.password_auth = true;
    auth.kbd_interactive_auth = true;
    let reply = pw_reply.map(str::to_owned);
    auth.password_provider = Some(Arc::new(move |_u, host| {
        pw_calls.fetch_add(1, Ordering::SeqCst);
        seen_host.send_replace(host);
        let r = reply.clone();
        Box::pin(async move { r.map(zeroize::Zeroizing::new) })
    }));
    auth.kbd_interactive_handler = Some(Arc::new(move |_| {
        kbd_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { None })
    }));
    let mut p = ConnectParams::new("fixture.example", port, auth);
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = mode;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(5);
    p
}

#[tokio::test]
async fn disabled_password_and_kbd_never_prompt_across_all_transports() {
    let tmp = TempDirGuard::new("oxsshd-no-pw-prompt");
    let host_key = HostKeyPair::generate_ed25519("no-pw-host").unwrap();
    let user_key = gen_ed25519_key();

    let mut cfg = base_test_server_config();
    cfg.password_authentication = false;
    cfg.kbd_interactive_authentication = false;
    cfg.pubkey_authentication = true;
    let server = RunningServer::start(make_server_options(cfg, host_key, tmp.path(), &[&user_key]))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();

    for mode in [
        TransportMode::Quic,
        TransportMode::QuicOverUdpMux,
        TransportMode::Ssh2Tcp,
        TransportMode::Auto,
    ] {
        let pw_calls = Arc::new(AtomicUsize::new(0));
        let kbd_calls = Arc::new(AtomicUsize::new(0));
        let (host_tx, _host_rx) = watch::channel(String::new());
        let params = probe_connect_params(
            port,
            "alice",
            mode,
            Arc::clone(&pw_calls),
            Arc::clone(&kbd_calls),
            Arc::new(host_tx),
            Some("never-sent"),
        );
        let err = HandshakeRacer::connect(params)
            .await
            .expect_err("must fail without authorized key");
        assert_eq!(
            pw_calls.load(Ordering::SeqCst),
            0,
            "password_provider must NEVER be called when PasswordAuthentication=no ({mode:?}): {err}"
        );
        assert_eq!(
            kbd_calls.load(Ordering::SeqCst),
            0,
            "kbd_interactive_handler must NEVER be called when KbdInteractiveAuthentication=no ({mode:?}): {err}"
        );
        assert!(
            err.to_string().contains("Permission denied (publickey)"),
            "expected OpenSSH-style Permission denied (publickey) for {mode:?}, got: {err}"
        );
    }

    server.shutdown().await;
}

#[tokio::test]
async fn match_block_root_policy_live_reload_and_mfa_respect_server_methods() {
    let tmp = TempDirGuard::new("oxsshd-policy-methods");
    let host_key = HostKeyPair::generate_ed25519("policy-methods-host").unwrap();
    let user_key = gen_ed25519_key();

    let mut cfg = base_test_server_config();
    cfg.password_authentication = true;
    cfg.kbd_interactive_authentication = false;
    cfg.permit_root_login = oxssh_config::PermitRootLogin::ProhibitPassword;
    cfg.match_blocks.push(ServerMatchBlock {
        user: Some(vec!["nopw".into()]),
        password_authentication: Some(false),
        ..ServerMatchBlock::default()
    });

    let mut opts = make_server_options(cfg.clone(), host_key, tmp.path(), &[&user_key]);
    opts.auth_overrides.password_verifier = Some(Arc::new(|user, pw, _ip| {
        Box::pin(async move {
            if user == "pwuser" && *pw == "correct-pw" {
                Ok(Some(oxssh_ssh2::default_authorized_permissions()))
            } else {
                Ok(None)
            }
        })
    }));
    let server = RunningServer::start(opts).await.expect("start server");
    let port = server.local_addr().port();

    // 1. Match User nopw + PermitRootLogin prohibit-password: NEVER prompt for password!
    for user in ["nopw", "root"] {
        for mode in [TransportMode::Quic, TransportMode::Ssh2Tcp, TransportMode::Auto] {
            let pw_calls = Arc::new(AtomicUsize::new(0));
            let kbd_calls = Arc::new(AtomicUsize::new(0));
            let (host_tx, _rx) = watch::channel(String::new());
            let params = probe_connect_params(
                port,
                user,
                mode,
                Arc::clone(&pw_calls),
                Arc::clone(&kbd_calls),
                Arc::new(host_tx),
                Some("correct-pw"),
            );
            assert!(HandshakeRacer::connect(params).await.is_err());
            assert_eq!(
                pw_calls.load(Ordering::SeqCst),
                0,
                "user {user} must not be prompted over {mode:?}"
            );
        }
    }

    // 2. pwuser IS permitted password auth: receives real hostname and succeeds on both QUIC & SSH2!
    for mode in [TransportMode::Quic, TransportMode::Ssh2Tcp] {
        let pw_calls = Arc::new(AtomicUsize::new(0));
        let kbd_calls = Arc::new(AtomicUsize::new(0));
        let (host_tx, host_rx) = watch::channel(String::new());
        let params = probe_connect_params(
            port,
            "pwuser",
            mode,
            Arc::clone(&pw_calls),
            Arc::clone(&kbd_calls),
            Arc::new(host_tx),
            Some("correct-pw"),
        );
        let conn = HandshakeRacer::connect(params)
            .await
            .expect("pwuser password login must succeed");
        assert_eq!(pw_calls.load(Ordering::SeqCst), 1);
        assert_eq!(host_rx.borrow().as_str(), "fixture.example");
        match conn {
            oxssh_transport::RacedConnection::OxQuic(c) => c.close(),
            oxssh_transport::RacedConnection::Ssh2(c) => {
                let _ = c.disconnect().await;
            }
            oxssh_transport::RacedConnection::Ssh3(c) => c.close(),
        }
    }

    // 3. Live config reload disables password auth -> pwuser is immediately NOT prompted!
    let mut reloaded = cfg.clone();
    reloaded.password_authentication = false;
    server.reload_config(reloaded).expect("reload_config");
    for mode in [TransportMode::Quic, TransportMode::Ssh2Tcp] {
        let pw_calls = Arc::new(AtomicUsize::new(0));
        let kbd_calls = Arc::new(AtomicUsize::new(0));
        let (host_tx, _rx) = watch::channel(String::new());
        let params = probe_connect_params(
            port,
            "pwuser",
            mode,
            Arc::clone(&pw_calls),
            Arc::clone(&kbd_calls),
            Arc::new(host_tx),
            Some("correct-pw"),
        );
        assert!(HandshakeRacer::connect(params).await.is_err());
        assert_eq!(
            pw_calls.load(Ordering::SeqCst),
            0,
            "reloaded PasswordAuthentication=no must stop prompting over {mode:?}"
        );
    }

    // 4. Multi-factor AuthenticationMethods publickey,password -> QUIC yields without prompting,
    //    Auto falls through to SSH2 MFA and succeeds!
    let mut mfa = cfg;
    mfa.match_blocks.clear();
    mfa.password_authentication = true;
    mfa.authentication_methods = vec!["publickey,password".into()];
    server.reload_config(mfa).expect("reload MFA");

    let pw_calls = Arc::new(AtomicUsize::new(0));
    let kbd_calls = Arc::new(AtomicUsize::new(0));
    let (host_tx, _rx) = watch::channel(String::new());
    let quic_mfa = probe_connect_params(
        port,
        "pwuser",
        TransportMode::Quic,
        Arc::clone(&pw_calls),
        Arc::clone(&kbd_calls),
        Arc::new(host_tx),
        Some("correct-pw"),
    );
    assert!(HandshakeRacer::connect(quic_mfa).await.is_err());
    assert_eq!(
        pw_calls.load(Ordering::SeqCst),
        0,
        "oxssh/1 must not prompt when AuthenticationMethods requires multi-factor chain"
    );

    let pw_calls = Arc::new(AtomicUsize::new(0));
    let kbd_calls = Arc::new(AtomicUsize::new(0));
    let (host_tx, host_rx) = watch::channel(String::new());
    let mut auto_mfa = probe_connect_params(
        port,
        "pwuser",
        TransportMode::Auto,
        Arc::clone(&pw_calls),
        Arc::clone(&kbd_calls),
        Arc::new(host_tx),
        Some("correct-pw"),
    );
    auto_mfa
        .auth
        .in_memory_keys
        .push(oxssh_ssh2::InMemoryIdentity::key(user_key));
    let mfa_conn = HandshakeRacer::connect(auto_mfa)
        .await
        .expect("Auto MFA must complete via SSH2")
        .into_ssh2()
        .expect("MFA must use SSH2");
    assert_eq!(pw_calls.load(Ordering::SeqCst), 1);
    assert_eq!(host_rx.borrow().as_str(), "fixture.example");
    let _ = mfa_conn.disconnect().await;

    server.shutdown().await;
}
