use super::*;

#[tokio::test]
async fn binary_trusts_oxssh_config_known_hosts_and_respects_dev_null_override() {
    use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, append_known_host};
    use oxssh_ssh2::{
        SessionRequestReply, Ssh2Server, Ssh2ServerAuth, Ssh2ServerConfig, Ssh2ServerEvent,
    };

    let mut rand_id = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rand_id);
    let dir = std::env::temp_dir().join(format!("oxssh-bin-kh-{}", hex::encode(rand_id)));
    let config_dir = dir.join("oxssh-config");
    let empty_home = dir.join("home");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(&empty_home).unwrap();

    let host_pair = HostKeyPair::generate_ed25519("bin-kh-host").unwrap();
    let user_key_path = dir.join("id_ed25519");
    let user_pair = HostKeyPair::load_or_generate(&user_key_path).unwrap();

    let ak =
        AuthorizedKeysVerifier::parse(&format!("{}\n", user_pair.openssh_public_key().unwrap()));
    let server_cfg =
        Ssh2ServerConfig::from_host_key_pair(&host_pair, Ssh2ServerAuth::authorized_keys(ak));
    let (server, mut backend) = Ssh2Server::new(server_cfg).unwrap();

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Some(ev) = backend.next_event().await {
            match ev {
                Ssh2ServerEvent::SessionOpened { reply, .. } => {
                    let _ = reply.send(Ok(()));
                }
                Ssh2ServerEvent::ExecRequest {
                    channel_id,
                    command,
                    session_handle,
                    reply,
                    ..
                } => {
                    let _ = reply.send(SessionRequestReply::AcceptEvents);
                    let cmd = String::from_utf8_lossy(&command).into_owned();
                    tokio::spawn(async move {
                        let out = format!("ok:{cmd}\n").into_bytes();
                        let _ = session_handle.data(channel_id, out).await;
                        let _ = session_handle.eof(channel_id).await;
                        let _ = session_handle.exit_status_request(channel_id, 0).await;
                        let _ = session_handle.close(channel_id).await;
                    });
                }
                _ => {}
            }
        }
    });

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, shutdown_rx).await;
    });

    // Pin host key ONLY in `$OXSSH_CONFIG_DIR/known_hosts` (NOT in `~/.ssh/known_hosts`).
    let oxssh_kh = config_dir.join("known_hosts");
    append_known_host(
        &oxssh_kh,
        "127.0.0.1",
        addr.port(),
        host_pair.public_key(),
        false,
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_oxssh");

    // 1. StrictHostKeyChecking=yes MUST trust host key from `$OXSSH_CONFIG_DIR/known_hosts`!
    let ok_out = tokio::process::Command::new(bin)
        .env("OXSSH_CONFIG_DIR", &config_dir)
        .env("HOME", &empty_home)
        .args([
            "-F",
            "none",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentityAgent=none",
            "--transport",
            "ssh2",
            "-i",
        ])
        .arg(&user_key_path)
        .args([
            "-p",
            &addr.port().to_string(),
            "alice@127.0.0.1",
            "hello-kh",
        ])
        .output()
        .await
        .expect("run oxssh with OXSSH_CONFIG_DIR/known_hosts");

    assert!(
        ok_out.status.success(),
        "oxssh should trust host key pinned in OXSSH_CONFIG_DIR/known_hosts (stderr={})",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&ok_out.stdout).trim(),
        "ok:hello-kh"
    );

    // 2. Explicit `-o UserKnownHostsFile=/dev/null` MUST NOT load `$OXSSH_CONFIG_DIR/known_hosts`,
    //    so StrictHostKeyChecking=yes rejects the unknown host key!
    let fail_out = tokio::process::Command::new(bin)
        .env("OXSSH_CONFIG_DIR", &config_dir)
        .env("HOME", &empty_home)
        .args([
            "-F",
            "none",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "GlobalKnownHostsFile=/dev/null",
            "-o",
            "IdentityAgent=none",
            "--transport",
            "ssh2",
            "-i",
        ])
        .arg(&user_key_path)
        .args([
            "-p",
            &addr.port().to_string(),
            "alice@127.0.0.1",
            "hello-kh",
        ])
        .output()
        .await
        .expect("run oxssh with UserKnownHostsFile=/dev/null");

    assert!(
        !fail_out.status.success(),
        "oxssh with UserKnownHostsFile=/dev/null must reject unknown host key under StrictHostKeyChecking=yes"
    );

    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// 8. Opt-In Interactive Enhancements, Multipath Flags & `shell-init` Tests
// ============================================================================

#[test]
fn default_cli_and_config_keep_interactive_enhancements_strictly_off() {
    let args = CliArgs::parse_from(["plain.example.com"]).expect("parse plain host");
    assert_eq!(args.screen_diff, None);
    assert_eq!(args.predictive_echo, None);
    assert_eq!(args.shell_assist, None);
    assert_eq!(args.nested_terminal_passthrough, None);
    assert_eq!(args.multipath, None);
    assert!(args.alt_hostnames.is_empty());

    let resolved = args
        .resolve_config_with_loader(ClientConfigLoader::empty())
        .expect("resolve defaults");
    assert_eq!(resolved.screen_diff, ScreenDiffMode::No);
    assert_eq!(resolved.predictive_echo, PredictiveEchoConfigMode::No);
    assert!(!resolved.shell_assist);
    assert!(!resolved.nested_terminal_passthrough);
    assert_eq!(resolved.multipath, MultipathMode::Auto);

    let params = oxssh_transport::ConnectParams::from_resolved(&resolved).expect("connect params");
    // Client always advertises support for ScreenDiff and ShellAssist so `Capabilities::intersect`
    // reflects exact server policy (activation still requires explicit control frames).
    assert!(params.capabilities.screen_diff);
    assert!(params.capabilities.shell_assist);
    assert!(!params.capabilities.nested_passthrough);
    assert!(params.capabilities.multipath);

    let rendered = format_ssh_G(&resolved);
    assert!(rendered.contains("screendiff no\n"));
    assert!(rendered.contains("predictiveecho no\n"));
    assert!(rendered.contains("shellassist no\n"));
    assert!(rendered.contains("nestedterminalpassthrough no\n"));
    assert!(rendered.contains("multipath auto\n"));
}
