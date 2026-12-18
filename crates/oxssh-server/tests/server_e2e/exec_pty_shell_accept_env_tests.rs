use super::*;

// ============================================================================
// Test 3: `exec`, PTY Shell + Resize, `AcceptEnv`, `ForceCommand`, `Banner`
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test3_exec_pty_shell_accept_env_force_command_and_banner() {
    let tmp = TempDirGuard::new("oxsshd-shell-pty");
    let host_key = HostKeyPair::generate_ed25519("pty-test-host").unwrap();
    let user_key = gen_ed25519_key();

    let banner_path = tmp.path().join("banner.txt");
    std::fs::write(&banner_path, "Welcome to OxSSH Test Server\n").unwrap();

    let mut cfg = base_test_server_config();
    cfg.banner = Some(banner_path);
    cfg.accept_env = vec!["OX_ALLOW_*".into()];
    cfg.set_env
        .insert("OX_SERVER_SET".into(), "server42".into());
    cfg.match_blocks.push(ServerMatchBlock {
        user: Some(vec!["forced".into()]),
        force_command: Some("printf 'FORCED:%s' \"$SSH_ORIGINAL_COMMAND\"".into()),
        ..ServerMatchBlock::default()
    });

    let server = RunningServer::start(make_server_options(cfg, host_key, tmp.path(), &[&user_key]))
        .await
        .expect("start server");
    let port = server.local_addr().port();

    // 3a. Banner + AcceptEnv allowlist + SetEnv
    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("connect")
    .into_ox_quic()
    .unwrap();
    assert_eq!(
        client.server_banner(),
        Some("Welcome to OxSSH Test Server\n")
    );

    let (_sid, _sec, mut sess) = client.open_session(None, false).await.unwrap();
    sess.set_env("OX_ALLOW_FOO", "permitted").await.unwrap();
    sess.set_env("OX_BLOCKED_BAR", "must_not_pass")
        .await
        .unwrap();
    sess.request_exec("printf '%s|%s|%s' \"$OX_ALLOW_FOO\" \"$OX_BLOCKED_BAR\" \"$OX_SERVER_SET\"")
        .await
        .unwrap();
    sess.finish().unwrap();

    let mut env_out = Vec::new();
    let mut env_code = -1;
    while let Some(msg) = timeout(Duration::from_secs(5), sess.recv_message())
        .await
        .unwrap()
        .unwrap()
    {
        match msg {
            OxMessage::SessionData { payload, .. } => env_out.extend_from_slice(&payload),
            OxMessage::ExitStatus { code } => {
                env_code = code;
                break;
            }
            _ => {}
        }
    }
    assert_eq!(env_code, 0);
    assert_eq!(String::from_utf8_lossy(&env_out), "permitted||server42");

    // 3b. Interactive PTY shell + window resize + exit
    let (_sid, _sec, mut pty_sess) = client.open_session(None, false).await.unwrap();
    pty_sess.set_env("HISTFILE", "/dev/null").await.unwrap();
    pty_sess.set_env("HISTFILESIZE", "0").await.unwrap();
    pty_sess.set_env("SAVEHIST", "0").await.unwrap();
    pty_sess
        .request_pty(
            "xterm-256color",
            WindowSize {
                cols: 90,
                rows: 30,
                pixel_width: 0,
                pixel_height: 0,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    pty_sess.request_shell().await.unwrap();
    pty_sess
        .window_change(WindowSize {
            cols: 120,
            rows: 40,
            pixel_width: 0,
            pixel_height: 0,
        })
        .await
        .unwrap();
    pty_sess
        .send_input(
            1,
            b" unset HISTFILE; echo PTY_HELLO:$TERM; exit 7\n".to_vec(),
        )
        .await
        .unwrap();

    let mut pty_out = Vec::new();
    let mut pty_exit = -1;
    timeout(Duration::from_secs(10), async {
        while let Some(msg) = pty_sess.recv_message().await.unwrap() {
            match msg {
                OxMessage::SessionData { payload, .. } => pty_out.extend_from_slice(&payload),
                OxMessage::ExitStatus { code } => {
                    pty_exit = code;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("PTY shell timeout");

    let pty_text = String::from_utf8_lossy(&pty_out);
    assert!(
        pty_text.contains("PTY_HELLO:xterm-256color"),
        "unexpected PTY output: {pty_text:?}"
    );
    assert_eq!(pty_exit, 7);
    client.close();

    // 3c. ForceCommand sets SSH_ORIGINAL_COMMAND
    let forced_client = HandshakeRacer::connect(make_connect_params(
        port,
        "forced",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .expect("connect forced user")
    .into_ox_quic()
    .unwrap();
    let (f_out, _, f_code) = ox_exec_collect(&forced_client, "original-arg-123").await;
    assert_eq!(f_code, 0);
    assert_eq!(String::from_utf8_lossy(&f_out), "FORCED:original-arg-123");
    forced_client.close();

    server.shutdown().await;
}
