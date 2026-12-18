use super::*;

#[tokio::test]
async fn pq_kex_ed25519_auth_exec_shell_pty_env_and_sftp() {
    let host_pair = HostKeyPair::generate_ed25519("host").unwrap();
    let user_key = gen_ed25519();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));

    let (addr, shutdown_tx, mut ev_rx) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(ak), true).await;

    let mut client_cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    client_cfg.host_key_policy = HostKeyPolicy::Yes;
    client_cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());
    client_cfg.require_post_quantum = true;

    let auth = Ssh2AuthConfig::with_private_key("alice", user_key);
    let (client, summary) = Ssh2Client::connect_tcp_and_authenticate(addr, client_cfg, &auth)
        .await
        .expect("PQ SSH2 connect & auth");

    assert_eq!(summary.username, "alice");
    let info = client.connection_info().expect("handshake info");
    assert_eq!(info.negotiated.kex, "mlkem768x25519-sha256");
    assert!(info.negotiated.is_post_quantum);
    assert!(info.negotiated.strict_kex);
    assert_eq!(
        info.negotiated.client_to_server_cipher,
        "chacha20-poly1305@openssh.com"
    );
    assert!(info.has_agent_session_binding);

    // 1. Exec capture (stdout + exit 0)
    let out = client.exec_capture("echo post-quantum").await.unwrap();
    assert_eq!(out.stdout, b"post-quantum\n");
    assert!(out.stderr.is_empty());
    assert_eq!(out.exit_status, Some(0));

    // 2. Exec capture with stderr + non-zero exit
    let fail_out = client.exec_capture("fail-with-stderr").await.unwrap();
    assert_eq!(fail_out.stdout, b"partial\n");
    assert_eq!(fail_out.stderr, b"boom\n");
    assert_eq!(fail_out.exit_status, Some(42));

    // 3. Session with PTY + env + window_change + signal + shell streaming
    let mut sess = client.open_session().await.unwrap();
    sess.set_env("OX_TEST", "magic42", true).await.unwrap();
    sess.request_pty(
        "xterm-256color",
        WindowSize {
            cols: 120,
            rows: 40,
            pixel_width: 0,
            pixel_height: 0,
        },
        &[],
        true,
    )
    .await
    .unwrap();
    sess.window_change(WindowSize {
        cols: 160,
        rows: 50,
        pixel_width: 0,
        pixel_height: 0,
    })
    .await
    .unwrap();
    sess.request_shell(true).await.unwrap();
    sess.write_stdin(Bytes::from_static(b"ping\n"))
        .await
        .unwrap();

    let mut shell_out = Vec::new();
    let mut shell_exit = None;
    while let Some(ev) = sess.next_event().await {
        match ev {
            SessionChannelEvent::Stdout(b) => shell_out.extend_from_slice(&b),
            SessionChannelEvent::ExitStatus(code) => shell_exit = Some(code),
            SessionChannelEvent::Closed => break,
            _ => {}
        }
    }
    assert_eq!(shell_out, b"shell:ping\n");
    assert_eq!(shell_exit, Some(0));

    // 4. SFTP subsystem over the same authenticated SSH2 connection
    let sftp = client.open_sftp().await.expect("open SFTP");
    let canonical = sftp.canonicalize(".").await.expect("sftp realpath");
    assert_eq!(canonical, "/virtual");
    let mut file = sftp.open("/virtual/demo.txt").await.expect("sftp open");
    let mut contents = String::new();
    file.read_to_string(&mut contents).await.expect("sftp read");
    assert_eq!(contents, "hello from oxssh sftp!");
    sftp.close().await.unwrap();

    // Verify backend observed PTY, winch, and env events.
    let mut seen = Vec::new();
    let rx = ev_rx.as_mut().unwrap();
    while let Ok(ev) = rx.try_recv() {
        seen.push(ev);
    }
    assert!(seen.iter().any(|s| s == "pty:xterm-256color:120x40"));
    assert!(seen.iter().any(|s| s == "winch:160x50"));
    assert!(seen.iter().any(|s| s == "env:OX_TEST=magic42"));

    client.disconnect().await.unwrap();
    let _ = shutdown_tx.send(true);
}
