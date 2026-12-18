use super::*;

#[tokio::test]
async fn e2e_scheduled_shutdown_cancel_and_nologin_enforcement() {
    let tmp = TempDirGuard::new("oxsshd-nologin-e2e");
    let host_key = HostKeyPair::generate_ed25519("test").expect("host key");
    let user_key = gen_ed25519_key();

    let sched_path = tmp.path().join("scheduled");
    let nologin_path = tmp.path().join("nologin");

    let mut notice_cfg = SystemNoticeMonitorConfig::disabled();
    notice_cfg.scheduled_shutdown_path = Some(sched_path.clone());
    notice_cfg.nologin_paths = vec![nologin_path.clone()];
    notice_cfg.poll_interval = Duration::from_millis(50);

    let opts = make_server_options(
        base_server_config(),
        host_key,
        tmp.path(),
        &[&user_key],
        notice_cfg,
    );
    let server = RunningServer::start(opts).await.expect("start server");
    let port = server.local_addr().port();

    // Connect an `oxssh/1` client before shutdown/nologin files appear.
    let RacedConnection::OxQuic(alice) = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("connect alice") else {
        panic!("expected OxQuic");
    };
    let mut rx = alice.system_notice_rx();

    // 1. Write scheduled reboot file -> client receives Reboot notice!
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let deadline = now_secs + 600;
    std::fs::write(
        &sched_path,
        format!(
            "USEC={}000000\nMODE=reboot\nWALL_MESSAGE=E2E scheduled reboot\n",
            deadline
        ),
    )
    .unwrap();

    let ev1 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("scheduled reboot timeout")
        .expect("scheduled reboot recv");
    assert_eq!(ev1.kind, SystemNoticeKind::Reboot);
    assert_eq!(ev1.scheduled_unix_secs, Some(deadline));
    assert!(ev1.message.contains("E2E scheduled reboot"));

    // 2. Remove scheduled file before deadline -> cancellation broadcast!
    std::fs::remove_file(&sched_path).unwrap();
    let ev2 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("cancel timeout")
        .expect("cancel recv");
    assert_eq!(ev2.kind, SystemNoticeKind::General);
    assert_eq!(ev2.message, CANCELLED_SHUTDOWN_MESSAGE);

    // 3. Create nologin file -> connected client receives NoLogin notice!
    std::fs::write(&nologin_path, "System locked for urgent upgrade\n").unwrap();
    let ev3 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("nologin notice timeout")
        .expect("nologin notice recv");
    assert_eq!(ev3.kind, SystemNoticeKind::NoLogin);
    assert_eq!(ev3.message, "System locked for urgent upgrade");

    // 4. New non-root `oxssh/1` login MUST be rejected with the nologin message!
    let err = HandshakeRacer::connect(make_connect_params(
        port,
        "bob",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect_err("non-root oxssh/1 login must be rejected while nologin exists");
    assert!(
        matches!(err, OxError::AuthFailed(_)),
        "expected AuthFailed, got {err:?}"
    );
    assert!(
        err.to_string().contains("System locked for urgent upgrade"),
        "expected nologin message in error, got: {err}"
    );

    // 5. New non-root `SSH-2.0` login MUST see the nologin banner AND fail authentication!
    let mut ssh2_cfg = Ssh2ClientConfig::new("127.0.0.1", port);
    ssh2_cfg.host_key_policy = HostKeyPolicy::AcceptNew;
    let ssh2_bob = Ssh2Client::connect_tcp(("127.0.0.1", port), ssh2_cfg)
        .await
        .expect("tcp connect ssh2");
    let auth_res = ssh2_bob
        .authenticate(&Ssh2AuthConfig::with_private_key("bob", user_key.clone()))
        .await;
    assert!(
        auth_res.is_err(),
        "non-root SSH-2.0 login must be denied while nologin exists"
    );
    let banner = ssh2_bob.auth_banner().unwrap_or_default();
    assert!(
        banner.contains("System locked for urgent upgrade"),
        "expected SSH-2.0 auth banner to contain nologin message, got: {banner:?}"
    );
    let _ = ssh2_bob.disconnect().await;

    // 6. Root login MUST still succeed while nologin is active (OpenSSH `sshd` parity)!
    let RacedConnection::OxQuic(root_client) = HandshakeRacer::connect(make_connect_params(
        port,
        "root",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("root login must succeed while nologin is active") else {
        panic!("expected OxQuic root client");
    };
    root_client.close();

    // 7. Removing nologin restores non-root logins immediately.
    std::fs::remove_file(&nologin_path).unwrap();
    let RacedConnection::OxQuic(bob_ok) = HandshakeRacer::connect(make_connect_params(
        port,
        "bob",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .expect("bob login should succeed after nologin removal") else {
        panic!("expected OxQuic bob client");
    };
    bob_ok.close();

    alice.close();
    server.shutdown().await;
}
