use super::*;

#[tokio::test]
async fn e2e_injected_system_notices_delivered_to_ox_quic_and_ssh2_clients() {
    let tmp = TempDirGuard::new("oxsshd-notices-e2e");
    let host_key = HostKeyPair::generate_ed25519("test").expect("host key");
    let user_key = gen_ed25519_key();

    let opts = make_server_options(
        base_server_config(),
        host_key,
        tmp.path(),
        &[&user_key],
        SystemNoticeMonitorConfig::disabled(),
    );
    let server = RunningServer::start(opts).await.expect("start server");
    let port = server.local_addr().port();

    // 1. Connect two `oxssh/1` QUIC clients.
    let RacedConnection::OxQuic(client_a) = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("connect oxssh client A") else {
        panic!("expected OxQuic client A");
    };
    let RacedConnection::OxQuic(client_b) = HandshakeRacer::connect(make_connect_params(
        port,
        "bob",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("connect oxssh client B") else {
        panic!("expected OxQuic client B");
    };

    let mut rx_a = client_a.system_notice_rx();
    let mut rx_b = client_b.system_notice_rx();

    // 2. Connect a standard TCP `SSH-2.0` client with an active session channel.
    let RacedConnection::Ssh2(ssh2_client) = HandshakeRacer::connect(make_connect_params(
        port,
        "carol",
        user_key.clone(),
        TransportMode::Ssh2Tcp,
    ))
    .await
    .expect("connect SSH-2.0 client") else {
        panic!("expected Ssh2 client");
    };
    let ssh2_chan = ssh2_client.open_session().await.expect("open ssh2 session");
    ssh2_chan
        .exec("echo READY; sleep 10", true)
        .await
        .expect("exec ssh2");
    let (mut ssh2_reader, _ssh2_writer) = ssh2_chan.split();

    // Wait until the SSHv2 channel is fully active and printing READY.
    timeout(Duration::from_secs(5), async {
        let mut seen = Vec::new();
        while let Some(ev) = ssh2_reader.next_event().await {
            if let SessionChannelEvent::Stdout(data) = ev {
                seen.extend_from_slice(&data);
                if String::from_utf8_lossy(&seen).contains("READY") {
                    break;
                }
            }
        }
    })
    .await
    .expect("ssh2 channel READY timeout");

    // 3. Inject Shutdown, Sleep, Hibernate, Resume, and Wall notices deterministically!
    let expected = vec![
        SystemNoticeEvent {
            kind: SystemNoticeKind::Shutdown,
            message: "The system is going down for shutdown/reboot NOW!".into(),
            scheduled_unix_secs: Some(1_800_000_000),
        },
        SystemNoticeEvent::new(
            SystemNoticeKind::Sleep,
            "The system is going to sleep / hibernate NOW!",
        ),
        SystemNoticeEvent::new(SystemNoticeKind::Hibernate, "System entering hibernation"),
        SystemNoticeEvent::new(
            SystemNoticeKind::Resume,
            "The system has resumed from sleep / hibernate.",
        ),
        SystemNoticeEvent::new(SystemNoticeKind::Wall, "Operator maintenance broadcast"),
    ];

    for notice in &expected {
        let count = server
            .broadcast_system_notice_event(notice.clone())
            .await
            .expect("broadcast_system_notice_event");
        assert!(
            count >= 3,
            "expected delivery to 2 oxssh/1 clients + 1 SSH-2.0 client, got {count}"
        );
    }

    // 4. Verify BOTH `oxssh/1` clients received all 5 notices in exact order.
    for want in &expected {
        let got_a = timeout(Duration::from_secs(5), rx_a.recv())
            .await
            .expect("client A notice timeout")
            .expect("client A notice recv");
        assert_eq!(&got_a, want);

        let got_b = timeout(Duration::from_secs(5), rx_b.recv())
            .await
            .expect("client B notice timeout")
            .expect("client B notice recv");
        assert_eq!(&got_b, want);
    }

    // 5. Verify the `SSH-2.0` client ALSO received all 5 broadcast banners on stderr!
    let mut ssh2_stderr = String::new();
    timeout(Duration::from_secs(5), async {
        while let Some(ev) = ssh2_reader.next_event().await {
            if let SessionChannelEvent::Stderr(data) = ev {
                ssh2_stderr.push_str(&String::from_utf8_lossy(&data));
                if expected.iter().all(|n| ssh2_stderr.contains(&n.message)) {
                    break;
                }
            }
        }
    })
    .await
    .expect("ssh2 stderr broadcast timeout");

    for want in &expected {
        assert!(
            ssh2_stderr.contains(&format!("({})", want.kind)),
            "SSHv2 stderr missing kind ({}): {ssh2_stderr:?}",
            want.kind
        );
        assert!(
            ssh2_stderr.contains(&want.message),
            "SSHv2 stderr missing message {:?}: {ssh2_stderr:?}",
            want.message
        );
    }

    client_a.close();
    client_b.close();
    let _ = ssh2_client.disconnect().await;
    server.shutdown().await;
}
