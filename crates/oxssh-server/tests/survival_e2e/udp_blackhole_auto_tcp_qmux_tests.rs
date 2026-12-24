use super::*;

// ============================================================================
// Test 2: UDP Blackhole -> TCP `QMUX` Auto Upgrade + Mid-Session Failover + UDP Upgrade
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test2_udp_blackhole_auto_tcp_qmux_and_mid_session_failover() {
    let tmp = TempDirGuard::new("oxsshd-udp-blackhole");
    let host_key = HostKeyPair::generate_ed25519("blackhole-host").unwrap();
    let user_key = gen_ed25519_key();

    let server = RunningServer::start(make_server_options(
        base_test_server_config(0),
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start oxsshd");
    let proxy = UdpBlackholeProxy::start(server.local_addr(), true).await;

    // ------------------------------------------------------------------------
    // Part A: Initial `TransportMode::Auto` connect when UDP is dropped MUST
    // upgrade to native `oxssh/1` over TCP `QMUX` (NOT plain SSHv2!).
    // ------------------------------------------------------------------------
    let qmux_auto_params =
        make_connect_params(proxy.port(), "alice", user_key.clone(), TransportMode::Auto);
    let raced_a = HandshakeRacer::connect(qmux_auto_params)
        .await
        .expect("Auto connect with UDP blackholed must succeed via TCP QMUX");
    let client_a = match raced_a {
        RacedConnection::OxQuic(c) => c,
        other => panic!(
            "expected native OxQuic over TCP QMUX when UDP is dropped, got {:?}",
            std::mem::discriminant(&other)
        ),
    };
    assert!(
        client_a.is_tcp_qmux(),
        "Auto connect over UDP-blocked path must report is_tcp_qmux() == true"
    );

    let (_sid_a, _sec_a, mut sess_a) = client_a
        .open_session(None, false)
        .await
        .expect("open exec over Auto TCP QMUX");
    sess_a
        .request_exec("printf 'QMUX_AUTO_OK\\n'")
        .await
        .expect("exec");
    sess_a.finish().expect("finish");
    let mut off_a = 0u64;
    let out_a = read_until_marker(&mut sess_a, &mut off_a, "QMUX_AUTO_OK").await;
    assert!(out_a.contains("QMUX_AUTO_OK"));
    drop(sess_a);
    client_a.close();
    assert!(
        proxy.qmux_tcp_accepts() >= 1,
        "Auto connect over UDP-blocked path must dial TCP QMUX through the proxy"
    );
    drop(proxy);

    // ------------------------------------------------------------------------
    // Part B: UDP open -> Direct UDP wins with ZERO TCP `QMUX` sockets in `Auto` mode ->
    // mid-session UDP blackhole -> on-demand TCP `QMUX` failover -> UDP recovery!
    // ------------------------------------------------------------------------
    let proxy = UdpBlackholeProxy::start(server.local_addr(), false).await;

    let params_b =
        make_connect_params(proxy.port(), "alice", user_key.clone(), TransportMode::Auto);
    let udp_client = HandshakeRacer::connect(params_b.clone())
        .await
        .expect("Auto connect with UDP open")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(
        !udp_client.is_tcp_qmux(),
        "Direct UDP must win when UDP is open"
    );

    // Start a persistent PTY shell and establish shell state.
    let (session_id, resume_secret, mut sess_udp) = udp_client
        .open_session(Some("failover-shell".into()), true)
        .await
        .expect("open persistent shell");
    let _ = sess_udp.set_env("HISTFILE", "/dev/null").await;
    let _ = sess_udp.set_env("HISTFILESIZE", "0").await;
    let _ = sess_udp.set_env("SAVEHIST", "0").await;
    sess_udp
        .request_pty("xterm-256color", WindowSize::default(), Vec::new())
        .await
        .expect("request_pty");
    sess_udp.request_shell().await.expect("request_shell");

    let mut last_offset = 0u64;
    let mut seq = 1u64;
    sess_udp
        .send_input(
            seq,
            b"export HISTFILE=/dev/null FAILOVER=OK_99; printf 'BEFORE_DROP_%s\\n' \"$FAILOVER\"\n"
                .to_vec(),
        )
        .await
        .expect("send export");
    seq += 1;
    let _ = read_until_marker(&mut sess_udp, &mut last_offset, "BEFORE_DROP_OK_99").await;

    // Under `TcpCompanionMode::Auto`, healthy Direct UDP must open ZERO TCP `QMUX` connections.
    assert!(
        !udp_client.has_tcp_companion(),
        "Auto mode must not bond a TCP QMUX companion while UDP is healthy"
    );
    assert_eq!(
        proxy.qmux_tcp_accepts(),
        0,
        "Auto mode must open zero TCP QMUX sockets while UDP is healthy"
    );

    // FLIP THE UDP BLACKHOLE SWITCH MID-SESSION!
    let mut comp_rx = udp_client.tcp_companion_rx();
    proxy.set_drop_udp(true);

    // Confirm Direct UDP path stalls immediately (ping times out).
    assert!(
        timeout(Duration::from_millis(800), udp_client.ping())
            .await
            .is_err(),
        "Direct UDP ping must stall when UDP is blackholed"
    );

    // Under `TcpCompanionMode::Auto`, ~2s UDP stall must open TCP `QMUX` on demand!
    timeout(Duration::from_secs(6), async {
        while !*comp_rx.borrow() {
            comp_rx.changed().await.expect("tcp_companion_rx");
        }
    })
    .await
    .expect("Auto mode must open TCP QMUX companion on demand after ~2s UDP blackhole");
    assert!(udp_client.has_tcp_companion());
    assert!(
        proxy.qmux_tcp_accepts() >= 1,
        "on-demand TCP QMUX failover must dial TCP QMUX through the proxy"
    );

    // Fail over seamlessly to TCP `QMUX` using 1-RTT `SessionResume` auth (zero key prompts!).
    let mut failover_auth = UnifiedAuthConfig::new("alice");
    failover_auth.pubkey_auth = false;
    failover_auth.password_auth = false;
    failover_auth.kbd_interactive_auth = false;
    failover_auth.session_resume = Some((session_id, resume_secret.clone()));

    let mut qmux_params = ConnectParams::new("localhost", proxy.port(), failover_auth.clone());
    qmux_params.connect_host = Some("127.0.0.1".to_owned());
    qmux_params.transport_mode = TransportMode::QuicOverUdpMux;
    qmux_params.udpmux_links = 4;
    qmux_params.host_key_policy = HostKeyPolicy::AcceptNew;
    qmux_params.connect_timeout = Duration::from_secs(10);

    let tcp_client = HandshakeRacer::connect(qmux_params)
        .await
        .expect("TCP QMUX failover must succeed immediately while UDP is blackholed")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(tcp_client.is_tcp_qmux());

    let (resumed_tcp, mut sess_tcp) = tcp_client
        .resume_session(session_id, resume_secret.clone(), last_offset)
        .await
        .expect("resume session over TCP QMUX");
    seq = seq.max(resumed_tcp.last_input_seq.saturating_add(1));

    drop(sess_udp);
    udp_client.close();

    // Verify shell state survived the mid-session UDP blackhole intact!
    sess_tcp
        .send_input(
            seq,
            b"printf 'AFTER_FAILOVER_%s\\n' \"$FAILOVER\"\n".to_vec(),
        )
        .await
        .expect("send echo over TCP QMUX");
    seq += 1;
    let out_tcp = read_until_marker(&mut sess_tcp, &mut last_offset, "AFTER_FAILOVER_OK_99").await;
    assert!(out_tcp.contains("AFTER_FAILOVER_OK_99"));

    // UN-BLACKHOLE UDP! Probe Direct UDP with 1-RTT `SessionResume` auth and verify:
    // 1. Probing does NOT displace the live TCP `QMUX` attachment before swap!
    // 2. Swapping upgrades seamlessly back to Direct UDP (`!is_tcp_qmux()`)!
    proxy.set_drop_udp(false);

    let mut probe_params = ConnectParams::new("localhost", proxy.port(), failover_auth);
    probe_params.connect_host = Some("127.0.0.1".to_owned());
    probe_params.transport_mode = TransportMode::Quic;
    probe_params.tcp_companion = TcpCompanionMode::No;
    probe_params.host_key_policy = HostKeyPolicy::AcceptNew;
    probe_params.connect_timeout = Duration::from_secs(5);

    let udp_upgraded = HandshakeRacer::connect(probe_params)
        .await
        .expect("UDP recovery probe must succeed once UDP un-blackholes")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(!udp_upgraded.is_tcp_qmux());

    // Live TCP QMUX shell MUST STILL be alive before we call `udp_upgraded.resume_session`!
    sess_tcp
        .send_input(seq, b"printf 'STILL_ON_TCP_%s\\n' \"$FAILOVER\"\n".to_vec())
        .await
        .expect("live TCP QMUX stream must remain undisturbed by UDP probe");
    seq += 1;
    let out_still = read_until_marker(&mut sess_tcp, &mut last_offset, "STILL_ON_TCP_OK_99").await;
    assert!(out_still.contains("STILL_ON_TCP_OK_99"));

    // Now swap cleanly onto the recovered Direct UDP connection!
    let (resumed_udp, mut sess_upgraded) = udp_upgraded
        .resume_session(session_id, resume_secret, last_offset)
        .await
        .expect("upgrade resume onto recovered Direct UDP");
    seq = seq.max(resumed_udp.last_input_seq.saturating_add(1));
    drop(sess_tcp);
    tcp_client.close();

    sess_upgraded
        .send_input(seq, b"printf 'UPGRADED_UDP_%s\\n' \"$FAILOVER\"\n".to_vec())
        .await
        .expect("send echo over upgraded Direct UDP");
    seq += 1;
    let out_up =
        read_until_marker(&mut sess_upgraded, &mut last_offset, "UPGRADED_UDP_OK_99").await;
    assert!(out_up.contains("UPGRADED_UDP_OK_99"));

    sess_upgraded
        .send_input(seq, b"exit 0\n".to_vec())
        .await
        .expect("send exit");
    timeout(Duration::from_secs(5), async {
        loop {
            match sess_upgraded.recv_message().await.expect("recv exit") {
                Some(OxMessage::ErrorNotice { code, message }) => {
                    panic!("unexpected ErrorNotice ({code}: {message}) while waiting for exit");
                }
                Some(OxMessage::ExitStatus { code }) => {
                    assert_eq!(code, 0);
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
    })
    .await
    .expect("waiting for clean exit 0");

    drop(sess_upgraded);
    udp_upgraded.close();
    drop(proxy);
    server.shutdown().await;
}
