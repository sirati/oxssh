use super::*;

#[cfg(unix)]
#[path = "invalid_resume.rs"]
mod invalid_resume;

// ============================================================================
// Test 1: `oxsshd` Complete Stop Survival (Direct `--session-holder`) & Rediscovery
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test1_oxsshd_complete_stop_survival_and_rediscovery() {
    let tmp = TempDirGuard::new("oxsshd-stop-survival");
    let host_key = HostKeyPair::generate_ed25519("survival-host").unwrap();
    let user_key = gen_ed25519_key();
    let oxsshd_bin = PathBuf::from(env!("CARGO_BIN_EXE_oxsshd"));

    // 1. Start `oxsshd` #1 with real detached `--session-holder` subprocesses.
    let mut opts1 = make_server_options(
        base_test_server_config(0),
        host_key.clone(),
        tmp.path(),
        &[&user_key],
    );
    opts1.use_subprocess_holders = true;
    opts1.holder_executable = Some(oxsshd_bin.clone());

    let server1 = RunningServer::start(opts1).await.expect("start oxsshd #1");
    let port1 = server1.local_addr().port();

    let params1 = make_connect_params(port1, "alice", user_key.clone(), TransportMode::Auto);
    let client1 = HandshakeRacer::connect(params1.clone())
        .await
        .expect("connect to oxsshd #1")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(
        !client1.is_tcp_qmux(),
        "direct UDP should win when UDP is reachable"
    );
    let mut restart_rx = client1.graceful_restart_rx();

    // 2. Open persistent PTY shell (with HISTFILE=/dev/null) and export shell state.
    let (session_id, resume_secret, mut sess1) = client1
        .open_session(Some("survive-stop".into()), true)
        .await
        .expect("open persistent session");
    let _ = sess1.set_env("HISTFILE", "/dev/null").await;
    let _ = sess1.set_env("HISTFILESIZE", "0").await;
    let _ = sess1.set_env("SAVEHIST", "0").await;
    sess1
        .request_pty("xterm-256color", WindowSize::default(), Vec::new())
        .await
        .expect("request_pty");
    sess1.request_shell().await.expect("request_shell");

    // Verify client received `SessionHandoff` with detached holder's direct ports + pinned cert!
    let handoff = wait_for_handoff(&client1, session_id).await;
    assert_eq!(handoff.session_id, session_id);
    assert_ne!(
        handoff.direct_udp_port, 0,
        "holder direct UDP port must be set"
    );
    assert_ne!(
        handoff.direct_tcp_port, 0,
        "holder direct TCP port must be set"
    );
    assert_ne!(
        handoff.holder_cert_sha256, [0u8; 32],
        "holder cert SHA-256 pin must be non-zero"
    );

    let mut last_offset = 0u64;
    let mut seq = 1u64;
    sess1
        .send_input(
            seq,
            b"export HISTFILE=/dev/null SURVIVE=YES_42; printf 'MARK1_%s\\n' \"$SURVIVE\"\n"
                .to_vec(),
        )
        .await
        .expect("send export");
    seq += 1;
    let _ = read_until_marker(&mut sess1, &mut last_offset, "MARK1_YES_42").await;

    // 3. COMPLETELY STOP `oxsshd` #1! Do NOT start `oxsshd` #2 yet!
    server1
        .graceful_restart(500)
        .await
        .expect("stop oxsshd #1 cleanly");

    timeout(Duration::from_secs(2), async {
        while *restart_rx.borrow() != Some(500) {
            restart_rx.changed().await.expect("restart_rx");
        }
    })
    .await
    .expect("client1 must receive GracefulRestartNotice");
    drop(sess1);
    client1.close();

    // Confirm `oxsshd` #1 port is completely dead (NO `oxsshd` daemon running!).
    let mut dead_probe = params1.clone();
    dead_probe.connect_timeout = Duration::from_millis(600);
    assert!(
        HandshakeRacer::connect(dead_probe).await.is_err(),
        "oxsshd #1 port must be down before direct holder survival check"
    );

    invalid_resume::check(&params1, handoff, &resume_secret).await;

    // 4b. Connect directly to detached `--session-holder` over UDP QUIC while NO `oxsshd` runs!
    let holder_params =
        DirectHolderConnectParams::from_connect_params(&params1, handoff, resume_secret.clone());
    let direct_udp_client = HandshakeRacer::connect_direct_holder(holder_params.clone())
        .await
        .expect("direct survival connection to detached --session-holder must succeed while oxsshd is stopped");
    assert!(
        !direct_udp_client.is_tcp_qmux(),
        "direct UDP should win against detached holder when UDP is open"
    );

    let (resumed_udp, mut direct_sess) = direct_udp_client
        .resume_session(session_id, resume_secret.clone(), last_offset)
        .await
        .expect("resume directly against detached --session-holder");
    assert_eq!(resumed_udp.session_id, session_id);
    seq = seq.max(resumed_udp.last_input_seq.saturating_add(1));

    direct_sess
        .send_input(seq, b"printf 'DIRECT_UDP_%s\\n' \"$SURVIVE\"\n".to_vec())
        .await
        .expect("send echo via direct UDP holder");
    seq += 1;
    let out_direct_udp =
        read_until_marker(&mut direct_sess, &mut last_offset, "DIRECT_UDP_YES_42").await;
    assert!(out_direct_udp.contains("DIRECT_UDP_YES_42"));
    drop(direct_sess);
    direct_udp_client.close();

    // 4c. ALSO verify direct TCP `QMUX` against detached `--session-holder` while NO `oxsshd` runs!
    let direct_tcp_client = HandshakeRacer::connect_direct_holder_tcp_only(holder_params)
        .await
        .expect("direct TCP QMUX survival connection to detached --session-holder must succeed");
    assert!(
        direct_tcp_client.is_tcp_qmux(),
        "direct TCP survival path must report is_tcp_qmux() == true"
    );
    let (resumed_tcp, mut direct_tcp_sess) = direct_tcp_client
        .resume_session(session_id, resume_secret.clone(), last_offset)
        .await
        .expect("resume over direct TCP QMUX");
    seq = seq.max(resumed_tcp.last_input_seq.saturating_add(1));

    direct_tcp_sess
        .send_input(seq, b"printf 'DIRECT_TCP_%s\\n' \"$SURVIVE\"\n".to_vec())
        .await
        .expect("send echo via direct TCP QMUX holder");
    seq += 1;
    let out_direct_tcp =
        read_until_marker(&mut direct_tcp_sess, &mut last_offset, "DIRECT_TCP_YES_42").await;
    assert!(out_direct_tcp.contains("DIRECT_TCP_YES_42"));
    drop(direct_tcp_sess);
    direct_tcp_client.close();

    // 4d. Verify `connect_direct_holder` dual race falls back seamlessly to holder's TCP `QMUX`
    //     when high-port UDP is blocked by a firewall!
    let silent_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind blackhole udp port");
    let mut udp_blocked_handoff = handoff;
    udp_blocked_handoff.direct_udp_port = silent_udp.local_addr().unwrap().port();
    let mut raced_holder_params = DirectHolderConnectParams::from_connect_params(
        &params1,
        udp_blocked_handoff,
        resume_secret.clone(),
    );
    raced_holder_params.udp_preference_grace = Duration::from_millis(100);
    let raced_tcp_fallback = HandshakeRacer::connect_direct_holder(raced_holder_params)
        .await
        .expect("connect_direct_holder must fall back to TCP QMUX when holder UDP is blackholed");
    assert!(
        raced_tcp_fallback.is_tcp_qmux(),
        "fallback winner must be holder TCP QMUX"
    );
    raced_tcp_fallback.close();
    drop(silent_udp);

    // 5. Start `oxsshd` #2 on the EXACT SAME port1 & SAME sessions_dir!
    let mut opts2 = make_server_options(
        base_test_server_config(port1),
        host_key,
        tmp.path(),
        &[&user_key],
    );
    opts2.use_subprocess_holders = true;
    opts2.holder_executable = Some(oxsshd_bin);

    let server2 = RunningServer::start(opts2)
        .await
        .expect("start oxsshd #2 on same port");
    assert_eq!(server2.local_addr().port(), port1);

    // Verify `oxsshd` #2 rediscovered the surviving detached holder INCLUDING its `direct_endpoint`!
    let discovered = server2
        .sessions()
        .list_sessions()
        .await
        .expect("list sessions");
    assert!(
        discovered.iter().any(|s| s.session_id == session_id),
        "oxsshd #2 must rediscover surviving --session-holder"
    );
    let rediscovered_ep = server2
        .sessions()
        .get_info(session_id)
        .await
        .expect("get_info for rediscovered session")
        .direct_endpoint
        .expect("rediscovered SessionInfo must preserve direct_endpoint");
    assert_eq!(rediscovered_ep.direct_udp_port, handoff.direct_udp_port);
    assert_eq!(rediscovered_ep.direct_tcp_port, handoff.direct_tcp_port);
    assert_eq!(
        rediscovered_ep.holder_cert_sha256,
        handoff.holder_cert_sha256
    );

    // 6. Reconnect via `oxsshd` #2 main port using 1-RTT `SessionResume` auth (zero key prompts!).
    let mut resume_auth = UnifiedAuthConfig::new("alice");
    resume_auth.pubkey_auth = false;
    resume_auth.password_auth = false;
    resume_auth.kbd_interactive_auth = false;
    resume_auth.session_resume = Some((session_id, resume_secret.clone()));

    let mut params2 = ConnectParams::new("localhost", port1, resume_auth);
    params2.connect_host = Some("127.0.0.1".to_owned());
    params2.transport_mode = TransportMode::Auto;
    params2.host_key_policy = HostKeyPolicy::AcceptNew;
    params2.connect_timeout = Duration::from_secs(10);

    let client2 = HandshakeRacer::connect(params2)
        .await
        .expect("reconnect to oxsshd #2 via SessionResume")
        .into_ox_quic()
        .expect("expected OxQuic");

    let (resumed2, mut sess2) = client2
        .resume_session(session_id, resume_secret, last_offset)
        .await
        .expect("resume session through oxsshd #2");
    seq = seq.max(resumed2.last_input_seq.saturating_add(1));

    // Verify `oxsshd` #2 re-advertises the exact same `SessionHandoff` after reattach!
    let handoff2 = wait_for_handoff(&client2, session_id).await;
    assert_eq!(handoff2, handoff);

    sess2
        .send_input(seq, b"printf 'AFTER_OXSSHD2_%s\\n' \"$SURVIVE\"\n".to_vec())
        .await
        .expect("send echo via oxsshd #2");
    seq += 1;
    let out2 = read_until_marker(&mut sess2, &mut last_offset, "AFTER_OXSSHD2_YES_42").await;
    assert!(out2.contains("AFTER_OXSSHD2_YES_42"));

    // Clean exit 0 so the detached `--session-holder` shuts down cleanly!
    sess2
        .send_input(seq, b"exit 0\n".to_vec())
        .await
        .expect("send exit");
    timeout(Duration::from_secs(5), async {
        loop {
            match sess2.recv_message().await.expect("recv exit") {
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

    drop(sess2);
    client2.close();
    let _ = server2.sessions().terminate(session_id).await;
    server2.shutdown().await;
}
