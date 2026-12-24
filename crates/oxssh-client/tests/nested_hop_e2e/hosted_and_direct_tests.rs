use super::harness::{ThreeHopHarness, gen_key_file, snapshot_all_text};
use super::*;

#[tokio::test]
async fn nested_three_hop_delegates_predictive_echo_to_outer_client() {
    let tmp = TempDirGuard::new("nested-3hop");
    let (user_key, key_path) = gen_key_file(&tmp.path);
    let mut target = StockSsh2Target::start(&user_key, Duration::from_millis(120)).await;
    let mut h = ThreeHopHarness::new(&tmp.path);
    let mut inner = spawn_inner_oxssh(
        &tmp.path,
        &key_path,
        target.port,
        true,
        true,
        Some(&h.nested_sock_path),
    );

    // Phase 1: ClientBeacon -> ServerAck -> LinkMetricsHint + target prompt via ScreenDiff.
    h.pump_until(
        &mut inner,
        Duration::from_secs(10),
        "nested handshake + target prompt",
        |s| {
            s.saw_session_begin
                && s.saw_metrics_hint
                && s.decoder_text().contains("alice@target-sshd:~$")
        },
    )
    .await;
    assert!(
        h.inner_rtt_ms >= 40.0,
        "expected relayed initial target RTT >= 40ms, got {}",
        h.inner_rtt_ms
    );
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Phase 2: Confirm outer epoch with 'e', then predict 'cho' at 0ms local latency on OuterClient.
    let total_srtt = h.total_srtt_ms();
    let out_e = h.outer_predictor.on_user_input(1, b"e", total_srtt, 0.0);
    h.outer_screen.feed(&out_e);
    inner.pty_tx.send(b"e".to_vec()).await.unwrap();
    h.pump_until(&mut inner, Duration::from_secs(5), "echo 'e'", |s| {
        s.decoder_text().contains("alice@target-sshd:~$ e")
    })
    .await;

    let t0 = Instant::now();
    let pred_cho = h.outer_predictor.on_user_input(2, b"cho", total_srtt, 0.0);
    assert!(
        t0.elapsed() < Duration::from_millis(10),
        "outer prediction must execute at ~0ms local latency"
    );
    assert!(
        !pred_cho.is_empty(),
        "outer client must predict 'cho' locally using combined RTT ({total_srtt}ms)"
    );
    h.outer_screen.feed(&pred_cho);
    assert!(snapshot_all_text(&h.outer_screen.snapshot()).contains("alice@target-sshd:~$ echo"));
    assert_eq!(h.outer_predictor.pending_count(), 3);

    inner.pty_tx.send(b"cho\r".to_vec()).await.unwrap();
    h.pump_until(&mut inner, Duration::from_secs(5), "RAN:echo", |s| {
        s.decoder_text().contains("RAN:echo")
    })
    .await;
    assert_eq!(h.outer_predictor.pending_count(), 0);

    // Inner `oxssh` on JumpHost MUST NOT have emitted ANY local dim+underline prediction escapes!
    assert!(
        !h.raw_jump_pty_log
            .windows(b";2;4m".len())
            .any(|w| w == b";2;4m")
            && !h
                .raw_jump_pty_log
                .windows(b"\x1b[2;4m".len())
                .any(|w| w == b"\x1b[2;4m"),
        "inner oxssh must suppress remote prediction underlines when hosted inside outer oxsshd"
    );

    // Phase 3: Password prompt on Target -> OuterClient suppresses predictive echo!
    inner.pty_tx.send(b"pw\r".to_vec()).await.unwrap();
    h.pump_until(&mut inner, Duration::from_secs(5), "pw suppress", |s| {
        s.saw_pw_suppress
    })
    .await;
    assert!(h.outer_predictor.external_suppress());
    assert!(
        h.outer_predictor
            .on_user_input(3, b"secret", total_srtt, 0.0)
            .is_empty(),
        "outer client must suppress local prediction on target password prompt"
    );
    inner.pty_tx.send(b"secret\r".to_vec()).await.unwrap();
    h.pump_until(&mut inner, Duration::from_secs(5), "pw lift", |s| {
        s.saw_pw_lift
    })
    .await;
    assert!(!h.outer_predictor.external_suppress());

    // Phase 4: Alt-screen app on Target -> OuterClient suppresses, then restores on exit.
    inner.pty_tx.send(b"alt\r".to_vec()).await.unwrap();
    h.pump_until(&mut inner, Duration::from_secs(5), "alt enter", |s| {
        s.saw_alt_suppress
    })
    .await;
    assert!(h.outer_predictor.external_suppress());
    inner.pty_tx.send(b"q".to_vec()).await.unwrap();
    h.pump_until(&mut inner, Duration::from_secs(5), "alt exit", |s| {
        s.saw_alt_lift
    })
    .await;
    assert!(!h.outer_predictor.external_suppress());

    // Phase 5: Exit nested session -> NestedSessionEnd cleanly restores JumpHost state.
    inner.pty_tx.send(b"quit\r".to_vec()).await.unwrap();
    h.pump_until(
        &mut inner,
        Duration::from_secs(5),
        "NestedSessionEnd",
        |s| s.saw_session_end,
    )
    .await;

    let status = timeout(Duration::from_secs(5), inner.child.wait())
        .await
        .expect("wait inner oxssh")
        .expect("status");
    assert!(status.success());
    assert!(!h.jump_relay.has_active_session());
    assert_eq!(h.inner_rtt_ms, 0.0);
    assert!(!h.outer_predictor.external_suppress());

    // Inner `oxssh` over OXSSH_NESTED_SOCK MUST NOT have emitted ANY OXSSH1 APC frames to PTY stdout!
    assert!(
        !h.raw_jump_pty_log
            .windows(b"OXSSH1;".len())
            .any(|w| w == b"OXSSH1;"),
        "OXSSH_NESTED_SOCK coordination must emit zero OXSSH1 APC frames to PTY stdout"
    );

    // Verify ServerAck NEVER leaked to StockSsh2Target stdin!
    let mut target_received = Vec::new();
    while let Ok(b) = target.target_stdin_rx.try_recv() {
        target_received.extend_from_slice(&b);
    }
    assert!(
        !String::from_utf8_lossy(&target_received).contains("OXSSH1;"),
        "ServerAck APC frame must never leak to stock SSHv2 target stdin"
    );

    let _ = target.shutdown_tx.send(true);
}

#[tokio::test]
async fn default_off_inner_oxssh_in_ssh_env_still_coordinates_with_outer_client() {
    let tmp = TempDirGuard::new("nested-default-off");
    let (user_key, key_path) = gen_key_file(&tmp.path);
    let target = StockSsh2Target::start(&user_key, Duration::from_millis(90)).await;
    let mut h = ThreeHopHarness::new(&tmp.path);
    // Inner oxssh runs with NO --predict / --screen-diff / --nested-passthrough flags,
    // coordinating solely over JumpHost's 0600 OXSSH_NESTED_SOCK Unix socket.
    let mut inner = spawn_inner_oxssh(
        &tmp.path,
        &key_path,
        target.port,
        false,
        true,
        Some(&h.nested_sock_path),
    );

    h.pump_until(
        &mut inner,
        Duration::from_secs(10),
        "default-off nested handshake + RTT",
        |s| {
            s.saw_session_begin
                && s.saw_metrics_hint
                && s.decoder_text().contains("alice@target-sshd:~$")
        },
    )
    .await;
    assert!(h.inner_rtt_ms >= 40.0);

    inner.pty_tx.send(b"pw\r".to_vec()).await.unwrap();
    h.pump_until(&mut inner, Duration::from_secs(5), "pw suppress", |s| {
        s.saw_pw_suppress
    })
    .await;
    assert!(h.outer_predictor.external_suppress());

    inner.pty_tx.send(b"secret\r".to_vec()).await.unwrap();
    h.pump_until(&mut inner, Duration::from_secs(5), "pw lift", |s| {
        s.saw_pw_lift
    })
    .await;
    inner.pty_tx.send(b"quit\r".to_vec()).await.unwrap();
    h.pump_until(
        &mut inner,
        Duration::from_secs(5),
        "NestedSessionEnd",
        |s| s.saw_session_end,
    )
    .await;

    let status = timeout(Duration::from_secs(5), inner.child.wait())
        .await
        .expect("wait default-off inner")
        .expect("status");
    assert!(status.success());
    assert!(!h.jump_relay.has_active_session());
    let _ = target.shutdown_tx.send(true);
}

#[tokio::test]
async fn direct_non_nested_oxssh_keeps_local_predictive_echo_active() {
    let tmp = TempDirGuard::new("direct-ssh2");
    let (user_key, key_path) = gen_key_file(&tmp.path);
    let target = StockSsh2Target::start(&user_key, Duration::from_millis(120)).await;
    let mut direct = spawn_inner_oxssh(&tmp.path, &key_path, target.port, true, false, None);

    let mut parser = AnsiExtStreamParser::new(true);
    let mut all_clean = Vec::new();
    let mut all_ext_msgs = Vec::new();

    // Wait for Target shell prompt without replying with any ServerAck.
    timeout(Duration::from_secs(10), async {
        while !String::from_utf8_lossy(&all_clean).contains("alice@target-sshd:~$ ") {
            let chunk = direct.pty_rx.recv().await.expect("direct prompt");
            let (clean, msgs) = parser.feed(&chunk);
            all_clean.extend_from_slice(&clean);
            all_ext_msgs.extend(msgs);
        }
    })
    .await
    .expect("timed out waiting for direct prompt");

    // Let the 40ms ServerAck grace window expire.
    tokio::time::sleep(Duration::from_millis(70)).await;

    // Confirm epoch with 'h', then send 'ello' and verify local dim+underline echo appears!
    direct.pty_tx.send(b"h".to_vec()).await.unwrap();
    timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&all_clean).contains("alice@target-sshd:~$ h") {
            let chunk = direct.pty_rx.recv().await.expect("direct echo 'h'");
            let (clean, msgs) = parser.feed(&chunk);
            all_clean.extend_from_slice(&clean);
            all_ext_msgs.extend(msgs);
        }
    })
    .await
    .expect("timed out waiting for direct 'h' confirmation");

    let before_len = all_clean.len();
    direct.pty_tx.send(b"ello".to_vec()).await.unwrap();
    let mut saw_local_underline = false;
    timeout(Duration::from_secs(5), async {
        while !saw_local_underline {
            let chunk = direct.pty_rx.recv().await.expect("direct predict");
            let (clean, msgs) = parser.feed(&chunk);
            all_clean.extend_from_slice(&clean);
            all_ext_msgs.extend(msgs);
            let slice = &all_clean[before_len..];
            if slice.windows(b";2;4m".len()).any(|w| w == b";2;4m")
                || slice
                    .windows(b"\x1b[2;4m".len())
                    .any(|w| w == b"\x1b[2;4m")
            {
                saw_local_underline = true;
            }
        }
    })
    .await
    .expect("direct non-nested oxssh must render local dim+underline predictive echo");

    direct.pty_tx.send(b"\rquit\r".to_vec()).await.unwrap();
    let _ = timeout(Duration::from_secs(5), direct.child.wait()).await;
    while let Ok(chunk) = direct.pty_rx.try_recv() {
        let (_, msgs) = parser.feed(&chunk);
        all_ext_msgs.extend(msgs);
    }

    assert!(
        all_ext_msgs.is_empty(),
        "direct non-nested oxssh must emit ZERO ClientBeacon or nested frames to stdout; got: {all_ext_msgs:?}"
    );
    let _ = target.shutdown_tx.send(true);
}
