use super::*;

#[test]
fn login_notice_cannot_inject_terminal_controls_or_extend_the_line() {
    let notice = format_login_notice("warn\x1b]52;title\x07\r\n\u{009b}!");
    assert_eq!(notice, b"\x1b[31mwarn]52;title!\x1b[0m\r\n");
    assert_eq!(format_login_notice(&"x".repeat(4096)).len(), 512 + 11);
}

#[test]
fn saved_session_selectors_respect_account_and_pin() {
    let mut record = SavedSessionRecord {
        remote_user: Some("alice".into()),
        host: "test".into(),
        quic_port: 22,
        session_id: SessionId([1; 16]),
        name: Some("work".into()),
        resume_secret: ResumeSecret([2; 32]),
        server_x25519_pub: None,
        host_key_fingerprint: Some("SHA256:test".into()),
    };
    let select = |r: &SavedSessionRecord, user: &str, query: &str| {
        select_saved_session(vec![r.clone()], "test", 22, user, query)
    };
    let id = record.session_id.to_string();
    for query in ["auto", "work", &id] {
        assert!(select(&record, "alice", query).is_some());
        assert!(select(&record, "bob", query).is_none());
    }
    record.remote_user = None;
    assert!(select(&record, "alice", "auto").is_none());
    assert!(select(&record, "alice", &id).is_some());
    record.host_key_fingerprint = None;
    assert!(select(&record, "alice", &id).is_none());
}

#[test]
fn shell_assist_status_resyncs_prompt_from_screen_decoder_when_frame_arrives_first() {
    let size = WindowSize {
        cols: 120,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let opts = PrimarySessionOptions {
        command: None,
        is_subsystem: false,
        allocate_pty: true,
        stdin_null: false,
        escape_char: EscapeChar::default(),
        obscure_keystroke_timing: ObscureKeystrokeTiming::No,
        env_vars: Vec::new(),
        forward_agent: false,
        agent_override: None,
        x11: None,
        persist_session: true,
        attach_name: None,
        saved_attach: None,
        zero_rtt: false,
        host: "server".to_owned(),
        quic_port: 2323,
        screen_diff: ScreenDiffMode::Yes,
        predictive_echo: PredictiveEchoConfigMode::Auto,
        predict_underline: true,
        predict_threshold_ms: 30,
        shell_assist: true,
        shell_assist_max_history: 1000,
        nested_terminal_passthrough: false,
        tcp_companion: TcpCompanionMode::No,
    };

    let mut enhance = InteractiveEnhanceState::new(&opts, size);
    enhance.screen_diff_active = true;
    if let Some(ref mut rl) = enhance.local_readline {
        rl.set_server_confirmed(true);
        rl.set_screen_diff_active(true);
        // Simulate suspended during nixos-rebuild with stale shorter prompt.
        rl.set_host_shell_active(false);
    }

    // Server sends ScreenDiffFrame containing Done. line + full prompt BEFORE
    // `ShellAssistStatus { active: true }`.
    let mut server = ScreenDiffEngine::new(size);
    server.feed_pty_output(
            b"Done. The new configuration is /nix/store/00000000000000000000000000000000-nixos-system-test-shell-fixture-001-00.00.20000101.0000000\r\n",
        );
    let ps1 = concat!(
        "\x1b]0;tester@test-shell-fixture-001: ~/example-repo\x07",
        "@\x1b[32;1mtest-shell-fixture-001\x1b[0m:",
        "\x1b[34;1m~\x1b[0m\x1b[34;1m/\x1b[0m\x1b[33;1mexample-repo/\x1b[0m\x1b[0m ",
        "\x1b[31m\u{25cf}10\x1b[0m",
        "\x1b[34m\u{271a}24\x1b[0m",
        "\x1b[36m\u{2026}2\x1b[0m",
        "\x1b[34;1m\u{2691}1\x1b[0m$ ",
    )
    .as_bytes();
    server.feed_pty_output(ps1);
    let frame = server.render_motion_frame().expect("frame").encode();

    // Decode frame directly into `screen_decoder` and sync `local_readline`
    // (avoiding writing ANSI escape codes to test stdout).
    let dec = enhance.screen_decoder.as_mut().expect("screen_decoder");
    let _ = dec.decode_bytes(&frame).expect("decode");
    assert!(dec.is_initialized());
    if let Some(ref mut rl) = enhance.local_readline {
        rl.sync_from_snapshot(dec.snapshot());
        assert!(
            !rl.is_active(),
            "still suspended before ShellAssistStatus active=true"
        );
        assert_eq!(rl.prompt_col(), Some(52));
        // Also verify `on_shell_assist_message` explicitly re-syncs from `screen_decoder`
        // even if `prompt_col` had been cleared while suspended.
        rl.set_host_shell_active(false);
        assert_eq!(rl.prompt_col(), None);
    }

    // Now `ShellAssistStatus { active: true }` arrives via `on_shell_assist_message`.
    let wire = enhance
        .on_shell_assist_message(&AnsiExtMessage::ShellAssistStatus {
            active: true,
            shell: oxssh_shell::ShellKind::Bash,
        })
        .expect("on_shell_assist_message");
    assert!(wire.is_empty());

    let rl = enhance.local_readline.as_ref().expect("local_readline");
    assert!(rl.is_active());
    assert_eq!(rl.prompt_col(), Some(52));
    assert_eq!(
        rl.prompt_display(),
        "@test-shell-fixture-001:~/example-repo/ ●10✚24…2⚑1$ "
    );
}

#[tokio::test]
async fn reconnect_attempt_aborts_immediately_on_tilde_dot() {
    let (_res_tx, res_rx) = oneshot::channel::<Result<()>>();
    let dial_task = tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let (stdin_tx, stdin_rx_inner) = mpsc::channel::<StdinChunk>(8);
    let mut stdin_rx = Some(stdin_rx_inner);
    let mut escape_proc = EscapeProcessor::new(EscapeChar::default());

    stdin_tx
        .send(StdinChunk::Data(b"\r~.".to_vec()))
        .await
        .expect("send ~.");

    let started = Instant::now();
    let outcome = wait_reconnect_attempt_or_cancel(
        res_rx,
        &dial_task,
        &mut stdin_rx,
        &mut escape_proc,
        true,
        true,
    )
    .await;
    dial_task.abort();

    assert!(matches!(outcome, AttemptWaitOutcome::UserDisconnect));
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "~.` must abort stalled reconnect immediately"
    );
}

#[tokio::test]
async fn reconnect_attempt_detaches_on_tty_revoked_when_persistent() {
    let (_res_tx, res_rx) = oneshot::channel::<Result<()>>();
    let dial_task = tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(60)).await;
    });
    let (stdin_tx, stdin_rx_inner) = mpsc::channel::<StdinChunk>(8);
    let mut stdin_rx = Some(stdin_rx_inner);
    let mut escape_proc = EscapeProcessor::new(EscapeChar::default());

    stdin_tx
        .send(StdinChunk::TtyRevoked)
        .await
        .expect("send TtyRevoked");

    let outcome = wait_reconnect_attempt_or_cancel(
        res_rx,
        &dial_task,
        &mut stdin_rx,
        &mut escape_proc,
        true,
        true,
    )
    .await;
    dial_task.abort();

    assert!(matches!(outcome, AttemptWaitOutcome::LocalDetached));
}

#[tokio::test]
async fn reconnect_wait_does_not_livelock_when_stdin_is_closed() {
    let (res_tx, res_rx) = oneshot::channel::<Result<u32>>();
    let dial_task = tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = res_tx.send(Ok(42));
    });
    let (stdin_tx, stdin_rx_inner) = mpsc::channel::<StdinChunk>(4);
    drop(stdin_tx); // Closed immediately (e.g. `</dev/null`).
    let mut stdin_rx = Some(stdin_rx_inner);
    let mut escape_proc = EscapeProcessor::new(EscapeChar::default());

    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        wait_reconnect_attempt_or_cancel(
            res_rx,
            &dial_task,
            &mut stdin_rx,
            &mut escape_proc,
            false,
            true,
        ),
    )
    .await
    .expect("closed stdin must not starve res_rx");
    assert!(matches!(outcome, AttemptWaitOutcome::Finished(Ok(42))));
    assert!(stdin_rx.is_none());

    // Same check for `wait_reconnect_backoff` when stdin is already closed!
    let (stdin_tx2, stdin_rx_inner2) = mpsc::channel::<StdinChunk>(4);
    drop(stdin_tx2);
    let mut stdin_rx2 = Some(stdin_rx_inner2);
    let backoff_out = tokio::time::timeout(
        Duration::from_secs(2),
        wait_reconnect_backoff(
            Duration::from_millis(25),
            &mut stdin_rx2,
            &mut escape_proc,
            false,
            true,
        ),
    )
    .await
    .expect("closed stdin must not starve backoff sleep");
    assert!(matches!(backoff_out, BackoffWaitOutcome::Elapsed));
    assert!(stdin_rx2.is_none());
}
