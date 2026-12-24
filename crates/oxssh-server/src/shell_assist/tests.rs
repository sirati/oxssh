use super::*;

#[path = "nested_audit5a_tests.rs"]
mod nested_audit5a_tests;

#[test]
fn shell_assist_payload_roundtrip_plain_and_zstd() {
    let msg = AnsiExtMessage::HistorySync {
        epoch: 3,
        total_available: 2,
        entries: vec!["git status".into(), "cargo test".into()],
        incremental: true,
    };
    let encoded_plain = encode_shell_assist_payload(&msg, false).unwrap();
    assert_eq!(
        decode_shell_assist_payload(&encoded_plain).unwrap(),
        Some(msg.clone())
    );

    let large = AnsiExtMessage::HistorySync {
        epoch: 4,
        total_available: 100,
        entries: (0..100)
            .map(|i| format!("cargo test --package oxssh-server -- test_{i}"))
            .collect(),
        incremental: false,
    };
    let encoded_zstd = encode_shell_assist_payload(&large, true).unwrap();
    assert!(matches!(
        encoded_zstd,
        OxMessage::ShellAssistPayload {
            compressed_zstd: true,
            ..
        }
    ));
    assert_eq!(
        decode_shell_assist_payload(&encoded_zstd).unwrap(),
        Some(large)
    );
}

#[test]
fn dormant_controller_has_zero_side_effects() {
    let cfg = ShellAssistSessionConfig {
        is_pty: true,
        ..ShellAssistSessionConfig::default()
    };
    let ctrl = ShellAssistController::new(cfg);
    assert!(!ctrl.is_active());
    assert!(!ctrl.is_shell_assist_enabled());
    assert!(!ctrl.is_nested_passthrough_enabled());
    assert!(!ctrl.should_schedule_idle_probe());
}

#[cfg(unix)]
#[tokio::test]
async fn fg_check_throttle_arms_deferred_timer_and_recovers_fast_prompt_transition() {
    use oxssh_platform::PtyCommand;
    use oxssh_session::{SessionCommand, SessionConfig, SessionRegistryHandle};

    let bash = Path::new("/bin/bash");
    let shell_path = if bash.exists() && verify_trusted_shell_binary(bash).is_ok() {
        bash.to_path_buf()
    } else if let Ok(p) = std::env::var("SHELL")
        && verify_trusted_shell_binary(Path::new(&p)).is_ok()
        && Path::new(&p)
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("bash") || n.eq_ignore_ascii_case("zsh"))
    {
        PathBuf::from(p)
    } else {
        return;
    };

    let cfg = SessionConfig::new("fg-throttle-test")
        .expect("cfg")
        .with_idle_timeout(Duration::from_secs(30));
    let sid = cfg.session_id;
    let secret = cfg.resume_secret.clone();

    let registry = SessionRegistryHandle::spawn();
    let (_info, _local) = registry
        .create_session(
            cfg,
            SessionCommand::Pty {
                command: PtyCommand::Shell(Some(shell_path)),
                size: WindowSize::default(),
                env: vec![
                    ("TERM".to_owned(), "xterm-256color".to_owned()),
                    ("HISTFILE".to_owned(), "/dev/null".to_owned()),
                    ("HISTFILESIZE".to_owned(), "0".to_owned()),
                    ("SAVEHIST".to_owned(), "0".to_owned()),
                ],
                cwd: None,
                user_drop: None,
            },
        )
        .await
        .expect("create pty session");

    let att = registry.resume(sid, secret, 0).await.expect("attach");

    let mut ctrl = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        shell_assist_enabled: true,
        ..ShellAssistSessionConfig::default()
    });

    // Simulate `nixos-rebuild` just finished checking foreground status (`active = false`)
    // at `t = 0`, and then bash emits its prompt `< 100 ms` later (`t = 53 ms`):
    ctrl.last_host_shell_active = Some(false);
    ctrl.last_fg_check_ms = ctrl.now_ms();

    // Throttled check MUST arm `arm_fg_check_timer` instead of silently dropping the transition!
    let throttled = ctrl.sync_foreground_shell_status(&att, false).await;
    assert!(
        throttled.upstream_messages.is_empty(),
        "throttled check should defer rather than probe immediately"
    );
    assert!(
        throttled
            .arm_fg_check_timer
            .is_some_and(|d| d <= Duration::from_millis(FG_CHECK_MIN_INTERVAL_MS)),
        "throttled check must arm deferred fg_check timer, got {:?}",
        throttled.arm_fg_check_timer
    );

    // When the deferred timer fires (`force = true`), it detects host bash and emits
    // `ShellAssistStatus { active: true }` + cancels the timer!
    let forced = ctrl.sync_foreground_shell_status(&att, true).await;
    assert!(forced.cancel_fg_check_timer);
    assert!(forced.arm_fg_check_timer.is_none());
    assert!(
        forced
            .upstream_messages
            .iter()
            .any(|m| matches!(m, AnsiExtMessage::ShellAssistStatus { active: true, .. })),
        "forced timer check must emit ShellAssistStatus {{ active: true }}, got {:?}",
        forced.upstream_messages
    );

    registry.terminate(sid).await.expect("terminate");
}

#[test]
fn full_history_sync_preserves_recent_hook_commands_for_ranking() {
    let mut ctrl = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        shell_assist_enabled: true,
        ..ShellAssistSessionConfig::default()
    });
    ctrl.recent_hook_commands.push("systemctl".to_owned());
    ctrl.history_commands.push("systemctl".to_owned());

    // Async full `HistorySync { incremental: false }` from `~/.bash_history` without `systemctl`.
    ctrl.observe_async_message(&AnsiExtMessage::HistorySync {
        epoch: 1,
        total_available: 2,
        entries: vec!["git status".into(), "cargo test".into()],
        incremental: false,
    });

    let ranked = ctrl.rank_host_likely_commands("sys", 5);
    assert_eq!(ranked, vec!["systemctl".to_owned()]);
}

#[cfg(unix)]
#[tokio::test]
async fn disabled_local_screen_diff_and_shell_assist_still_relay_deepest_target_features() {
    use oxssh_platform::PtyCommand;
    use oxssh_session::{SessionCommand, SessionConfig, SessionRegistryHandle};

    let cfg = SessionConfig::new("deepest-relay-test")
        .unwrap()
        .with_idle_timeout(Duration::from_secs(30));
    let sid = cfg.session_id;
    let secret = cfg.resume_secret.clone();
    let registry = SessionRegistryHandle::spawn();
    let (_info, _local) = registry
        .create_session(
            cfg,
            SessionCommand::Pty {
                command: PtyCommand::Command("exec sleep 10".into()),
                size: WindowSize::default(),
                env: vec![("TERM".into(), "xterm-256color".into())],
                cwd: None,
                user_drop: None,
            },
        )
        .await
        .unwrap();
    let att = registry.resume(sid, secret, 0).await.unwrap();

    // Jump1 server policy disables local ScreenDiff and local ShellAssist probing,
    // while keeping nested_passthrough relay active for deeper capable servers.
    let mut ctrl = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        shell_assist_enabled: false,
        nested_passthrough_enabled: true,
        ..ShellAssistSessionConfig::default()
    });
    let _ = ctrl.set_allow_local_shell_assist(false);
    let _ = ctrl.set_local_screen_diff_active(false);
    let _ = ctrl.handle_config(true, true, 500);
    let _ = ctrl.handle_nested_host_config(true, true, true);
    assert!(!ctrl.is_shell_assist_enabled(), "local probing must remain off");
    assert!(ctrl.is_nested_passthrough_enabled());

    let beacon = serde_json::to_vec(&AnsiExtMessage::ClientBeacon {
        protocol_version: oxssh_shell::ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 8001,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let out_b = ctrl.handle_nested_socket_message(1, &beacon, &att).await;
    assert!(matches!(
        out_b.nested_socket_replies.as_slice(),
        [(1, AnsiExtMessage::ServerAck { session_nonce: 8001, outer_opt_in: true, .. })]
    ));

    let query = serde_json::to_vec(&AnsiExtMessage::NestedFeatureQuery {
        session_nonce: 8001,
    })
    .unwrap();
    let out_q = ctrl.handle_nested_socket_message(1, &query, &att).await;
    assert_eq!(
        out_q.nested_socket_replies,
        vec![(
            1,
            AnsiExtMessage::NestedOuterFeatures {
                session_nonce: 8001,
                outer_screen_diff_active: false,
                outer_screen_diff_wanted: true,
                outer_predict_active: true,
                outer_shell_assist_active: false,
                outer_shell_assist_wanted: true,
                outer_opt_in: Some(true),
            }
        )]
    );

    // Target2's ShellAssistStatus + HistorySync relay straight upstream through disabled Jump1.
    let status = serde_json::to_vec(&AnsiExtMessage::ShellAssistStatus {
        active: true,
        shell: ShellKind::Bash,
    })
    .unwrap();
    let out_s = ctrl.handle_nested_socket_message(1, &status, &att).await;
    assert_eq!(
        out_s.upstream_messages,
        vec![AnsiExtMessage::ShellAssistStatus {
            active: true,
            shell: ShellKind::Bash,
        }]
    );

    registry.terminate(sid).await.unwrap();
}
