use super::*;

#[cfg(unix)]
fn resolve_trusted_test_shell() -> Option<PathBuf> {
    let candidates = [
        std::env::var("SHELL").ok().map(PathBuf::from),
        Some(PathBuf::from("/bin/bash")),
        Some(PathBuf::from("/run/current-system/sw/bin/bash")),
        Some(PathBuf::from("/usr/bin/bash")),
    ];
    candidates.into_iter().flatten().find(|path| {
        path.exists()
            && verify_trusted_shell_binary(path).is_ok()
            && path
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("bash") || n.eq_ignore_ascii_case("zsh"))
    })
}

#[cfg(unix)]
#[tokio::test]
async fn audit5a_1_direct_hop_exit_paths_re_emit_host_shell_assist_active_after_target2_false() {
    use oxssh_platform::PtyCommand;
    use oxssh_session::{SessionCommand, SessionConfig, SessionRegistryHandle};

    let Some(shell_path) = resolve_trusted_test_shell() else {
        return;
    };
    let cfg = SessionConfig::new("audit5a-1-hop-exit")
        .unwrap()
        .with_idle_timeout(Duration::from_secs(30));
    let (sid, secret) = (cfg.session_id, cfg.resume_secret.clone());
    let registry = SessionRegistryHandle::spawn();
    let (_info, _local) = registry
        .create_session(
            cfg,
            SessionCommand::Pty {
                command: PtyCommand::Shell(Some(shell_path)),
                size: WindowSize::default(),
                env: vec![
                    ("TERM".into(), "xterm-256color".into()),
                    ("HISTFILE".into(), "/dev/null".into()),
                    ("HISTFILESIZE".into(), "0".into()),
                    ("SAVEHIST".into(), "0".into()),
                ],
                cwd: None,
                user_drop: None,
            },
        )
        .await
        .unwrap();
    let att = registry.resume(sid, secret, 0).await.unwrap();

    let new_ctrl = || {
        ShellAssistController::new(ShellAssistSessionConfig {
            is_pty: true,
            shell_assist_enabled: true,
            nested_passthrough_enabled: true,
            ..ShellAssistSessionConfig::default()
        })
    };

    // Wait briefly for the spawned PTY foreground shell to appear in /proc.
    let probe_ctrl = new_ctrl();
    for _ in 0..40 {
        if probe_ctrl.resolve_trusted_host_shell(&att).await.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        probe_ctrl.resolve_trusted_host_shell(&att).await.is_some(),
        "expected live trusted host shell on test PTY"
    );

    let status_false = AnsiExtMessage::ShellAssistStatus {
        active: false,
        shell: ShellKind::Unknown,
    };

    // Path 1: Target2 sends ShellAssistStatus { active: false }, then exits via NestedSessionEnd.
    let mut c1 = new_ctrl();
    let b1 = serde_json::to_vec(&AnsiExtMessage::ClientBeacon {
        protocol_version: oxssh_shell::ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 5101,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let _ = c1.handle_nested_socket_message(1, &b1, &att).await;
    let sf_json = serde_json::to_vec(&status_false).unwrap();
    let rel1 = c1.handle_nested_socket_message(1, &sf_json, &att).await;
    assert!(matches!(
        rel1.upstream_messages.as_slice(),
        [AnsiExtMessage::ShellAssistStatus { active: false, .. }]
    ));
    let end1 = serde_json::to_vec(&AnsiExtMessage::NestedSessionEnd {
        session_nonce: 5101,
    })
    .unwrap();
    let _ = c1.handle_nested_socket_message(1, &end1, &att).await;
    assert!(c1.last_host_shell_active.is_none());
    let fg1 = c1.sync_foreground_shell_status(&att, true).await;
    assert!(
        fg1.upstream_messages
            .iter()
            .any(|m| matches!(m, AnsiExtMessage::ShellAssistStatus { active: true, .. })),
        "NestedSessionEnd exit must re-emit active=true, got: {:?}",
        fg1.upstream_messages
    );

    // Path 2: Target2 sends ShellAssistStatus { active: false }, then exits via socket close.
    let mut c2 = new_ctrl();
    let b2 = serde_json::to_vec(&AnsiExtMessage::ClientBeacon {
        protocol_version: oxssh_shell::ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 5102,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let _ = c2.handle_nested_socket_message(2, &b2, &att).await;
    let _ = c2.handle_nested_socket_message(2, &sf_json, &att).await;
    let closed = c2.handle_nested_socket_closed(2);
    assert!(closed.upstream_messages.contains(&AnsiExtMessage::NestedSessionEnd {
        session_nonce: 5102,
    }));
    assert!(c2.last_host_shell_active.is_none());
    let fg2 = c2.sync_foreground_shell_status(&att, true).await;
    assert!(
        fg2.upstream_messages
            .iter()
            .any(|m| matches!(m, AnsiExtMessage::ShellAssistStatus { active: true, .. })),
        "socket close exit must re-emit active=true, got: {:?}",
        fg2.upstream_messages
    );

    // Path 3: APC direct hop sends ShellAssistStatus { active: false }, then exits via fg return.
    let mut c3 = new_ctrl();
    let b3 = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: oxssh_shell::ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 5103,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let _ = c3.handle_pty_output(&b3, &att).await;
    c3.nested_fg_was_non_shell = true;
    let sf_apc = encode_apc_frame(&status_false).unwrap();
    let rel3 = c3.handle_pty_output(&sf_apc, &att).await;
    assert!(matches!(
        rel3.upstream_messages.as_slice(),
        [AnsiExtMessage::ShellAssistStatus { active: false, .. }]
    ));
    let fg3 = c3.sync_foreground_shell_status(&att, true).await;
    assert!(
        fg3.upstream_messages.contains(&AnsiExtMessage::NestedSessionEnd {
            session_nonce: 5103,
        }),
        "APC foreground return must emit NestedSessionEnd, got: {:?}",
        fg3.upstream_messages
    );
    assert!(
        fg3.upstream_messages
            .iter()
            .any(|m| matches!(m, AnsiExtMessage::ShellAssistStatus { active: true, .. })),
        "APC foreground return must re-emit active=true, got: {:?}",
        fg3.upstream_messages
    );

    registry.terminate(sid).await.unwrap();
}
