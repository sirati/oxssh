use super::*;

#[cfg(unix)]
#[tokio::test]
async fn sync_foreground_shell_status_tracks_deepest_hop_opt_in() {
    use oxssh_platform::PtyCommand;
    use oxssh_session::{SessionCommand, SessionConfig, SessionRegistryHandle};

    let cfg = SessionConfig::new("audit3a-deepest-fg")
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

    // Case 1: SA=ON (Jump1) -> SA=OFF+NP (Jump2, nonce 1001) -> SA=ON+NP (Target2, nonce 1002).
    // Deepest active hop HAS ShellAssist -> sync_foreground_shell_status MUST emit active=true!
    let mut ctrl1 = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        shell_assist_enabled: true,
        nested_passthrough_enabled: true,
        ..ShellAssistSessionConfig::default()
    });
    let hop1 = serde_json::to_vec(&AnsiExtMessage::ClientBeacon {
        protocol_version: oxssh_shell::ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 1001,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: false,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let _ = ctrl1.handle_nested_socket_message(1, &hop1, &att).await;
    let hop2 = serde_json::to_vec(&AnsiExtMessage::NestedSessionBegin {
        session_nonce: 1002,
        hop_depth: 1,
        inner_shell_assist: true,
    })
    .unwrap();
    let _ = ctrl1.handle_nested_socket_message(1, &hop2, &att).await;
    let fg1 = ctrl1.sync_foreground_shell_status(&att, true).await;
    assert!(
        fg1.upstream_messages.iter().any(|m| matches!(
            m,
            AnsiExtMessage::ShellAssistStatus { active: true, .. }
        )),
        "SA=ON -> SA=OFF+NP -> SA=ON+NP must keep ShellAssistStatus active=true, got: {:?}",
        fg1.upstream_messages
    );

    // Case 2: SA=ON (Jump1) -> SA=ON+NP (Jump2, nonce 2001) -> plain ssh (Target2, nonce 2002).
    // Deepest active hop LACKS ShellAssist -> sync_foreground_shell_status MUST emit active=false!
    let mut ctrl2 = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        shell_assist_enabled: true,
        nested_passthrough_enabled: true,
        ..ShellAssistSessionConfig::default()
    });
    ctrl2.last_host_shell_active = Some(true);
    let hop2_1 = serde_json::to_vec(&AnsiExtMessage::ClientBeacon {
        protocol_version: oxssh_shell::ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 2001,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let _ = ctrl2.handle_nested_socket_message(2, &hop2_1, &att).await;
    let hop2_2 = serde_json::to_vec(&AnsiExtMessage::NestedSessionBegin {
        session_nonce: 2002,
        hop_depth: 1,
        inner_shell_assist: false,
    })
    .unwrap();
    let _ = ctrl2.handle_nested_socket_message(2, &hop2_2, &att).await;
    let fg2 = ctrl2.sync_foreground_shell_status(&att, true).await;
    assert!(
        fg2.upstream_messages.iter().any(|m| matches!(
            m,
            AnsiExtMessage::ShellAssistStatus { active: false, .. }
        )),
        "SA=ON -> SA=ON+NP -> plain ssh must emit ShellAssistStatus active=false, got: {:?}",
        fg2.upstream_messages
    );

    registry.terminate(sid).await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn resync_nested_state_from_holder_pushes_outer_features_on_attach() {
    use oxssh_platform::PtyCommand;
    use oxssh_session::{
        SessionCommand, SessionConfig, SessionRegistryHandle, prepare_nested_sock_path,
    };
    use rand::RngCore;
    use tokio::io::AsyncWriteExt;

    let mut rnd = [0u8; 6];
    rand::rng().fill_bytes(&mut rnd);
    let dir = std::env::temp_dir().join(format!("oxsshd-resync-push-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = SessionConfig::new("audit3a-resync-push")
        .unwrap()
        .with_idle_timeout(Duration::from_secs(30));
    let euid = oxssh_platform::current_euid();
    let (sock_dir, sock_path) = prepare_nested_sock_path(Some(&dir), cfg.session_id, euid);
    cfg = cfg.with_nested_sock(sock_dir, sock_path.clone(), Some(euid), None);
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

    let mut att1 = registry.resume(sid, secret.clone(), 0).await.unwrap();
    let mut ctrl1 = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        nested_passthrough_enabled: true,
        ..ShellAssistSessionConfig::default()
    });
    let _ = ctrl1.set_local_screen_diff_active(false);
    let _ = ctrl1.handle_nested_host_config(true, true, false);

    let mut sock = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    for msg in [
        AnsiExtMessage::ClientBeacon {
            protocol_version: oxssh_shell::ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 901,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        AnsiExtMessage::NestedFeatureQuery { session_nonce: 901 },
    ] {
        let json = serde_json::to_vec(&msg).unwrap();
        sock.write_all(&(json.len() as u32).to_be_bytes())
            .await
            .unwrap();
        sock.write_all(&json).await.unwrap();
    }
    sock.flush().await.unwrap();

    let mut seen = 0usize;
    tokio::time::timeout(Duration::from_secs(3), async {
        while seen < 2 {
            if let Some(oxssh_session::SessionEvent::NestedSocketMsg { conn_id, payload }) =
                att1.next_event().await
            {
                seen += 1;
                let out = ctrl1
                    .handle_nested_socket_message(conn_id, &payload, &att1)
                    .await;
                if let Some(hops) = out.persist_nested_hops {
                    att1.set_nested_state(hops).await.unwrap();
                }
            }
        }
    })
    .await
    .expect("pump 2 socket messages");

    att1.detach().await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let att2 = registry.resume(sid, secret, 0).await.unwrap();

    // Re-attaching client now has ScreenDiff=ON -> resync MUST immediately push updated
    // `NestedOuterFeatures { outer_screen_diff_active: true }` to the subscribed socket hop!
    let mut ctrl2 = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        nested_passthrough_enabled: true,
        ..ShellAssistSessionConfig::default()
    });
    let _ = ctrl2.set_local_screen_diff_active(true);
    let _ = ctrl2.handle_nested_host_config(true, true, false);
    let resync = ctrl2.resync_nested_state_from_holder(&att2, true).await;
    assert!(
        resync.nested_socket_replies.iter().any(|(_, m)| matches!(
            m,
            AnsiExtMessage::NestedOuterFeatures {
                session_nonce: 901,
                outer_screen_diff_active: true,
                outer_screen_diff_wanted: true,
                ..
            }
        )),
        "resync_nested_state_from_holder must push updated NestedOuterFeatures on --attach, got: {:?}",
        resync.nested_socket_replies
    );

    drop(sock);
    registry.terminate(sid).await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn audit4a_6_jump1_does_not_clobber_relayed_shell_assist_status_false() {
    use oxssh_platform::PtyCommand;
    use oxssh_session::{SessionCommand, SessionConfig, SessionRegistryHandle};

    let cfg = SessionConfig::new("audit4a-relayed-status-false")
        .unwrap()
        .with_idle_timeout(Duration::from_secs(30));
    let (sid, secret) = (cfg.session_id, cfg.resume_secret.clone());
    let registry = SessionRegistryHandle::spawn();
    let (_info, _local) = registry
        .create_session(cfg, SessionCommand::Pty {
            command: PtyCommand::Command("exec sleep 10".into()),
            size: WindowSize::default(),
            env: vec![("TERM".into(), "xterm-256color".into())],
            cwd: None,
            user_drop: None,
        })
        .await
        .unwrap();
    let att = registry.resume(sid, secret, 0).await.unwrap();

    // 3-hop: Jump1 (SA=ON) -> Jump2 (SA=OFF+NP, 3001) -> Target2 (SA=ON+NP, 3002).
    // Target2 relays active=false before fg_check -> Jump1 MUST NOT emit synthetic active=true!
    let mut ctrl = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        shell_assist_enabled: true,
        nested_passthrough_enabled: true,
        ..ShellAssistSessionConfig::default()
    });
    for msg in [
        AnsiExtMessage::ClientBeacon {
            protocol_version: oxssh_shell::ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 3001, advertised_cols: 80, advertised_rows: 24,
            shell_assist_opt_in: false, nested_passthrough_opt_in: true, hop_depth: 0,
        },
        AnsiExtMessage::NestedSessionBegin {
            session_nonce: 3002, hop_depth: 1, inner_shell_assist: true,
        },
    ] {
        let json = serde_json::to_vec(&msg).unwrap();
        let _ = ctrl.handle_nested_socket_message(1, &json, &att).await;
    }
    let status_false = serde_json::to_vec(&AnsiExtMessage::ShellAssistStatus {
        active: false, shell: ShellKind::Unknown,
    }).unwrap();
    let relayed = ctrl.handle_nested_socket_message(1, &status_false, &att).await;
    assert!(matches!(
        relayed.upstream_messages.as_slice(),
        [AnsiExtMessage::ShellAssistStatus { active: false, .. }]
    ));

    let fg = ctrl.sync_foreground_shell_status(&att, true).await;
    assert!(
        fg.upstream_messages.is_empty(),
        "Jump1 must not clobber relayed active=false, got: {:?}",
        fg.upstream_messages
    );

    registry.terminate(sid).await.unwrap();
}
