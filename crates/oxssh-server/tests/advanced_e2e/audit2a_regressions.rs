//! Server-side regression tests for Audit 2A findings #2, #4, and #5.
use super::*;
use oxssh_platform::PtyCommand;
use oxssh_server::shell_assist::{ShellAssistController, ShellAssistSessionConfig};
use oxssh_session::{
    SessionCommand, SessionConfig, SessionRegistryHandle, prepare_nested_sock_path,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn audit2a_finding2_4_5_server_controller_socket_gate_caps_and_reconnect() {
    let tmp = TempDirGuard::new("oxsshd-audit2a");
    let mut cfg = SessionConfig::new("audit2a-ctrl")
        .unwrap()
        .with_idle_timeout(Duration::from_secs(30));
    let euid = oxssh_platform::current_euid();
    let (sock_dir, sock_path) = prepare_nested_sock_path(Some(tmp.path()), cfg.session_id, euid);
    cfg = cfg.with_nested_sock(sock_dir, sock_path.clone(), Some(euid), None);
    let sid = cfg.session_id;
    let secret = cfg.resume_secret.clone();

    let registry = SessionRegistryHandle::spawn();
    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let (_info, _h) = registry
        .create_session(
            cfg,
            SessionCommand::Pty {
                command: PtyCommand::Command("exec sleep 10".into()),
                size: win,
                env: vec![("TERM".into(), "xterm-256color".into())],
                cwd: None,
                user_drop: None,
            },
        )
        .await
        .unwrap();
    let mut att1 = registry.resume(sid, secret.clone(), 0).await.unwrap();
    assert!(att1.has_nested_socket());

    // Finding #2: raw PTY ClientBeacon rejected when OXSSH_NESTED_SOCK is bound & nested_passthrough=false.
    let mut ctrl_no_pt = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        initial_size: win,
        shell_assist_enabled: false,
        nested_passthrough_enabled: false,
        ..ShellAssistSessionConfig::default()
    });
    let _ = ctrl_no_pt.handle_nested_host_config_with_upstream(true, true, false, false);
    let raw_beacon = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 911,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: false,
        nested_passthrough_opt_in: false,
        hop_depth: 0,
    })
    .unwrap();
    let rejected = ctrl_no_pt.handle_pty_output(&raw_beacon, &att1).await;
    assert!(rejected.pty_writes.is_empty());
    assert!(rejected.upstream_messages.is_empty());
    assert!(!ctrl_no_pt.has_active_nested_session());

    // Finding #4: `allow_local_shell_assist(false)` & `allow_screen_diff(false)` enforce server policy!
    ctrl_no_pt.set_allow_screen_diff(false);
    assert!(!ctrl_no_pt.allows_screen_diff());
    let _ = ctrl_no_pt.set_allow_local_shell_assist(false);
    let _ = ctrl_no_pt.handle_config(true, false, 500);
    let hook = encode_apc_frame(&AnsiExtMessage::ShellHookHello {
        shell: ShellKind::Bash,
        shell_binary_path: None,
        cwd: None,
        prompt_epoch: 1,
        recent_history: vec!["blocked".into()],
    })
    .unwrap();
    let out_blocked_sa = ctrl_no_pt.handle_pty_output(&hook, &att1).await;
    assert!(out_blocked_sa.upstream_messages.is_empty());

    // Finding #5: socket hop with nested_passthrough=true + NestedFeatureQuery persists across reconnect!
    let mut ctrl1 = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        initial_size: win,
        shell_assist_enabled: false,
        nested_passthrough_enabled: true,
        ..ShellAssistSessionConfig::default()
    });
    let _ = ctrl1.handle_nested_host_config_with_upstream(true, false, true, false);

    let mut sock = tokio::net::UnixStream::connect(&sock_path).await.unwrap();
    let send_frame = |msg: &AnsiExtMessage| {
        let json = serde_json::to_vec(msg).unwrap();
        let mut frame = Vec::with_capacity(4 + json.len());
        frame.extend_from_slice(&(json.len() as u32).to_be_bytes());
        frame.extend_from_slice(&json);
        frame
    };
    for msg in [
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 801,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        AnsiExtMessage::NestedFeatureQuery { session_nonce: 801 },
        AnsiExtMessage::NestedSessionBegin {
            session_nonce: 802,
            hop_depth: 1,
            inner_shell_assist: true,
        },
    ] {
        sock.write_all(&send_frame(&msg)).await.unwrap();
    }
    sock.flush().await.unwrap();

    let mut seen = 0usize;
    timeout(Duration::from_secs(3), async {
        while seen < 3 {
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
                for (cid, reply) in out.nested_socket_replies {
                    att1.send_nested_reply(cid, serde_json::to_vec(&reply).unwrap())
                        .await
                        .unwrap();
                }
            }
        }
    })
    .await
    .expect("pump 3 socket frames");

    // Drain initial ServerAck + NestedOuterFeatures from inner socket.
    for _ in 0..2 {
        let mut hdr = [0u8; 4];
        sock.read_exact(&mut hdr).await.unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(hdr) as usize];
        sock.read_exact(&mut body).await.unwrap();
    }

    // Reconnect / attach: resync BEFORE handle_config(nested_passthrough=true)!
    att1.detach().await.unwrap();
    tokio::time::sleep(Duration::from_millis(40)).await;
    let att2 = registry.resume(sid, secret, 0).await.unwrap();
    let mut ctrl2 = ShellAssistController::new(ShellAssistSessionConfig {
        is_pty: true,
        initial_size: win,
        shell_assist_enabled: false,
        nested_passthrough_enabled: false,
        ..ShellAssistSessionConfig::default()
    });
    let _ = ctrl2.resync_nested_state_from_holder(&att2, true).await;
    let _ = ctrl2.handle_config(false, true, 500);

    // Live ~D push after reconnect MUST still emit NestedOuterFeatures to the restored socket hop!
    let push = ctrl2.set_local_screen_diff_active(true);
    assert!(
        push.nested_socket_replies.iter().any(|(_, m)| matches!(
            m,
            AnsiExtMessage::NestedOuterFeatures {
                session_nonce: 801,
                outer_screen_diff_active: true,
                ..
            }
        )),
        "live feature update after reconnect must push NestedOuterFeatures, got: {:?}",
        push.nested_socket_replies
    );

    // Deeper hop 802's HistorySync MUST still relay upstream after reconnect!
    let hist_payload = serde_json::to_vec(&AnsiExtMessage::HistorySync {
        epoch: 12,
        total_available: 1,
        entries: vec!["after-reconnect".into()],
        incremental: false,
    })
    .unwrap();
    let cid = push.nested_socket_replies[0].0;
    let relayed = ctrl2
        .handle_nested_socket_message(cid, &hist_payload, &att2)
        .await;
    assert!(
        relayed.upstream_messages.iter().any(|m| matches!(
            m,
            AnsiExtMessage::HistorySync { epoch: 12, .. }
        )),
        "restored deeper hop must keep relaying HistorySync after reconnect"
    );

    drop(sock);
    registry.terminate(sid).await.unwrap();
}
