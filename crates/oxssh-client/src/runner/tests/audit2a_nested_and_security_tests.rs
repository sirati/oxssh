//! Regression tests for Audit 2A findings #2, #3, #4, and #6 in `oxssh-client`.

use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, CompletionCandidate, NestedRelayState, ShellKind,
    encode_apc_frame, encode_tmux_passthrough_frame,
};

use super::audit_regressions::make_audit_opts;
use super::*;

#[test]
fn finding2_stderr_sanitizes_oxssh1_apc_and_tmux_dcs_across_all_transports() {
    let win = WindowSize::default();
    let apc = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 901,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let tmux_dcs = encode_tmux_passthrough_frame(&AnsiExtMessage::NestedAlert {
        session_nonce: 901,
        title: "spoof".into(),
        body: "spoof".into(),
    })
    .unwrap();
    let mut hostile = b"err-head:".to_vec();
    hostile.extend_from_slice(&apc);
    hostile.extend_from_slice(b":mid:");
    hostile.extend_from_slice(&tmux_dcs);
    hostile.extend_from_slice(b":err-tail");

    // 1. OxQuic transport (`InteractiveEnhanceState::sanitize_remote_stderr`).
    let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
    let mut enhance = InteractiveEnhanceState::new(&opts, win);
    assert!(enhance.stderr_sanitizer.is_some());
    assert_eq!(
        enhance.sanitize_remote_stderr(&hostile),
        b"err-head::mid::err-tail"
    );

    // 2 & 3. SSHv2 & SSH3 transports (`AnsiExtStreamParser` used by `Keyboard::sanitize_stderr_bytes`).
    let mut legacy_san = Some(AnsiExtStreamParser::new(true));
    let (legacy_clean, legacy_msgs) = legacy_san.as_mut().unwrap().feed(&hostile);
    assert_eq!(legacy_clean, b"err-head::mid::err-tail");
    assert_eq!(legacy_msgs.len(), 2);

    // 4. Mux slave transport (`mux_slave_session::input::sanitize_mux_stderr_bytes`).
    let (_out_san, mut mux_err_san) = mux_slave_session::input::new_mux_sanitizers(true);
    assert!(mux_err_san.is_some());
    assert_eq!(
        mux_slave_session::input::sanitize_mux_stderr_bytes(&hostile, &mut mux_err_san),
        b"err-head::mid::err-tail"
    );
}

#[test]
fn finding3_three_hop_jump1_on_jump2_off_target3_on_never_double_encodes_screen_diff() {
    let win = WindowSize::default();
    let outer_opts = make_audit_opts(ScreenDiffMode::Yes, PredictiveEchoConfigMode::No, false, false);
    let mut outer = InteractiveEnhanceState::new(&outer_opts, win);
    outer.screen_diff_active = true;

    // Jump1 has ScreenDiff ON and reports outer_screen_diff_active=true to inner1.
    let mut jump1 = NestedRelayState::new(false, 80, 24, 500);
    jump1.set_outer_coordination(true);
    jump1.set_local_screen_diff_active(true);
    jump1.set_outer_feature_intent(false, true, false);
    let _ = jump1.handle_inner_message_from(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 601,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: false,
            hop_depth: 0,
        },
        None,
        true,
    );
    let q1 = jump1.handle_inner_message_from(
        AnsiExtMessage::NestedFeatureQuery { session_nonce: 601 },
        None,
        true,
    );

    let inner1_opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
    let mut inner1 = InteractiveEnhanceState::new(&inner1_opts, win);
    inner1.nested_client = NestedHopClient::with_nonce(
        true,
        false,
        win,
        Some(15),
        601,
        Arc::new(NestedEndGuard::new(false)),
    );
    inner1.nested_client.hosted_by_outer = true;
    for msg in q1.reply_to_inner {
        let _ = inner1.nested_client.handle_socket_message(msg);
    }
    let _ = inner1.apply_nested_host_detected().unwrap();
    assert!(!inner1.screen_diff_active);

    // inner1 advertises `upstream_screen_diff_active: true` to Jump2!
    let cfg_to_jump2 = decode_shell_assist_payload(
        &inner1.encode_nested_host_config_payload().unwrap(),
    )
    .unwrap();
    assert_eq!(
        cfg_to_jump2,
        AnsiExtMessage::NestedHostConfig {
            predict_active: true,
            screen_diff_active: true,
            shell_assist_active: false,
            upstream_screen_diff_active: true,
        }
    );

    // Jump2 has ScreenDiff OFF locally, but receives `upstream_screen_diff_active = true` from inner1!
    let mut jump2 = NestedRelayState::new(false, 80, 24, 500);
    jump2.set_outer_coordination(true);
    jump2.set_local_screen_diff_active(false);
    jump2.set_upstream_screen_diff_active(true);
    jump2.set_outer_feature_intent(true, true, false);
    let _ = jump2.handle_inner_message_from(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 602,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: false,
            hop_depth: 0,
        },
        None,
        true,
    );
    let q2 = jump2.handle_inner_message_from(
        AnsiExtMessage::NestedFeatureQuery { session_nonce: 602 },
        None,
        true,
    );

    // inner2 connects to Target3 (which DOES support ScreenDiff) -> MUST NOT enable a second ScreenDiff!
    let inner2_opts = make_audit_opts(ScreenDiffMode::Yes, PredictiveEchoConfigMode::No, false, false);
    let mut inner2 = InteractiveEnhanceState::new(&inner2_opts, win);
    inner2.nested_client = NestedHopClient::with_nonce(
        true,
        false,
        win,
        Some(20),
        602,
        Arc::new(NestedEndGuard::new(false)),
    );
    inner2.nested_client.hosted_by_outer = true;
    for msg in q2.reply_to_inner {
        let _ = inner2.nested_client.handle_socket_message(msg);
    }
    let trans2 = inner2.apply_nested_host_detected().unwrap();
    assert!(trans2.disable_screen_diff && !trans2.enable_screen_diff);
    assert!(!inner2.screen_diff_active);
}

#[cfg(unix)]
#[tokio::test]
async fn finding4_and_6_hosted_caps_deepest_shell_assist_and_nested_sock_security() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixListener;

    // 1. Finding #4a: default-off hosted client respects server_screen_diff_disabled & server_shell_assist_disabled!
    let win = WindowSize::default();
    let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, true);
    let mut hosted = InteractiveEnhanceState::new(&opts, win);
    hosted.server_screen_diff_disabled = true;
    hosted.server_shell_assist_disabled = true;
    hosted.nested_client.hosted_by_outer = true;
    hosted.nested_client.outer_opt_in = true;
    hosted.nested_client.outer_screen_diff_active = false;
    hosted.nested_client.outer_screen_diff_wanted = true;
    hosted.nested_client.outer_shell_assist_wanted = true;
    let trans = hosted.apply_nested_host_detected().unwrap();
    assert!(!trans.enable_screen_diff && !trans.enable_shell_assist);
    assert!(!hosted.screen_diff_active && !hosted.shell_assist_enabled);

    // 2. Finding #4b: disabled Jump1 -> enabled Target2 ShellAssist refreshes opt-in over OXSSH_NESTED_SOCK!
    let base = std::env::temp_dir().join(format!("oxssh-f46-{:016x}", rand::random::<u64>()));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = base.join("nested.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let accept_task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).await.unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(hdr) as usize];
        s.read_exact(&mut body).await.unwrap();
        serde_json::from_slice::<AnsiExtMessage>(&body).unwrap()
    });

    let sock = nested_sock::NestedSockClient::connect_path(&sock_path)
        .await
        .expect("connect valid 0600 nested sock");
    let mut inner = InteractiveEnhanceState::new(&opts, win);
    inner.nested_client = NestedHopClient::with_nonce(
        true,
        false,
        win,
        None,
        701,
        Arc::new(NestedEndGuard::new(false)),
    );
    inner.nested_client.sock = Some(sock);
    inner.nested_client.hosted_by_outer = true;
    inner.nested_client.outer_opt_in = true;
    inner.nested_client.outer_shell_assist_wanted = true;
    let trans_sa = inner.apply_nested_host_detected().unwrap();
    assert!(trans_sa.enable_shell_assist && inner.shell_assist_enabled);

    let refreshed_beacon = accept_task.await.unwrap();
    assert!(matches!(
        refreshed_beacon,
        AnsiExtMessage::ClientBeacon {
            session_nonce: 701,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: true,
            ..
        }
    ));

    // Jump1 feeds refreshed beacon -> now relays Target2's HistorySync/Completion/Status upstream!
    let mut jump1 = NestedRelayState::new(true, 80, 24, 500);
    let _ = jump1.handle_inner_message_from(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 701,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        None,
        true,
    );
    let _ = jump1.handle_inner_message_from(refreshed_beacon, None, true);
    assert!(jump1.active_hop_shell_assist_opt_in());
    for msg in [
        AnsiExtMessage::HistorySync {
            epoch: 3,
            total_available: 1,
            entries: vec!["target2-ls".into()],
            incremental: false,
        },
        AnsiExtMessage::CompletionCacheUpdate {
            prefix: "cd ".into(),
            level: 1,
            is_filepath: true,
            candidates: vec![CompletionCandidate::new("src/")],
            exhausted: true,
        },
    ] {
        assert_eq!(jump1.handle_inner_message_from(msg, None, true).forward_upstream.len(), 1);
    }
    let _ = ShellKind::Bash;

    // 3. Finding #6: `connect_path` rejects symlink parent & symlink socket, and peer UID check!
    let euid = oxssh_platform::current_euid();
    assert!(nested_sock::is_trusted_nested_peer_uid(euid, euid));
    assert!(nested_sock::is_trusted_nested_peer_uid(0, euid));
    assert!(!nested_sock::is_trusted_nested_peer_uid(euid.wrapping_add(1).max(1), euid));

    let sym_dir = base.join("sym-parent");
    std::os::unix::fs::symlink(&base, &sym_dir).unwrap();
    assert!(
        nested_sock::NestedSockClient::connect_path(&sym_dir.join("nested.sock"))
            .await
            .is_none(),
        "symlink parent dir must be rejected"
    );
    let sym_sock = base.join("sym.sock");
    std::os::unix::fs::symlink(&sock_path, &sym_sock).unwrap();
    assert!(
        nested_sock::NestedSockClient::connect_path(&sym_sock)
            .await
            .is_none(),
        "symlink socket must be rejected"
    );

    let _ = std::fs::remove_dir_all(&base);
}
