//! Regression tests for Audit 5A findings #3, #5, and #6 in `oxssh-client`.

use oxssh_shell::{AnsiExtMessage, BandwidthTier};

use super::super::audit_regressions::make_audit_opts;
use super::super::*;

fn win_sz(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

#[cfg(unix)]
#[tokio::test]
async fn audit5a_3_late_server_ack_over_socket_sends_nested_feature_query() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let base = std::env::temp_dir().join(format!("oxssh-audit5a-3-{:016x}", rand::random::<u64>()));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = base.join("nested.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        // Expect NestedFeatureQuery triggered by late ServerAck in handle_socket_message.
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).await.unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(hdr) as usize];
        s.read_exact(&mut body).await.unwrap();
        let query: AnsiExtMessage = serde_json::from_slice(&body).unwrap();
        assert_eq!(query, AnsiExtMessage::NestedFeatureQuery { session_nonce: 5301 });

        let reply = serde_json::to_vec(&AnsiExtMessage::NestedOuterFeatures {
            session_nonce: 5301,
            outer_screen_diff_active: false,
            outer_screen_diff_wanted: true,
            outer_predict_active: true,
            outer_shell_assist_active: false,
            outer_shell_assist_wanted: true,
            outer_opt_in: Some(true),
        })
        .unwrap();
        s.write_all(&(reply.len() as u32).to_be_bytes()).await.unwrap();
        s.write_all(&reply).await.unwrap();
        s.flush().await.unwrap();

        // Drain until client drops; duplicate ServerAck must NOT emit a second query.
        let mut extra = Vec::new();
        while s.read_exact(&mut hdr).await.is_ok() {
            let mut b = vec![0u8; u32::from_be_bytes(hdr) as usize];
            if s.read_exact(&mut b).await.is_err() {
                break;
            }
            extra.push(serde_json::from_slice::<AnsiExtMessage>(&b).unwrap());
        }
        extra
    });

    let guard = Arc::new(NestedEndGuard::new(false));
    let mut nested = NestedHopClient::with_nonce(true, false, win_sz(80, 24), None, 5301, guard);
    nested.sock = Some(
        nested_sock::NestedSockClient::connect_path(&sock_path)
            .await
            .expect("connect 0600 nested sock"),
    );

    // Simulate dormant initial handshake followed by a late ServerAck arriving over the socket.
    let _ = nested.handle_socket_message(AnsiExtMessage::NestedHostConfig {
        predict_active: false,
        screen_diff_active: false,
        shell_assist_active: false,
        upstream_screen_diff_active: false,
    });
    assert!(!nested.is_hosted() && !nested.outer_features_known);

    let late_ack = AnsiExtMessage::ServerAck {
        session_nonce: 5301,
        outer_opt_in: true,
        outer_cols: 80,
        outer_rows: 24,
        is_tmux_suspected: false,
        request_grid_probe: false,
        max_history: 1000,
        bandwidth_tier: BandwidthTier::Fast,
    };
    let ack_res = nested.handle_socket_message(late_ack.clone());
    assert!(ack_res.newly_hosted && nested.is_hosted());

    let feat_msg = tokio::time::timeout(Duration::from_secs(2), nested.recv_socket_msg())
        .await
        .expect("receive NestedOuterFeatures")
        .expect("socket open");
    let feat_res = nested.handle_socket_message(feat_msg);
    assert!(feat_res.outer_features_updated);
    assert!(nested.outer_features_known);
    assert!(!nested.outer_screen_diff_active() && nested.outer_screen_diff_wanted());
    assert!(nested.outer_shell_assist_wanted());

    // Duplicate ServerAck does not re-send NestedFeatureQuery.
    let dup_res = nested.handle_socket_message(late_ack);
    assert!(!dup_res.newly_hosted);
    drop(nested);

    let extra = server.await.unwrap();
    assert!(
        !extra
            .iter()
            .any(|m| matches!(m, AnsiExtMessage::NestedFeatureQuery { .. })),
        "duplicate ServerAck must not resend NestedFeatureQuery, got: {extra:?}"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn audit5a_5_open_alert_overlay_returns_false_on_narrow_terminal() {
    let (ev_tx, _ev_rx) = mpsc::channel::<OxSessionEvent>(8);

    // 1. screen_diff=no on a narrow 10x3 terminal (all 3 rows filled so no CPR defer).
    let opts_no = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
    let mut enh_no = InteractiveEnhanceState::new(&opts_no, win_sz(10, 3));
    enh_no
        .local_viewport_mirror
        .as_mut()
        .unwrap()
        .feed(b"r0\r\nr1\r\n$ ");
    let shown_no = enh_no
        .open_alert_overlay("Alert", "Narrow sd=no", &ev_tx)
        .unwrap();
    assert!(
        !shown_no,
        "narrow cols<12 terminal must return Ok(false) so caller falls back to stderr"
    );
    assert!(!enh_no.has_active_overlay() && enh_no.pending_cpr_overlay.is_none());
    assert!(!enh_no.alert_overlay.is_active() && enh_no.screen_decoder.is_none());

    // 2. screen_diff=yes on a narrow 10x3 terminal also returns Ok(false).
    let opts_yes = make_audit_opts(ScreenDiffMode::Yes, PredictiveEchoConfigMode::No, false, false);
    let mut enh_yes = InteractiveEnhanceState::new(&opts_yes, win_sz(10, 3));
    enh_yes.screen_diff_active = true;
    let mut engine = ScreenDiffEngine::new(win_sz(10, 3));
    engine.feed_pty_output(b"r0\r\nr1\r\n$ ");
    let bytes = oxssh_term::encode_motion_frame(&engine.render_motion_frame().unwrap());
    assert!(enh_yes.on_screen_diff_bytes(&bytes).unwrap());
    let shown_yes = enh_yes
        .open_alert_overlay("Alert", "Narrow sd=yes", &ev_tx)
        .unwrap();
    assert!(!shown_yes);
    assert!(!enh_yes.has_active_overlay() && !enh_yes.alert_overlay.is_active());
}

#[tokio::test]
async fn audit5a_6_update_and_move_floating_overlay_clear_dropped_state() {
    let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
    let mut enhance = InteractiveEnhanceState::new(&opts, win_sz(80, 24));
    let mut seed = String::new();
    for i in 0..24 {
        seed.push_str(&format!("line_{i:02}\r\n"));
    }
    enhance
        .local_viewport_mirror
        .as_mut()
        .unwrap()
        .feed(seed.as_bytes());
    let (ev_tx, _ev_rx) = mpsc::channel::<OxSessionEvent>(8);
    assert!(
        enhance
            .open_alert_overlay("Alert", "Active overlay", &ev_tx)
            .unwrap()
    );
    assert!(enhance.has_active_overlay() && enhance.alert_overlay.is_active());

    // Move works cleanly while active and updates alert anchor.
    enhance.move_floating_overlay(4, 3).unwrap();
    assert!(enhance.has_active_overlay());

    // Drop overlay directly on decoder so InteractiveEnhanceState holds stale alert/decoder state.
    let _ = enhance.screen_decoder.as_mut().unwrap().dismiss_overlay();
    assert!(!enhance.has_active_overlay() && enhance.alert_overlay.is_active());
    assert!(enhance.screen_decoder.is_some());

    // Calling update_floating_overlay while !has_active_overlay() && pending_cpr_overlay.is_none()
    // must clear ghost alert state, revert flash, and release the temporary screen_decoder.
    let updated_ov = enhance
        .alert_overlay
        .build_overlay(enhance.current_remote_modes());
    enhance.update_floating_overlay(updated_ov.clone()).unwrap();
    assert!(!enhance.alert_overlay.is_active());
    assert!(!enhance.alert_overlay.is_flash_active());
    assert!(enhance.screen_decoder.is_none());

    // Pending CPR overlay is preserved when update_floating_overlay runs before CPR completes.
    enhance.pending_cpr_overlay = Some(updated_ov.clone());
    enhance.update_floating_overlay(updated_ov).unwrap();
    assert!(enhance.pending_cpr_overlay.is_some());
}
