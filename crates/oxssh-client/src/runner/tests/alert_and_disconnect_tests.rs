use oxssh_term::TerminalModes;

use super::*;
use crate::forwards::ClientNotice;
use crate::overlay_input::{AlertDismissPhase, AlertInputAction};

fn alert_opts(screen_diff: ScreenDiffMode) -> PrimarySessionOptions {
    PrimarySessionOptions {
        command: None,
        is_subsystem: false,
        allocate_pty: true,
        stdin_null: false,
        escape_char: EscapeChar::default(),
        obscure_keystroke_timing: ObscureKeystrokeTiming::No,
        env_vars: Vec::new(),
        forward_agent: false,
        x11: None,
        persist_session: false,
        attach_name: None,
        saved_attach: None,
        zero_rtt: false,
        host: "alert-test".into(),
        quic_port: 22,
        screen_diff,
        predictive_echo: PredictiveEchoConfigMode::No,
        predict_underline: false,
        predict_threshold_ms: 40,
        shell_assist: false,
        shell_assist_max_history: 1000,
        nested_terminal_passthrough: false,
        tcp_companion: TcpCompanionMode::No,
    }
}

#[tokio::test]
async fn alert_modal_opens_in_place_without_screen_diff_and_cleans_up_mirror_and_flash() {
    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let opts = alert_opts(ScreenDiffMode::No);
    let mut enhance = InteractiveEnhanceState::new(&opts, win);
    assert!(enhance.local_viewport_mirror.is_some());
    assert_eq!(enhance.local_viewport_mirror.as_ref().unwrap().history_size(), 0);
    assert!(enhance.screen_decoder.is_none());

    // Feed raw PTY output in screen_diff=no mode (updates zero-scrollback viewport mirror).
    enhance
        .local_viewport_mirror
        .as_mut()
        .unwrap()
        .feed(b"alice@host:~$ echo hi\r\nhi\r\nalice@host:~$ ");

    // Open AlertModal via pure state + primed temporary local decoder (no test stdout ANSI spam).
    let remote_modes = enhance.current_remote_modes();
    assert!(!remote_modes.any_mouse());
    let dec = enhance
        .local_viewport_mirror
        .as_ref()
        .unwrap()
        .to_screen_decoder();
    enhance.screen_decoder = Some(dec);

    let eff = enhance.alert_overlay.open_or_update(
        "Forwarding reauthentication failed",
        "authentication rejected",
        remote_modes,
        Instant::now(),
        &enhance.overlay_cleanup,
    );
    assert!(eff.attention_ansi.starts_with(b"\x07"));
    assert!(eff.attention_ansi.ends_with(b"\x1b[?5h"));
    assert!(eff.arm_flash_timer.is_some());
    assert!(enhance.alert_overlay.is_flash_active());

    let paint = enhance
        .screen_decoder
        .as_mut()
        .unwrap()
        .show_overlay(eff.overlay, None);
    assert!(!paint.is_empty());
    assert_eq!(enhance.active_overlay_kind(), Some(OverlayKind::AlertModal));
    assert!(enhance.can_render_overlay_kind(OverlayKind::AlertModal));
    assert!(!enhance.can_render_floating_overlay());

    // Typing passes through immediately while in PassThrough phase.
    match enhance.alert_overlay.on_key_bytes(b"ls") {
        AlertInputAction::ForwardToRemote { bytes, .. } => assert_eq!(bytes, b"ls"),
        other => panic!("expected ForwardToRemote, got {other:?}"),
    }

    // Incoming raw PTY bytes while screen_diff=no + AlertModal open re-composite cleanly.
    let updated = enhance
        .local_viewport_mirror
        .as_mut()
        .unwrap()
        .feed_with_overlay(b"ls\r\nfile.txt\r\nalice@host:~$ ", enhance.screen_decoder.as_mut().unwrap());
    assert!(!updated.is_empty());

    // Dismissing AlertModal in screen_diff=no tears down the temporary local screen_decoder
    // while keeping flash revert available via revert_flash_ansi / take_teardown_ansi.
    enhance.alert_overlay.dismiss();
    let _ = enhance.screen_decoder.as_mut().unwrap().dismiss_overlay();
    enhance.screen_decoder = None;
    enhance
        .local_viewport_mirror
        .as_mut()
        .unwrap()
        .end_overlay_tracking();
    assert!(enhance.screen_decoder.is_none());
    assert!(!enhance.has_active_overlay());
    assert_eq!(enhance.alert_overlay.phase(), AlertDismissPhase::PassThrough);

    // Emergency teardown or explicit flash revert emits \x1b[?5l exactly once.
    let revert = enhance
        .alert_overlay
        .revert_flash_ansi(&enhance.overlay_cleanup);
    assert_eq!(revert, Some(b"\x1b[?5l".as_slice()));
    assert!(!enhance.alert_overlay.is_flash_active());
    assert!(
        enhance
            .alert_overlay
            .revert_flash_ansi(&enhance.overlay_cleanup)
            .is_none()
    );

    // Hosted nested hops must NEVER open floating alert overlays inside the outer terminal.
    enhance.nested_client.hosted_by_outer = true;
    assert!(!enhance.can_render_overlay_kind(OverlayKind::AlertModal));
    let (ev_tx, _ev_rx) = mpsc::channel::<OxSessionEvent>(8);
    assert!(!enhance.open_alert_overlay("Title", "Body", &ev_tx).unwrap());
}

#[test]
fn alert_modal_tracks_remote_mouse_mode_and_sanitizes_control_bytes() {
    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let opts = alert_opts(ScreenDiffMode::No);
    let mut enhance = InteractiveEnhanceState::new(&opts, win);
    enhance
        .local_viewport_mirror
        .as_mut()
        .unwrap()
        .feed(b"\x1b[?1000h\x1b[?1006h");
    let modes = enhance.current_remote_modes();
    assert!(modes.any_mouse());
    assert!(enhance.remote_mouse_active());

    let cleaned = sanitize_alert_text("bad\x1b[31mred\x07\r\nnext\tline");
    assert_eq!(cleaned, "bad[31mred\nnext\tline");

    let modes_off = TerminalModes::default();
    assert!(!modes_off.any_mouse());
}

#[tokio::test]
async fn forward_registry_notice_subscription_delivers_client_alerts() {
    let registry = ForwardRegistryActor::spawn(
        crate::forwards::ForwardConnector::DirectLocal,
        ForwardOptions::default(),
    );
    let mut rx = registry.subscribe_notices();
    registry.emit_notice(ClientNotice::error(
        "Forwarding reauthentication failed",
        "server rejected forward grant",
    ));
    let got = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .expect("receive notice")
        .expect("notice ok");
    assert_eq!(got.title, "Forwarding reauthentication failed");
    assert_eq!(got.message, "server rejected forward grant");
    let _ = registry.shutdown().await;
}

#[tokio::test]
async fn drain_disconnect_error_surfaces_quic_close_reason_with_queued_stdin_chunks() {
    // 1. Simulate stdin burst filling `writer_tx` + `pending_writes`, then `SessionWriter`
    //    exits with `WriteFailed` while QUIC reports a `ConnectionClose` reason.
    let (writer_tx, writer_rx) = mpsc::channel::<SessionWriteCmd>(1);
    let mut pending_writes = VecDeque::new();
    enqueue_write(
        &writer_tx,
        &mut pending_writes,
        SessionWriteCmd::Input {
            seq: 1,
            payload: vec![b'A'; 1024],
        },
    )
    .unwrap();
    enqueue_write(
        &writer_tx,
        &mut pending_writes,
        SessionWriteCmd::Input {
            seq: 2,
            payload: vec![b'B'; 1024],
        },
    )
    .unwrap();
    assert_eq!(pending_writes.len(), 1);

    let (event_tx, mut event_rx) = mpsc::channel::<OxSessionEvent>(16);
    event_tx.send(OxSessionEvent::AckTick).await.unwrap();
    event_tx
        .send(OxSessionEvent::WriteFailed(OxError::Transport(
            "stream write aborted by peer".into(),
        )))
        .await
        .unwrap();
    drop(writer_rx);

    // Enqueueing another stdin chunk hits closed writer_tx.
    let err_raw = enqueue_write(
        &writer_tx,
        &mut pending_writes,
        SessionWriteCmd::Input {
            seq: 3,
            payload: vec![b'C'; 1024],
        },
    )
    .unwrap_err();
    assert!(err_raw.to_string().contains("session writer closed"));

    // With a QUIC ConnectionClose reason, the close reason MUST be surfaced (not bare writer closed).
    let close = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
        error_code: quinn::VarInt::from_u32(42),
        reason: bytes::Bytes::from_static(b"mtu burst idle timeout"),
    });
    let surfaced = drain_disconnect_error(
        &mut event_rx,
        Some(close),
        OxError::Transport("session writer closed".into()),
    );
    let msg = surfaced.to_string();
    assert!(
        msg.contains("QUIC connection closed:") && msg.contains("mtu burst idle timeout"),
        "expected QUIC close reason to be surfaced, got: {msg}"
    );

    // 2. When `close_reason` is `None`, queued `WriteFailed` MUST still win over bare "session writer closed".
    let (event_tx2, mut event_rx2) = mpsc::channel::<OxSessionEvent>(8);
    event_tx2
        .send(OxSessionEvent::WriteFailed(OxError::Timeout(
            "timed out writing session input to QUIC stream".into(),
        )))
        .await
        .unwrap();
    let surfaced2 = drain_disconnect_error(
        &mut event_rx2,
        None,
        OxError::Transport("session writer closed".into()),
    );
    assert!(
        surfaced2
            .to_string()
            .contains("timed out writing session input to QUIC stream"),
        "expected queued WriteFailed error, got: {surfaced2}"
    );
}
