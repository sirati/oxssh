//! Regression tests for Audit 2A findings #10 and #11 in `oxssh-client`.

use oxssh_term::{LocalEchoPredictor, PredictiveEchoMode, TerminalMirror};

use super::audit_regressions::make_audit_opts;
use super::*;
use crate::overlay_input::LegacyAlertState;

#[test]
fn finding10_legacy_alert_state_renders_in_place_resizes_and_cleans_up_without_polluting_predictor()
{
    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let cleanup = Arc::new(OverlayCleanupFlags::new());
    let mut alert = LegacyAlertState::new(win, Arc::clone(&cleanup));
    let mut pred = LocalEchoPredictor::new(win).with_mode(PredictiveEchoMode::Always);
    let mut local_term = TerminalMirror::new(win);

    // Seed remote output on an SSH2/SSH3 PTY session.
    let init = alert.on_stdout(b"alice@host:~$ ", Some(&mut pred));
    local_term.feed(&init);

    // Runtime forwarding alert arrives -> opens AlertModal in-place with BEL + reverse-video flash.
    let t0 = Instant::now();
    let open_ansi = alert.open_alert(
        "Forwarding failed",
        "port 8080 bind refused",
        false,
        t0,
        Some(&mut pred),
    );
    assert!(open_ansi.starts_with(b"\x07\x1b[?5h"));
    assert!(alert.has_active_overlay());
    local_term.feed(&open_ansi);

    // Typing passes through in PassThrough phase while remote output updates behind the overlay.
    let typed = alert.filter_input(b"echo ok", t0 + Duration::from_millis(50), Some(&mut pred));
    assert_eq!(typed.remaining, b"echo ok");
    let live = alert.on_stdout(b"echo ok\r\nok\r\nalice@host:~$ ", Some(&mut pred));
    local_term.feed(&live);

    // Predictor's confirmed mirror must contain ZERO overlay box characters!
    let snap = pred.confirmed().snapshot();
    let confirmed_text: String = (0..snap.rows)
        .map(|r| snap.row_text(r))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(!confirmed_text.contains('┌') && !confirmed_text.contains("Forwarding failed"));

    // Resize taller and shorter while AlertModal is open MUST NOT panic!
    let grow = alert.on_resize(
        WindowSize {
            cols: 80,
            rows: 30,
            pixel_width: 0,
            pixel_height: 0,
        },
        Some(&mut pred),
    );
    assert!(!grow.is_empty());
    let shrink = alert.on_resize(
        WindowSize {
            cols: 80,
            rows: 16,
            pixel_width: 0,
            pixel_height: 0,
        },
        Some(&mut pred),
    );
    assert!(!shrink.is_empty());

    // 300ms flash timer reverts \x1b[?5l; 1000ms idle timer transitions to ReadyToDismiss!
    let (flash_out, _) = alert.poll_timers(t0 + Duration::from_millis(350), Some(&mut pred));
    assert!(flash_out.windows(b"\x1b[?5l".len()).any(|w| w == b"\x1b[?5l"));
    let (idle_out, _) = alert.poll_timers(t0 + Duration::from_millis(1200), Some(&mut pred));
    assert!(!idle_out.is_empty());

    // Any key now dismisses the alert cleanly and requests escape line-start reset.
    let dismissed = alert.filter_input(b" ", t0 + Duration::from_millis(1250), Some(&mut pred));
    assert!(dismissed.remaining.is_empty() && dismissed.reset_escape_line_start);
    assert!(!alert.has_active_overlay() && !alert.is_alert_active());
}

#[cfg(unix)]
#[tokio::test]
async fn finding10_hosted_hop_relays_nested_alert_over_socket_to_outermost_client() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixListener;

    let base = std::env::temp_dir().join(format!("oxssh-nalert-{:016x}", rand::random::<u64>()));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = base.join("nested.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let server_task = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).await.unwrap();
        let mut body = vec![0u8; u32::from_be_bytes(hdr) as usize];
        s.read_exact(&mut body).await.unwrap();
        serde_json::from_slice::<AnsiExtMessage>(&body).unwrap()
    });

    let win = WindowSize::default();
    let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
    let mut inner = InteractiveEnhanceState::new(&opts, win);
    inner.nested_client = NestedHopClient::with_nonce(
        true,
        false,
        win,
        None,
        812,
        Arc::new(NestedEndGuard::new(false)),
    );
    inner.nested_client.sock = Some(
        nested_sock::NestedSockClient::connect_path(&sock_path)
            .await
            .expect("connect nested sock"),
    );
    inner.nested_client.hosted_by_outer = true;
    assert!(
        inner
            .nested_client
            .send_nested_alert("Forward failed".into(), "permission denied".into())
    );

    let wire_alert = server_task.await.unwrap();
    assert!(matches!(
        wire_alert,
        AnsiExtMessage::NestedAlert {
            session_nonce: 812,
            ref title,
            ref body,
        } if title == "Forward failed" && body == "permission denied"
    ));

    // Outermost client accepts alert only for registered hop nonce (rejects spoofed unknown nonce).
    let mut outer = InteractiveEnhanceState::new(&opts, win);
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::NestedSessionBegin {
            session_nonce: 812,
            hop_depth: 1,
            inner_shell_assist: false,
        },
        5.0,
        0.0,
    );
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::NestedAlert {
            session_nonce: 999,
            title: "spoof".into(),
            body: "spoof".into(),
        },
        5.0,
        0.0,
    );
    assert!(outer.nested_downstream.pending_alerts.is_empty());

    let _ = outer.on_shell_assist_message_with_metrics(&wire_alert, 5.0, 0.0);
    assert_eq!(
        outer.nested_downstream.pending_alerts,
        vec![("Forward failed".to_owned(), "permission denied".to_owned())]
    );

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn finding11_writer_closed_drains_queued_data_exit_status_and_error_notice_and_surfaces_eof_close()
{
    let close = quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
        error_code: quinn::VarInt::from_u32(7),
        reason: bytes::Bytes::from_static(b"peer reset"),
    });

    // 1. Trailing SessionData + ExitStatus(42) queued behind WriteFailed MUST NOT be masked!
    let (tx, mut rx) = mpsc::channel::<OxSessionEvent>(16);
    tx.send(OxSessionEvent::WriteFailed(OxError::Transport(
        "stream stopped".into(),
    )))
    .await
    .unwrap();
    tx.send(OxSessionEvent::RemoteMessage(Ok(Some(
        OxMessage::SessionData {
            offset: 0,
            is_stderr: false,
            compressed_zstd: false,
            payload: b"trailing-stdout\n".to_vec(),
        },
    ))))
    .await
    .unwrap();
    tx.send(OxSessionEvent::RemoteMessage(Ok(Some(
        OxMessage::ExitStatus { code: 42 },
    ))))
    .await
    .unwrap();

    let mut delivered = Vec::new();
    let drained = drain_writer_closed_events(
        &mut rx,
        Some(close.clone()),
        OxError::Transport("session writer closed".into()),
        |msg| match msg {
            OxMessage::SessionData { payload, .. } => {
                delivered.extend_from_slice(&payload);
                Ok(None)
            }
            OxMessage::ExitStatus { code } => Ok(Some(OxIoOutcome::Exited(code))),
            _ => Ok(None),
        },
    );
    assert_eq!(delivered, b"trailing-stdout\n");
    assert!(matches!(
        drained,
        WriterClosedDrain::Outcome(outcome) if matches!(*outcome, OxIoOutcome::Exited(42))
    ));

    // 2. Queued ErrorNotice MUST surface as ProtocolError rather than "session writer closed"!
    let (tx2, mut rx2) = mpsc::channel::<OxSessionEvent>(8);
    tx2.send(OxSessionEvent::RemoteMessage(Ok(Some(
        OxMessage::ErrorNotice {
            code: 500,
            message: "exec failed".into(),
        },
    ))))
    .await
    .unwrap();
    let drained_err = drain_writer_closed_events(
        &mut rx2,
        None,
        OxError::Transport("session writer closed".into()),
        |msg| match msg {
            OxMessage::ErrorNotice { code, message } => {
                Err(OxError::Protocol(format!("server error ({code}): {message}")))
            }
            _ => Ok(None),
        },
    );
    assert!(matches!(
        drained_err,
        WriterClosedDrain::ProtocolError(OxError::Protocol(ref s)) if s.contains("exec failed")
    ));

    // 3. `event_rx` EOF with `close_reason().is_some()` MUST return Err on `!persist_session`!
    let err_non_persist = match handle_event_channel_closed(Some(close.clone()), false) {
        Err(err) => err,
        Ok(_) => panic!("non-persist session with close_reason must return Err, not Exited(0)"),
    };
    assert!(err_non_persist.to_string().contains("peer reset"));

    let reconnect_persist = handle_event_channel_closed(Some(close), true).unwrap();
    assert!(matches!(
        reconnect_persist,
        Some(OxIoOutcome::ReconnectNeeded { .. })
    ));
    let clean_eof = handle_event_channel_closed(None, false).unwrap();
    assert!(matches!(clean_eof, Some(OxIoOutcome::Exited(0))));
}
