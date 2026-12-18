use super::*;

#[test]
fn server_diff_engine_to_client_predictor_full_interactive_session() {
    let dims = size(60, 12);
    let mut server = ScreenDiffEngine::new(dims);
    let mut predictor = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Auto)
        .with_underline_predictions(true);
    let mut client_tty = TerminalMirror::new(dims);

    // 1. Server sends colored shell prompt.
    server.feed_pty_output(b"\x1b[1;32moxssh\x1b[0m$ ");
    let wire1 = server.render_diff().expect("prompt diff");
    client_tty.feed(&predictor.on_server_output(&wire1));
    assert_exact_match(&server.mirror().snapshot(), &client_tty.snapshot());

    // 2. User types 'e' on a high-latency link (80ms) -> epoch not yet confirmed -> 0 local bytes.
    assert!(predictor.on_user_input(1, b"e", 80.0, 0.0).is_empty());
    server.feed_pty_output(b"e");
    let wire2 = server.render_diff().expect("echo 'e'");
    client_tty.feed(&predictor.on_server_output(&wire2));
    assert!(predictor.is_epoch_confirmed());
    assert_exact_match(&server.mirror().snapshot(), &client_tty.snapshot());

    // 3. Epoch confirmed -> user types "cho hi" + backspace -> immediate local echo!
    let pred_bytes = predictor.on_user_input(2, b"cho hi!", 80.0, 0.0);
    assert!(!pred_bytes.is_empty());
    client_tty.feed(&pred_bytes);
    let pred_bs = predictor.on_user_input(3, b"\x7f", 80.0, 0.0);
    assert!(!pred_bs.is_empty());
    client_tty.feed(&pred_bs);
    assert_eq!(client_tty.snapshot().row_text(0), "oxssh$ echo hi");

    // 4. Server catches up via collapsed diff.
    server.feed_pty_output(b"cho hi!\x08 \x08");
    let wire3 = server.render_diff().expect("collapsed echo diff");
    client_tty.feed(&predictor.on_server_output(&wire3));
    assert_eq!(predictor.pending_count(), 0);
    assert!(predictor.rendered_overlays().is_empty());
    assert_exact_match(&server.mirror().snapshot(), &client_tty.snapshot());

    // 5. User hits Enter -> runs `sudo` -> server prints "Password: " -> zero leakage!
    assert!(predictor.on_user_input(4, b"\r", 80.0, 0.0).is_empty());
    server.feed_pty_output(b"\r\n[sudo] password: ");
    let wire4 = server.render_diff().expect("sudo prompt");
    client_tty.feed(&predictor.on_server_output(&wire4));
    assert!(!predictor.is_epoch_confirmed());
    assert!(
        predictor
            .on_user_input(5, b"hunter2\r", 120.0, 0.05)
            .is_empty()
    );

    // 6. Server enters alt-screen TUI -> predictor remains silent -> exits alt-screen.
    server.feed_pty_output("\x1b[?1049h\x1b[2;4H\x1b[38;2;255;100;0mTUI 漢字\x1b[0m".as_bytes());
    let wire5 = server.render_diff().expect("tui frame");
    client_tty.feed(&predictor.on_server_output(&wire5));
    assert!(client_tty.is_alt_screen());
    assert!(predictor.on_user_input(6, b"jjkk", 120.0, 0.05).is_empty());
    assert_exact_match(&server.mirror().snapshot(), &client_tty.snapshot());

    server.feed_pty_output(b"\x1b[?1049l\r\nDone\r\n\x1b[1;32moxssh\x1b[0m$ ");
    let wire6 = server.render_diff().expect("leave tui");
    client_tty.feed(&predictor.on_server_output(&wire6));
    assert!(!client_tty.is_alt_screen());
    assert_exact_match(&server.mirror().snapshot(), &client_tty.snapshot());
}

#[tokio::test]
async fn single_owner_tokio_actor_diff_and_predict_pipeline() {
    let dims = size(40, 8);
    let (pty_tx, mut pty_rx) = mpsc::channel::<Vec<u8>>(32);
    let (wire_tx, mut wire_rx) = mpsc::channel::<Vec<u8>>(32);

    // Server diff actor: owns ScreenDiffEngine exclusively (zero locks).
    let server_handle = tokio::spawn(async move {
        let mut engine = ScreenDiffEngine::new(dims);
        while let Some(chunk) = pty_rx.recv().await {
            engine.feed_pty_output(&chunk);
            if let Some(diff) = engine.render_diff()
                && wire_tx.send(diff).await.is_err()
            {
                break;
            }
        }
        engine.mirror().snapshot()
    });

    // Client predictor actor: owns LocalEchoPredictor + TerminalMirror exclusively (zero locks).
    let client_handle = tokio::spawn(async move {
        let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Auto);
        let mut tty = TerminalMirror::new(dims);
        while let Some(wire) = wire_rx.recv().await {
            let out = pred.on_server_output(&wire);
            tty.feed(&out);
        }
        tty.snapshot()
    });

    pty_tx
        .send(b"\x1b[36mactor-1\x1b[0m\r\n".to_vec())
        .await
        .unwrap();
    pty_tx
        .send("\x1b[1;33m日本語 OK\x1b[0m\r\n$ ".as_bytes().to_vec())
        .await
        .unwrap();
    drop(pty_tx);

    let server_snap = server_handle.await.unwrap();
    let client_snap = client_handle.await.unwrap();
    assert_exact_match(&server_snap, &client_snap);
}

#[test]
fn terminal_mirror_decrqm_2026_responder_idle_and_active() {
    let mut mirror = TerminalMirror::new(size(80, 24));
    assert!(!mirror.is_sync_output_active());
    assert_eq!(mirror.decrqm_2026_reply(), DECRQM_2026_IDLE_REPLY);

    // Query while idle -> `;2$y`.
    mirror.feed(b"\x1b[?2026$p");
    assert_eq!(
        mirror.take_pending_pty_replies(),
        vec![DECRQM_2026_IDLE_REPLY.to_vec()]
    );

    // Enter Mode 2026 and query while active (even split across chunks!) -> `;1$y`.
    mirror.feed(b"\x1b[?2026hhello\x1b[?2026");
    assert!(mirror.is_sync_output_active());
    assert!(mirror.take_pending_pty_replies().is_empty());
    mirror.feed(b"$p");
    assert_eq!(
        mirror.take_pending_pty_replies(),
        vec![DECRQM_2026_ACTIVE_REPLY.to_vec()]
    );

    // Leave Mode 2026 -> idle again (`;2$y`).
    mirror.feed(b"\x1b[?2026l\x1b[?2026$p");
    assert!(!mirror.is_sync_output_active());
    assert_eq!(
        mirror.take_pending_pty_replies(),
        vec![DECRQM_2026_IDLE_REPLY.to_vec()]
    );
}
