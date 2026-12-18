use super::*;

#[cfg(unix)]
#[tokio::test]
async fn probe_suppressed_output_is_isolated_from_ring_buffer_and_client_stream() {
    let init_size = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let cfg = SessionConfig::new("probe-isolation")
        .expect("cfg")
        .with_idle_timeout(Duration::from_secs(30));
    let secret = cfg.resume_secret.clone();

    let holder = SessionHolder::spawn(
        cfg,
        SessionCommand::Pty {
            // Drive a real PTY without an interactive shell emitting
            // asynchronous bracketed-paste toggles between test markers.
            command: PtyCommand::Exec {
                program: "/bin/sh".into(),
                args: vec![
                    "-c".into(),
                    r#"stty -echo || exit 1
                           while IFS= read -r line; do printf '%b' "$line"; done"#
                        .into(),
                ],
            },
            size: init_size,
            env: vec![("TERM".to_owned(), "xterm-256color".to_owned())],
            cwd: None,
            user_drop: None,
        },
    )
    .expect("spawn pty");

    let mut att1 = holder.resume(secret.clone(), 0).await.expect("attach 1");
    let _ = att1.take_replay_chunks();

    att1.send_raw_pty_input(b"VISIBLE_BEFORE\\n\n".to_vec())
        .await
        .expect("visible before");
    let mut before_acc = Vec::new();
    timeout(Duration::from_secs(3), async {
        while !String::from_utf8_lossy(&before_acc).contains("VISIBLE_BEFORE\r\n") {
            match att1.next_event().await {
                Some(SessionEvent::Data(chunk)) => before_acc.extend_from_slice(&chunk.payload),
                other => panic!("unexpected event before probe: {other:?}"),
            }
        }
    })
    .await
    .expect("receive VISIBLE_BEFORE");

    // Drain any tiny trailing chunk before snapshotting ring offset.
    while let Ok(Some(SessionEvent::Data(chunk))) =
        timeout(Duration::from_millis(40), att1.next_event()).await
    {
        before_acc.extend_from_slice(&chunk.payload);
    }

    let offset_before = holder.info().await.expect("info before").current_offset;
    assert!(offset_before > 0);

    // Enter probe suppression: output must ONLY arrive via `ProbePtyBytes`, never touch
    // `OutputRingBuffer`, and never emit `Data` or `ScreenDiff`.
    att1.set_probe_suppression(true)
        .await
        .expect("enable probe suppression");
    att1.send_raw_pty_input(b"PROBE_SECRET_MARKER_9911\n".to_vec())
        .await
        .expect("send probe output");

    let mut probe_acc = Vec::new();
    timeout(Duration::from_secs(3), async {
        while !String::from_utf8_lossy(&probe_acc).contains("PROBE_SECRET_MARKER_9911") {
            match att1.next_event().await {
                Some(SessionEvent::ProbePtyBytes(bytes)) => probe_acc.extend_from_slice(&bytes),
                Some(SessionEvent::Data(chunk)) => {
                    panic!("probe_suppressed leaked raw Data: {chunk:?}");
                }
                Some(SessionEvent::ScreenDiff(chunk)) => {
                    panic!("probe_suppressed leaked ScreenDiff: {chunk:?}");
                }
                other => panic!("unexpected event during probe suppression: {other:?}"),
            }
        }
    })
    .await
    .expect("receive ProbePtyBytes");

    let offset_during = holder.info().await.expect("info during").current_offset;
    assert_eq!(
        offset_during, offset_before,
        "OutputRingBuffer current_offset must not advance while probe_suppressed == true"
    );

    // Server-side virtual terminal mirror must still be updated with probe bytes.
    let snap_during = att1
        .snapshot_terminal()
        .await
        .expect("snapshot during")
        .expect("PTY mirror present");
    assert!(
        (0..snap_during.rows).any(|r| snap_during.row_text(r).contains("PROBE_SECRET_MARKER_9911")),
        "server screen mirror should reflect probe output while suppressed"
    );

    // Exit probe suppression and emit a second visible marker.
    att1.set_probe_suppression(false)
        .await
        .expect("disable probe suppression");
    att1.send_raw_pty_input(b"\\nVISIBLE_AFTER\\n\n".to_vec())
        .await
        .expect("visible after");

    let mut after_acc = Vec::new();
    timeout(Duration::from_secs(3), async {
        while !String::from_utf8_lossy(&after_acc).contains("VISIBLE_AFTER\r\n") {
            match att1.next_event().await {
                Some(SessionEvent::Data(chunk)) => after_acc.extend_from_slice(&chunk.payload),
                other => panic!("unexpected event after probe: {other:?}"),
            }
        }
    })
    .await
    .expect("receive VISIBLE_AFTER");

    // Reconnect from offset 0 and verify replay chunks NEVER contain suppressed probe bytes!
    att1.detach().await.expect("detach 1");
    let mut att2 = holder.resume(secret, 0).await.expect("resume from 0");
    let replay: Vec<u8> = att2
        .take_replay_chunks()
        .into_iter()
        .flat_map(|c| c.payload)
        .collect();
    let replay_text = String::from_utf8_lossy(&replay);
    assert!(
        replay_text.contains("VISIBLE_BEFORE"),
        "replay missing VISIBLE_BEFORE: {replay_text:?}"
    );
    assert!(
        replay_text.contains("VISIBLE_AFTER"),
        "replay missing VISIBLE_AFTER: {replay_text:?}"
    );
    assert!(
        !replay_text.contains("PROBE_SECRET_MARKER_9911"),
        "replay leaked suppressed probe bytes: {replay_text:?}"
    );

    // Also verify `screen_diff == true` probe suppression: no ScreenDiff/Data emitted during
    // probe, ring offset stays frozen, and probe finish never forces `full_resync`.
    att2.set_screen_diff(true, true)
        .await
        .expect("enable screen_diff");
    let _initial_resync = timeout(Duration::from_secs(2), async {
        loop {
            if let Some(SessionEvent::ScreenDiff(chunk)) = att2.next_event().await {
                return chunk;
            }
        }
    })
    .await
    .expect("initial screen_diff resync");

    let offset_sdiff = holder.info().await.expect("info sdiff").current_offset;
    att2.set_probe_suppression(true)
        .await
        .expect("enable probe suppression in screen_diff");
    att2.send_raw_pty_input(b"PROBE_SDIFF_SECRET_7722\\r\\033[2K\n".to_vec())
        .await
        .expect("send sdiff probe");

    let mut sdiff_probe_acc = Vec::new();
    timeout(Duration::from_secs(3), async {
        while !String::from_utf8_lossy(&sdiff_probe_acc).contains("\x1b[2K") {
            match att2.next_event().await {
                Some(SessionEvent::ProbePtyBytes(bytes)) => {
                    sdiff_probe_acc.extend_from_slice(&bytes);
                }
                Some(SessionEvent::Data(chunk)) => {
                    panic!("screen_diff probe leaked Data: {chunk:?}");
                }
                Some(SessionEvent::ScreenDiff(chunk)) => {
                    panic!("screen_diff probe leaked ScreenDiff: {chunk:?}");
                }
                other => panic!("unexpected event in screen_diff probe: {other:?}"),
            }
        }
    })
    .await
    .expect("receive screen_diff ProbePtyBytes");

    assert!(
        String::from_utf8_lossy(&sdiff_probe_acc).contains("PROBE_SDIFF_SECRET_7722"),
        "ProbePtyBytes missing sdiff marker"
    );
    assert_eq!(
        holder
            .info()
            .await
            .expect("info sdiff after")
            .current_offset,
        offset_sdiff,
        "ring offset must stay frozen during screen_diff probe suppression"
    );

    att2.set_probe_suppression(false)
        .await
        .expect("disable probe suppression in screen_diff");
    if let Ok(Some(SessionEvent::ScreenDiff(chunk))) =
        timeout(Duration::from_millis(120), att2.next_event()).await
    {
        assert!(
            !chunk.full_resync,
            "disabling probe suppression must never trigger emit_full_resync_screen_diff"
        );
    }

    att2.terminate().await.expect("terminate");
}
