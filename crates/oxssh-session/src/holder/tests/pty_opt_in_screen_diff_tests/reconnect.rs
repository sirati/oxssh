use super::*;

pub(super) async fn verify(
    registry2: &SessionRegistryHandle,
    sid: SessionId,
    secret: ResumeSecret,
    last_acked_offset: u64,
    discovered: &[SessionInfo],
) -> SessionAttachment {
    use oxssh_term::ClientScreenDecoder;

    // A legacy or unowned holder cannot be claimed even with the correct secret.
    assert_eq!(discovered[0].owner, None);
    let user = Some("alice");
    assert!(registry2.list_sessions_for(user).await.unwrap().is_empty());
    assert!(registry2.terminate_for(sid, user).await.is_err());
    assert!(matches!(
        registry2
            .verify_resume_secret_for(sid, secret.clone(), user)
            .await,
        Err(OxError::PermissionDenied(_))
    ));
    assert!(matches!(
        registry2.resume_for(sid, secret.clone(), 0, user).await,
        Err(OxError::PermissionDenied(_))
    ));

    // Live snapshot works over IPC even before attaching!
    let pre_attach_snap = registry2
        .snapshot_terminal(sid)
        .await
        .expect("registry snapshot over ipc")
        .expect("some snapshot");
    assert_eq!(pre_attach_snap.cols, 90);
    assert_eq!(pre_attach_snap.rows, 28);
    assert_eq!(pre_attach_snap.row_text(0), "OFFLINE_REPAINT_OK");
    assert_eq!(pre_attach_snap.row_text(1), "AFTER_IPC_RESTART");

    // Reattach over IPC, skip raw ring replay, opt into screen_diff with crisp full resync!
    let mut att2 = registry2
        .resume(sid, secret, last_acked_offset)
        .await
        .expect("resume over ipc");
    let _ = att2.take_replay_chunks();
    att2.set_screen_diff(true, true)
        .await
        .expect("set_screen_diff over ipc");

    let mut decoder2 = ClientScreenDecoder::new(WindowSize {
        cols: 90,
        rows: 28,
        pixel_width: 0,
        pixel_height: 0,
    });

    let resync_chunk = timeout(Duration::from_secs(3), async {
        match att2.next_event().await {
            Some(SessionEvent::ScreenDiff(chunk)) => chunk,
            other => panic!("expected ScreenDiff full_resync over IPC, got {other:?}"),
        }
    })
    .await
    .expect("receive IPC full_resync frame");

    assert!(resync_chunk.full_resync);
    let _ = decoder2
        .decode_bytes(&resync_chunk.payload)
        .expect("decode IPC full_resync");

    let server_snap2 = att2
        .snapshot_terminal()
        .await
        .expect("att2 snapshot over ipc")
        .expect("some snapshot");
    assert_eq!(
        decoder2.snapshot(),
        &server_snap2,
        "IPC reattached ClientScreenDecoder must match server TerminalMirror 100% identically!"
    );
    assert_eq!(decoder2.snapshot().row_text(0), "OFFLINE_REPAINT_OK");
    assert_eq!(decoder2.snapshot().row_text(1), "AFTER_IPC_RESTART");

    // Send live incremental update over IPC and verify convergence!
    assert!(
        att2.send_input(3, b"printf 'LIVE_DELTA_IPC\\r\\n'\n".to_vec())
            .await
            .expect("seq 3 over ipc")
    );
    timeout(Duration::from_secs(3), async {
        loop {
            if let Some(SessionEvent::ScreenDiff(chunk)) = att2.next_event().await {
                let _ = decoder2
                    .decode_bytes(&chunk.payload)
                    .expect("decode IPC incremental");
                if (0..decoder2.snapshot().rows)
                    .any(|r| decoder2.snapshot().row_text(r) == "LIVE_DELTA_IPC")
                {
                    break;
                }
            }
        }
    })
    .await
    .expect("receive incremental delta over IPC");

    while let Ok(Some(SessionEvent::ScreenDiff(chunk))) =
        timeout(Duration::from_millis(60), att2.next_event()).await
    {
        let _ = decoder2
            .decode_bytes(&chunk.payload)
            .expect("decode trailing ipc");
    }
    let server_snap3 = att2
        .snapshot_terminal()
        .await
        .expect("att2 final snapshot")
        .expect("some snapshot");
    assert_eq!(decoder2.snapshot(), &server_snap3);
    att2
}
