#[cfg(unix)]
mod reconnect;

#[cfg(unix)]
use super::*;

#[cfg(unix)]
#[tokio::test]
async fn pty_opt_in_screen_diff_converges_handles_decrqm_and_survives_ipc_reconnect() {
    use oxssh_term::ClientScreenDecoder;

    let mut rnd = [0u8; 6];
    rand::rngs::OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
    let sessions_dir = std::env::temp_dir().join(format!("oxssh-sdiff-{}", hex::encode(rnd)));

    let init_size = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };

    let cfg = SessionConfig::new("screen-diff-pty")
        .expect("cfg")
        .with_name("sdiff-session")
        .with_ipc_dir(&sessions_dir)
        .with_idle_timeout(Duration::from_secs(30));
    let sid = cfg.session_id;
    let secret = cfg.resume_secret.clone();

    // Spawn a PTY running `/bin/sh` behind a persistent IPC-enabled SessionHolder.
    let (last_acked_offset, first_snapshot) = {
        let registry1 = SessionRegistryHandle::spawn();
        let (_info, _local) = registry1
            .create_session(
                cfg,
                SessionCommand::Pty {
                    command: PtyCommand::Shell(Some(PathBuf::from("/bin/sh"))),
                    size: init_size,
                    env: vec![
                        ("TERM".to_owned(), "xterm-256color".to_owned()),
                        ("PS1".to_owned(), "".to_owned()),
                        ("HISTFILE".to_owned(), "/dev/null".to_owned()),
                        ("HISTFILESIZE".to_owned(), "0".to_owned()),
                        ("SAVEHIST".to_owned(), "0".to_owned()),
                    ],
                    cwd: None,
                    user_drop: None,
                },
            )
            .await
            .expect("create pty session");

        let mut att1 = registry1
            .resume(sid, secret.clone(), 0)
            .await
            .expect("attach 1");

        // Opt into double-sided 2D motion-compensated screen diffs!
        let _ = att1.take_replay_chunks();
        att1.set_screen_diff(true, true)
            .await
            .expect("enable screen_diff");

        let mut decoder1 = ClientScreenDecoder::new(init_size);
        let mut saw_full_resync = false;
        let mut last_generation = 0u64;
        let mut last_offset = 0u64;

        // Verify raw PTY input bypasses client `seq` counter (so client seq 1 still succeeds!).
        att1.send_raw_pty_input(b"stty -echo\n".to_vec())
            .await
            .expect("send_raw_pty_input");

        // Run a synchronized-output (`?2026h`..`?2026l`) + DECRQM (`?2026$p`) check!
        let cmd = concat!(
            "stty raw -echo; ",
            "printf '\\033[?2026$p'; ",
            "r=$(dd bs=1 count=11 2>/dev/null | tr '\\033' 'E'); ",
            "stty sane -echo; ",
            "printf '\\033[?2026h\\033[2J\\033[H\\033[1;32mHEADER_LINE\\033[0m\\r\\nDECRQM=%s\\r\\nPHASE=1\\r\\n\\033[?2026l' \"$r\"\n"
        );
        assert!(
            att1.send_input(1, cmd.as_bytes().to_vec())
                .await
                .expect("seq 1 must not collide with send_raw_pty_input")
        );

        // Receive ScreenDiff frames until client decoder sees PHASE=1 and DECRQM reply.
        timeout(Duration::from_secs(5), async {
            loop {
                match att1.next_event().await {
                    Some(SessionEvent::ScreenDiff(chunk)) => {
                        assert!(chunk.generation > last_generation);
                        last_generation = chunk.generation;
                        last_offset = chunk.offset;
                        if chunk.full_resync {
                            saw_full_resync = true;
                        }

                        // Verify OxMessage::ScreenDiffFrame zstd roundtrip!
                        let ox = chunk.to_ox_message(true, 16);
                        let roundtrip = ScreenDiffChunk::from_ox_message(&ox, 1024 * 1024)
                            .expect("decode ox")
                            .expect("is ScreenDiffFrame");
                        assert_eq!(roundtrip, chunk);

                        let _local_ansi = decoder1
                            .decode_bytes(&chunk.payload)
                            .expect("decode MotionDiffFrame");

                        let snap = decoder1.snapshot();
                        let has_phase1 = (0..snap.rows).any(|r| snap.row_text(r) == "PHASE=1");
                        if has_phase1 {
                            break;
                        }
                    }
                    Some(SessionEvent::Data(_)) => {
                        panic!("must not emit raw SessionEvent::Data while screen_diff == true");
                    }
                    other => panic!("unexpected event {other:?}"),
                }
            }
        })
        .await
        .expect("client decoder must receive Phase 1 + DECRQM reply");

        assert!(
            saw_full_resync,
            "initial set_screen_diff(true, true) must send full_resync"
        );

        // Drain any trailing coalesced frame briefly before checking exact convergence.
        while let Ok(Some(SessionEvent::ScreenDiff(chunk))) =
            timeout(Duration::from_millis(60), att1.next_event()).await
        {
            last_offset = chunk.offset;
            let _ = decoder1
                .decode_bytes(&chunk.payload)
                .expect("decode trailing");
        }

        let server_snap1 = att1
            .snapshot_terminal()
            .await
            .expect("snapshot 1")
            .expect("PTY mirror present");
        assert_eq!(
            decoder1.snapshot(),
            &server_snap1,
            "client ScreenSnapshot must match server TerminalMirror 100% identically!"
        );
        assert_eq!(server_snap1.row_text(0), "HEADER_LINE");
        assert_eq!(
            server_snap1.row_text(1),
            "DECRQM=E[?2026;2$y",
            "SessionHolder must auto-reply DECRQM ?2026$p with \\x1b[?2026;2$y"
        );

        // Queue a resize + offline repaint that happens while disconnected across registry restart.
        let resized = WindowSize {
            cols: 90,
            rows: 28,
            pixel_width: 0,
            pixel_height: 0,
        };
        att1.resize(resized)
            .await
            .expect("resize while screen_diff active");
        let resize_frame = timeout(Duration::from_secs(2), async {
            loop {
                if let Some(SessionEvent::ScreenDiff(c)) = att1.next_event().await {
                    return c;
                }
            }
        })
        .await
        .expect("resize must trigger resync frame");
        assert!(resize_frame.full_resync);
        let _ = decoder1
            .decode_bytes(&resize_frame.payload)
            .expect("decode resize resync");
        assert_eq!(decoder1.snapshot().cols, 90);
        assert_eq!(decoder1.snapshot().rows, 28);

        assert!(
                att1.send_input(
                    2,
                    b"sleep 0.12; printf '\\033[2J\\033[HOFFLINE_REPAINT_OK\\r\\nAFTER_IPC_RESTART\\r\\n'\n"
                        .to_vec()
                )
                .await
                .expect("seq 2")
            );
        att1.detach().await.expect("detach 1");
        // Drop registry1 -> simulates oxsshd restarting while detached holder lives on!
        (last_offset, server_snap1)
    };
    let _ = first_snapshot;

    // Wait for offline repaint to finish while NO registry exists.
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Brand-new SessionRegistry discovers surviving holder over IPC!
    let registry2 = SessionRegistryHandle::spawn();
    let discovered = registry2
        .discover_surviving_sessions(&sessions_dir)
        .await
        .expect("discover surviving pty");
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].session_id, sid);

    let _attachment =
        reconnect::verify(&registry2, sid, secret, last_acked_offset, &discovered).await;

    registry2.terminate(sid).await.expect("terminate ipc");
    let _ = std::fs::remove_dir_all(&sessions_dir);
}
