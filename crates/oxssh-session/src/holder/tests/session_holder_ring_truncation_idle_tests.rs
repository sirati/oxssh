use super::*;

#[cfg(unix)]
#[tokio::test]
async fn session_holder_ring_truncation_idle_timeout_and_signal() {
    let mut rnd = [0u8; 6];
    rand::rngs::OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
    let sessions_dir = std::env::temp_dir().join(format!("oxssh-idle-{}", hex::encode(rnd)));

    // Test 1: Ring truncation when offline output exceeds ring_capacity.
    let cfg = SessionConfig::new("trunc-test")
        .expect("cfg")
        .with_ring_capacity(16)
        .with_idle_timeout(Duration::from_millis(150))
        .with_ipc_dir(&sessions_dir);
    let sid = cfg.session_id;
    let secret = cfg.resume_secret.clone();

    let holder = SessionHolder::spawn(
        cfg,
        SessionCommand::PipedShell {
            command: "printf '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'; sleep 10".to_owned(),
            env: Vec::new(),
            cwd: None,
            user_drop: None,
        },
    )
    .expect("spawn trunc");

    timeout(Duration::from_secs(2), async {
        loop {
            if holder.info().await.expect("info").current_offset >= 36 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("output should reach ring");

    let mut att = holder.resume(secret, 0).await.expect("attach trunc");
    assert!(att.truncated());
    assert_eq!(att.replay_from_offset(), 20);
    let Some(SessionEvent::Data(chunk)) = att.next_event().await else {
        panic!("expected replayed data chunk");
    };
    assert_eq!(chunk.offset, 20);
    assert_eq!(chunk.payload, b"KLMNOPQRSTUVWXYZ");

    // Verify SessionDataChunk zstd OxMessage roundtrip.
    let big = SessionDataChunk {
        offset: 20,
        is_stderr: false,
        payload: b"repeated-terminal-output ".repeat(40),
    };
    let ox_msg = big.to_ox_message(true, 64);
    assert!(matches!(
        ox_msg,
        OxMessage::SessionData {
            compressed_zstd: true,
            ..
        }
    ));
    let decoded = SessionDataChunk::from_ox_message(&ox_msg, 64 * 1024)
        .expect("decode")
        .expect("some");
    assert_eq!(decoded, big);

    // Detach and let idle_timeout expire -> holder shuts down and removes socket!
    att.detach().await.expect("detach");
    let sock_path = session_ipc_path(&sessions_dir, sid);
    timeout(Duration::from_secs(2), async {
        while sock_path.exists() || holder.info().await.is_ok() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("holder and socket must clean up on idle timeout");

    // Verify `idle_timeout == Duration::ZERO` means NEVER expire while detached!
    let inf_cfg = SessionConfig::new("infinite-persist")
        .expect("cfg inf")
        .with_idle_timeout(Duration::ZERO);
    let inf_secret = inf_cfg.resume_secret.clone();
    let inf_holder = SessionHolder::spawn(
        inf_cfg,
        SessionCommand::PipedShell {
            command: "sleep 30".to_owned(),
            env: Vec::new(),
            cwd: None,
            user_drop: None,
        },
    )
    .expect("create infinite session");
    let att_inf = inf_holder
        .resume(inf_secret.clone(), 0)
        .await
        .expect("attach inf");
    att_inf.detach().await.expect("detach inf");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let att_inf2 = inf_holder
        .resume(inf_secret, 0)
        .await
        .expect("zero idle_timeout session must never expire while detached");
    att_inf2.terminate().await.expect("terminate inf");

    // Test 2: PTY signal delivery (`TERM`) cleanly terminates running child.
    let sig_cfg = SessionConfig::new("sig-test")
        .expect("cfg")
        .with_idle_timeout(Duration::from_secs(10));
    let sig_secret = sig_cfg.resume_secret.clone();
    let sig_holder = SessionHolder::spawn(
        sig_cfg,
        SessionCommand::Pty {
            command: PtyCommand::Command("sleep 30".to_owned()),
            size: WindowSize::default(),
            env: Vec::new(),
            cwd: None,
            user_drop: None,
        },
    )
    .expect("spawn pty sleep");

    let mut sig_att = sig_holder.resume(sig_secret, 0).await.expect("attach sig");
    tokio::time::sleep(Duration::from_millis(50)).await;
    sig_att.send_signal("TERM").await.expect("send TERM");
    let got_exit = timeout(Duration::from_secs(3), async {
        loop {
            match sig_att.next_event().await {
                Some(SessionEvent::ExitStatus(_)) => return true,
                Some(SessionEvent::Data(_)) => continue,
                _ => return false,
            }
        }
    })
    .await
    .expect("child must exit after SIGTERM");
    assert!(got_exit);
    let _ = sig_att.terminate().await;

    let _ = std::fs::remove_dir_all(&sessions_dir);
}

#[cfg(unix)]
#[tokio::test]
async fn pty_default_off_emits_raw_data_while_mirror_snapshot_stays_live() {
    let cfg = SessionConfig::new("pty-default-off")
        .expect("cfg")
        .with_idle_timeout(Duration::from_secs(30));
    let secret = cfg.resume_secret.clone();

    let holder = SessionHolder::spawn(
        cfg,
        SessionCommand::Pty {
            command: PtyCommand::Command(
                "printf '\\033[2J\\033[HRAW_DEFAULT_OFF_OK\\r\\n'; sleep 10".to_owned(),
            ),
            size: WindowSize {
                cols: 80,
                rows: 24,
                pixel_width: 0,
                pixel_height: 0,
            },
            env: vec![("TERM".to_owned(), "xterm-256color".to_owned())],
            cwd: None,
            user_drop: None,
        },
    )
    .expect("spawn pty");

    let mut att = holder.resume(secret, 0).await.expect("attach default");

    // Without calling `set_screen_diff(true, ..)`, ONLY raw `SessionEvent::Data` is emitted.
    let mut raw_acc = Vec::new();
    timeout(Duration::from_secs(3), async {
        while !String::from_utf8_lossy(&raw_acc).contains("RAW_DEFAULT_OFF_OK") {
            match att.next_event().await {
                Some(SessionEvent::Data(chunk)) => {
                    raw_acc.extend_from_slice(&chunk.payload);
                }
                Some(SessionEvent::ScreenDiff(_)) => {
                    panic!("screen_diff must be strictly OFF by default!");
                }
                other => panic!("unexpected event {other:?}"),
            }
        }
    })
    .await
    .expect("raw PTY output must arrive unchanged");

    // Even while screen_diff is OFF on the wire, server-side TerminalMirror stays live!
    let snap = att
        .snapshot_terminal()
        .await
        .expect("snapshot_terminal")
        .expect("PTY session must have TerminalMirror");
    assert_eq!(snap.cols, 80);
    assert_eq!(snap.rows, 24);
    assert_eq!(snap.row_text(0), "RAW_DEFAULT_OFF_OK");

    // Also verify piped sessions have NO terminal mirror and reject `set_screen_diff(true, ..)`.
    let pipe_cfg = SessionConfig::new("pipe-no-mirror")
        .expect("pipe cfg")
        .with_idle_timeout(Duration::from_secs(10));
    let pipe_secret = pipe_cfg.resume_secret.clone();
    let pipe_holder = SessionHolder::spawn(
        pipe_cfg,
        SessionCommand::PipedShell {
            command: "sleep 10".to_owned(),
            env: Vec::new(),
            cwd: None,
            user_drop: None,
        },
    )
    .expect("spawn piped");
    let pipe_att = pipe_holder
        .resume(pipe_secret, 0)
        .await
        .expect("attach piped");
    assert!(
        pipe_att
            .snapshot_terminal()
            .await
            .expect("snapshot piped")
            .is_none()
    );
    assert!(matches!(
        pipe_att.set_screen_diff(true, true).await,
        Err(OxError::Unsupported(_))
    ));

    let _ = pipe_att.terminate().await;
    let _ = att.terminate().await;
}
