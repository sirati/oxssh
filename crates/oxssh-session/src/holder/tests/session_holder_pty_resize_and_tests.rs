use super::*;

#[cfg(unix)]
#[tokio::test]
async fn session_holder_pty_resize_and_takeover() {
    let cfg = SessionConfig::new("sh")
        .expect("cfg")
        .with_name("work-pty")
        .with_idle_timeout(Duration::from_secs(30));

    let registry = SessionRegistryHandle::spawn();
    let (info, _handle) = registry
        .create_session(
            cfg,
            SessionCommand::Pty {
                command: PtyCommand::Shell(Some(PathBuf::from("/bin/sh"))),
                size: WindowSize {
                    cols: 80,
                    rows: 24,
                    pixel_width: 0,
                    pixel_height: 0,
                },
                env: vec![
                    ("TERM".to_owned(), "xterm-256color".to_owned()),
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

    let mut att1 = registry
        .attach_by_name("work-pty", 0)
        .await
        .expect("attach by name 1");
    att1.resize(WindowSize {
        cols: 120,
        rows: 40,
        pixel_width: 0,
        pixel_height: 0,
    })
    .await
    .expect("resize pty");

    // Second machine attaches `--attach work-pty`: BOTH clients stay concurrently attached
    // and receive live output without displacing or disconnecting the first client!
    let mut att2 = registry
        .attach_by_name("work-pty", 0)
        .await
        .expect("concurrent attach by name");

    assert!(
        att2.send_input(1, b"echo MULTI_CLIENT_FROM_2\n".to_vec())
            .await
            .expect("input from client 2")
    );

    async fn wait_marker(att: &mut SessionAttachment, marker: &str) -> bool {
        let mut acc = Vec::new();
        while let Some(ev) = att.next_event().await {
            if let SessionEvent::Data(chunk) = ev {
                acc.extend_from_slice(&chunk.payload);
                if String::from_utf8_lossy(&acc).contains(marker) {
                    return true;
                }
            }
        }
        false
    }

    let (got1, got2) = timeout(Duration::from_secs(3), async {
        tokio::join!(
            wait_marker(&mut att1, "MULTI_CLIENT_FROM_2"),
            wait_marker(&mut att2, "MULTI_CLIENT_FROM_2"),
        )
    })
    .await
    .expect("both concurrent clients must receive output from client 2");
    assert!(
        got1,
        "first client must stay attached and receive live output"
    );
    assert!(got2, "second client must receive live output");

    // First client can STILL type concurrently (even with seq=1!) and both observe the output.
    assert!(
        att1.send_input(1, b"echo MULTI_CLIENT_FROM_1\n".to_vec())
            .await
            .expect("input from client 1")
    );

    let (got1b, got2b) = timeout(Duration::from_secs(3), async {
        tokio::join!(
            wait_marker(&mut att1, "MULTI_CLIENT_FROM_1"),
            wait_marker(&mut att2, "MULTI_CLIENT_FROM_1"),
        )
    })
    .await
    .expect("both concurrent clients must receive output from client 1");
    assert!(got1b, "first client must receive its own live output");
    assert!(got2b, "second client must receive client 1's live output");

    // Mixed mode: enable screen_diff on att2 while att1 remains raw; both keep working cleanly!
    att2.set_screen_diff(true, true)
        .await
        .expect("enable screen_diff on att2");
    assert!(
        att1.send_input(2, b"echo MIXED_MODE_OK\n".to_vec())
            .await
            .expect("input in mixed mode")
    );
    let saw_raw_on_att1 = timeout(
        Duration::from_secs(3),
        wait_marker(&mut att1, "MIXED_MODE_OK"),
    )
    .await
    .expect("att1 raw timeout");
    assert!(
        saw_raw_on_att1,
        "raw client must still receive raw Data bytes"
    );
    let saw_diff_on_att2 = timeout(Duration::from_secs(3), async {
        while let Some(ev) = att2.next_event().await {
            if matches!(ev, SessionEvent::ScreenDiff(_)) {
                return true;
            }
        }
        false
    })
    .await
    .expect("att2 diff timeout");
    assert!(
        saw_diff_on_att2,
        "screen_diff client must receive ScreenDiff frames"
    );

    // Detaching att1 must NOT disturb att2 or mark the session detached.
    att1.detach().await.expect("detach att1");
    let info_mid = registry
        .list_sessions()
        .await
        .expect("list sessions")
        .into_iter()
        .find(|s| s.session_id == info.session_id)
        .expect("session still listed");
    assert!(
        info_mid.attached,
        "session must remain attached while att2 is connected"
    );

    registry
        .terminate(info.session_id)
        .await
        .expect("terminate");
}

#[cfg(unix)]
#[tokio::test]
async fn holder_client_rejects_symlink_before_sending_secret() {
    let dir = std::env::temp_dir().join(format!("oxssh-{}", generate_session_id().unwrap()));
    create_private_dir(&dir).unwrap();
    let socket = dir.join("holder.sock");
    let alias = dir.join("alias.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    std::os::unix::fs::symlink(&socket, &alias).unwrap();
    assert!(matches!(
        timeout(
            Duration::from_secs(2),
            verify_secret_via_ipc(&alias, generate_resume_secret().unwrap()),
        )
        .await
        .expect("client must reject the alias before waiting for a response"),
        Err(OxError::PermissionDenied(_))
    ));
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    std::fs::remove_dir_all(dir).unwrap();
}
