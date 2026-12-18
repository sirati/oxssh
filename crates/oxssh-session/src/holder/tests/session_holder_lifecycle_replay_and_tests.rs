use super::*;

#[cfg(unix)]
#[tokio::test]
async fn piped_processes_receive_only_session_environment() {
    let env = vec![("SESSION_VALUE".to_owned(), "selected".to_owned())];
    let script = r#"printf '%s' "${CARGO_MANIFEST_DIR-unset}:$SESSION_VALUE""#.to_owned();
    for cmd in [
        SessionCommand::Piped {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), script.clone()],
            env: env.clone(),
            cwd: None,
            user_drop: None,
        },
        SessionCommand::PipedShell {
            command: script,
            env,
            cwd: None,
            user_drop: None,
        },
    ] {
        let SessionProcess::Piped(child) = spawn_session_process(cmd).unwrap() else {
            panic!("expected piped child");
        };
        let output = child.wait_with_output().await.unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"unset:selected");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn session_holder_lifecycle_replay_and_input_seq_dedup() {
    let cfg = SessionConfig::new("sh")
        .expect("cfg")
        .with_name("dev-shell")
        .with_ring_capacity(64 * 1024)
        .with_idle_timeout(Duration::from_secs(30));
    let sid = cfg.session_id;
    let secret = cfg.resume_secret.clone();

    let holder = SessionHolder::spawn(
        cfg,
        SessionCommand::Piped {
            program: PathBuf::from("/bin/sh"),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            user_drop: None,
        },
    )
    .expect("spawn sh");

    // Wrong resume secret must be rejected.
    let wrong_secret = generate_resume_secret().expect("wrong secret");
    assert!(matches!(
        holder.resume(wrong_secret, 0).await,
        Err(OxError::AuthFailed(_))
    ));

    // 1. Attach client #1 and run initial command.
    let mut att1 = holder.resume(secret.clone(), 0).await.expect("attach 1");
    assert_eq!(att1.session_id(), sid);
    assert!(!att1.truncated());

    assert!(
        att1.send_input(1, b"echo BEFORE_DETACH\n".to_vec())
            .await
            .expect("send seq 1")
    );
    // Duplicate seq 1 immediately ignored!
    assert!(
        !att1
            .send_input(1, b"echo SHOULD_NOT_REPEAT\n".to_vec())
            .await
            .expect("dup seq 1")
    );

    let mut seen1 = Vec::new();
    let mut offset = 0u64;
    read_until_contains(&mut att1, "BEFORE_DETACH\n", &mut seen1, &mut offset).await;
    att1.send_ack(offset).await.expect("ack");

    // Queue a delayed command that will emit output WHILE client is disconnected!
    assert!(
        att1.send_input(2, b"sleep 0.15; echo WHILE_OFFLINE_12345\n".to_vec())
            .await
            .expect("send seq 2")
    );

    // 2. Disconnect client #1.
    let last_acked = offset;
    att1.detach().await.expect("detach 1");
    assert!(!holder.info().await.expect("info").attached);

    // Wait until shell emits output into the ring buffer while detached.
    timeout(Duration::from_secs(3), async {
        loop {
            let info = holder.info().await.expect("info");
            if info.current_offset > last_acked {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("shell should emit output while disconnected");

    // 3. Reconnect with `last_acked_offset` -> exact missed bytes replayed!
    let mut att2 = holder
        .resume(secret.clone(), last_acked)
        .await
        .expect("reattach 2");
    assert_eq!(att2.replay_from_offset(), last_acked);
    assert!(!att2.truncated());
    assert_eq!(att2.last_input_seq(), Some(2));

    let mut seen2 = Vec::new();
    let mut offset2 = last_acked;
    read_until_contains(&mut att2, "WHILE_OFFLINE_12345\n", &mut seen2, &mut offset2).await;
    assert_eq!(String::from_utf8_lossy(&seen2), "WHILE_OFFLINE_12345\n");

    // Retried seq 2 across reconnect MUST be ignored (no duplicate execution)!
    assert!(
        !att2
            .send_input(2, b"echo DUPLICATE_AFTER_RECONNECT\n".to_vec())
            .await
            .expect("retried seq 2")
    );

    // New seq 3 executes and exits with code 42.
    assert!(
        att2.send_input(3, b"echo FINAL_OK; exit 42\n".to_vec())
            .await
            .expect("seq 3")
    );
    read_until_contains(&mut att2, "FINAL_OK\n", &mut seen2, &mut offset2).await;
    assert!(
        !String::from_utf8_lossy(&seen2).contains("DUPLICATE_AFTER_RECONNECT"),
        "duplicate input seq must never be executed"
    );
    assert!(
        !String::from_utf8_lossy(&seen2).contains("SHOULD_NOT_REPEAT"),
        "duplicate seq 1 must never be executed"
    );

    // Expect clean ExitStatus(42).
    let exit_code = timeout(Duration::from_secs(3), async {
        loop {
            match att2.next_event().await {
                Some(SessionEvent::ExitStatus(code)) => return code,
                Some(SessionEvent::Data(_)) => continue,
                other => panic!("expected ExitStatus(42), got {other:?}"),
            }
        }
    })
    .await
    .expect("wait exit status");
    assert_eq!(exit_code, 42);

    let _ = att2.terminate().await;
}
