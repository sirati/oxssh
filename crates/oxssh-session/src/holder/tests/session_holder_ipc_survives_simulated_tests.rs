use super::*;

#[cfg(unix)]
#[tokio::test]
async fn session_holder_ipc_survives_simulated_registry_restart() {
    use std::os::unix::fs::PermissionsExt;

    let mut rnd = [0u8; 6];
    rand::rngs::OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
    let sessions_dir = std::env::temp_dir().join(format!("oxssh-sess-{}", hex::encode(rnd)));

    let mut cfg = SessionConfig::new("sh")
        .expect("cfg")
        .with_name("survive-restart")
        .with_ipc_dir(&sessions_dir)
        .with_idle_timeout(Duration::from_secs(30));
    cfg.owner = Some("alice".into());
    let sid = cfg.session_id;
    let secret = cfg.resume_secret.clone();

    // Daemon #1 spawns session holder with IPC socket.
    let last_acked = {
        let registry1 = SessionRegistryHandle::spawn();
        let (info, _local_handle) = registry1
            .create_session(
                cfg,
                SessionCommand::Piped {
                    program: PathBuf::from("/bin/sh"),
                    args: Vec::new(),
                    env: Vec::new(),
                    cwd: None,
                    user_drop: None,
                },
            )
            .await
            .expect("create session");

        let sock_path = info.ipc_path.as_ref().expect("ipc_path");
        assert!(sock_path.exists());
        let dir_mode = std::fs::metadata(&sessions_dir)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "sessions dir must be 0700");
        let sock_mode = std::fs::metadata(sock_path)
            .expect("sock meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600, "session socket must be 0600");

        let mut att1 = registry1
            .resume(sid, secret.clone(), 0)
            .await
            .expect("attach 1");
        assert!(
            att1.send_input(1, b"echo BEFORE_RESTART\n".to_vec())
                .await
                .expect("send 1")
        );

        let mut acc = Vec::new();
        let mut offset = 0u64;
        read_until_contains(&mut att1, "BEFORE_RESTART\n", &mut acc, &mut offset).await;
        att1.send_ack(offset).await.expect("ack");

        // Schedule output that will arrive while daemon #1 is gone.
        assert!(
            att1.send_input(2, b"sleep 0.12; echo SURVIVED_OXSSHD_RESTART\n".to_vec())
                .await
                .expect("send 2")
        );
        att1.detach().await.expect("detach 1");
        // Drop registry1 and _local_handle -> simulates oxsshd restarting!
        offset
    };

    // Wait for delayed command to emit output while NO registry exists.
    tokio::time::sleep(Duration::from_millis(250)).await;

    // Daemon #2 starts up with a completely fresh SessionRegistry and discovers
    // the surviving session holder via its IPC socket!
    let registry2 = SessionRegistryHandle::spawn();
    let discovered = registry2
        .discover_surviving_sessions(&sessions_dir)
        .await
        .expect("discover");
    assert_eq!(discovered.len(), 1);
    assert_eq!(discovered[0].session_id, sid);
    assert_eq!(discovered[0].name.as_deref(), Some("survive-restart"));
    assert!(!discovered[0].attached);

    assert_eq!(discovered[0].owner.as_deref(), Some("alice"));
    let bob = Some("bob");
    assert!(registry2.list_sessions_for(bob).await.unwrap().is_empty());
    assert!(registry2.terminate_for(sid, bob).await.is_err());
    assert!(matches!(
        registry2
            .verify_resume_secret_for(sid, secret.clone(), bob)
            .await,
        Err(OxError::PermissionDenied(_))
    ));
    assert!(matches!(
        registry2
            .resume_for(sid, secret.clone(), last_acked, bob)
            .await,
        Err(OxError::PermissionDenied(_))
    ));
    let alice = Some("alice");
    let listed = registry2.list_sessions_for(alice).await.expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].session_id, sid);

    // Wrong secret rejected even over IPC!
    let bad_secret = generate_resume_secret().expect("bad");
    assert!(matches!(
        registry2.resume(sid, bad_secret, last_acked).await,
        Err(OxError::AuthFailed(_))
    ));

    // Reattach via new registry over IPC and verify exact missed bytes replayed!
    let mut att2 = registry2
        .resume_for(sid, secret, last_acked, alice)
        .await
        .expect("resume over IPC");
    assert_eq!(att2.replay_from_offset(), last_acked);
    assert!(!att2.truncated());
    assert_eq!(att2.last_input_seq(), Some(2));

    let mut seen2 = Vec::new();
    let mut offset2 = last_acked;
    read_until_contains(
        &mut att2,
        "SURVIVED_OXSSHD_RESTART\n",
        &mut seen2,
        &mut offset2,
    )
    .await;
    assert_eq!(String::from_utf8_lossy(&seen2), "SURVIVED_OXSSHD_RESTART\n");

    // Duplicate seq 2 over IPC is still deduplicated!
    assert!(
        !att2
            .send_input(2, b"echo DUP_OVER_IPC\n".to_vec())
            .await
            .expect("dup over ipc")
    );

    // Live command over IPC works seamlessly!
    assert!(
        att2.send_input(3, b"echo LIVE_POST_RESTART\n".to_vec())
            .await
            .expect("live cmd")
    );
    read_until_contains(&mut att2, "LIVE_POST_RESTART\n", &mut seen2, &mut offset2).await;
    assert!(!String::from_utf8_lossy(&seen2).contains("DUP_OVER_IPC"));

    // Terminate over IPC and confirm socket is cleaned up.
    registry2
        .terminate_for(sid, alice)
        .await
        .expect("terminate via ipc");
    let sock_path = session_ipc_path(&sessions_dir, sid);
    timeout(Duration::from_secs(2), async {
        while sock_path.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("socket file must be removed once holder exits");

    let _ = std::fs::remove_dir_all(&sessions_dir);
}

#[cfg(unix)]
#[tokio::test]
async fn session_holder_exits_while_disconnected_and_replays_output_plus_exit_code() {
    let cfg = SessionConfig::new("short-job")
        .expect("cfg")
        .with_ring_capacity(1024)
        .with_idle_timeout(Duration::from_secs(30));
    let secret = cfg.resume_secret.clone();

    let holder = SessionHolder::spawn(
        cfg,
        SessionCommand::PipedShell {
            command: "sleep 0.1; echo STDOUT_LINE; echo STDERR_LINE >&2; exit 7".to_owned(),
            env: Vec::new(),
            cwd: None,
            user_drop: None,
        },
    )
    .expect("spawn job");

    // Wait while NO client is attached until the process finishes.
    timeout(Duration::from_secs(3), async {
        loop {
            let info = holder.info().await.expect("info");
            if info.exited == Some(7) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("job should complete while detached");

    // Reconnect after exit -> receives both stdout/stderr chunks with preserved
    // `is_stderr` flags AND ExitStatus(7).
    let mut att = holder.resume(secret, 0).await.expect("attach after exit");
    assert_eq!(att.already_exited(), Some(7));

    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();
    let mut exit_code = None;
    let mut final_offset = 0u64;

    timeout(Duration::from_secs(2), async {
        while let Some(ev) = att.next_event().await {
            match ev {
                SessionEvent::Data(chunk) => {
                    assert_eq!(chunk.offset, final_offset);
                    final_offset = chunk.offset + chunk.payload.len() as u64;
                    if chunk.is_stderr {
                        stderr_bytes.extend_from_slice(&chunk.payload);
                    } else {
                        stdout_bytes.extend_from_slice(&chunk.payload);
                    }
                }
                SessionEvent::ExitStatus(code) => {
                    exit_code = Some(code);
                    break;
                }
                other => panic!("unexpected event {other:?}"),
            }
        }
    })
    .await
    .expect("drain replayed exit");

    assert_eq!(String::from_utf8_lossy(&stdout_bytes), "STDOUT_LINE\n");
    assert_eq!(String::from_utf8_lossy(&stderr_bytes), "STDERR_LINE\n");
    assert_eq!(exit_code, Some(7));

    // Acking final offset + detaching cleanly shuts down the finished holder!
    att.send_ack(final_offset).await.expect("ack final");
    att.detach().await.expect("detach final");
    timeout(Duration::from_secs(2), async {
        loop {
            if holder.info().await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("finished holder must exit once final output is acked and detached");
}
