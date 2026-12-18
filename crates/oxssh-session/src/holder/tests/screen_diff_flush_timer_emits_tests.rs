use super::*;

#[cfg(unix)]
#[tokio::test]
async fn screen_diff_flush_timer_emits_held_chunked_prompt_without_user_input() {
    use oxssh_platform::PtyCommand;
    use oxssh_term::ClientScreenDecoder;

    let init_size = WindowSize {
        cols: 120,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let cfg = SessionConfig::new("flush-timer-prompt")
        .expect("cfg")
        .with_idle_timeout(Duration::from_secs(30));
    let sid = cfg.session_id;
    let secret = cfg.resume_secret.clone();

    let registry = SessionRegistryHandle::spawn();
    let (_info, _local) = registry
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

    let mut att = registry.resume(sid, secret, 0).await.expect("attach");
    let _ = att.take_replay_chunks();
    att.set_screen_diff(true, true)
        .await
        .expect("enable screen_diff");

    let mut decoder = ClientScreenDecoder::new(init_size);
    att.send_raw_pty_input(b"stty -echo\n".to_vec())
        .await
        .expect("stty -echo");

    // Emit the exact `Done. ...` line followed by a prompt whose OSC title + SGR
    // is split across writes (triggering `FrameDecision::HoldUntil` in FrameCoalescer)
    // with NO subsequent writes or user input!
    let script = concat!(
        "printf 'Done. The new configuration is /nix/store/7x8ssqk1gi9ws1469x8xx3lkb27dgclc-nixos-system-papa-nixos-desktop2026-26.11.20261111.d4f25a3\\r\\n'; ",
        "printf '\\033[?2004h\\033]0;sirati@papa-nixos-desktop2026: '; ",
        "printf '~/sirati-nixos\\007@\\033[32;1mpapa-nixos-desktop2026\\033[0m:'; ",
        "printf '\\033[34;1m~\\033[0m\\033[34;1m/\\033[0m\\033[33;1msirati-nixos/\\033[0m \\033[31m\\xe2\\x97\\x8f10\\033[0m\\033[34m\\xe2\\x9c\\x9a24\\033[0m\\033[36m\\xe2\\x80\\xa62\\033[0m\\033[34;1m\\xe2\\x9a\\x911\\033[0m$ '\n"
    );
    assert!(
        att.send_input(1, script.as_bytes().to_vec())
            .await
            .expect("send script")
    );

    let expected = "@papa-nixos-desktop2026:~/sirati-nixos/ ●10✚24…2⚑1$";
    timeout(Duration::from_secs(3), async {
        loop {
            match att.next_event().await {
                Some(SessionEvent::ScreenDiff(chunk)) => {
                    let _ = decoder
                        .decode_bytes(&chunk.payload)
                        .expect("decode screen diff");
                    let snap = decoder.snapshot();
                    if (0..snap.rows).any(|r| snap.row_text(r) == expected) {
                        break;
                    }
                }
                Some(SessionEvent::Data(_)) => {
                    panic!("unexpected raw Data while screen_diff is active");
                }
                other => panic!("unexpected event {other:?}"),
            }
        }
    })
    .await
    .expect("SessionHolder flush timer must deliver complete held prompt without pressing Enter");

    registry.terminate(sid).await.expect("terminate");
}

#[cfg(target_os = "linux")]
#[test]
fn linux_user_runtime_env_sets_xdg_and_dbus_when_owned_and_respects_overrides() {
    use std::os::unix::net::UnixListener;

    let base = std::env::temp_dir().join(format!(
        "oxssh-runtime-env-test-{}",
        generate_session_id().expect("sid")
    ));
    std::fs::create_dir_all(&base).expect("create temp base");
    let uid = oxssh_platform::current_euid();
    let user_dir = base.join(uid.to_string());
    std::fs::create_dir(&user_dir).expect("create user runtime dir");

    // 1. Directory exists without bus socket -> sets ONLY XDG_RUNTIME_DIR.
    let mut env = Vec::new();
    apply_linux_user_runtime_env_with_base(&mut env, uid, &base, false, false);
    assert_eq!(
        env,
        vec![(
            "XDG_RUNTIME_DIR".to_owned(),
            user_dir.to_string_lossy().into_owned()
        )]
    );

    // 2. Regular file named `bus` (not a socket) must NOT set DBUS_SESSION_BUS_ADDRESS.
    let bus_path = user_dir.join("bus");
    std::fs::write(&bus_path, b"not-a-socket").expect("write regular file");
    let mut env_reg = Vec::new();
    apply_linux_user_runtime_env_with_base(&mut env_reg, uid, &base, false, false);
    assert!(!env_reg.iter().any(|(k, _)| k == "DBUS_SESSION_BUS_ADDRESS"));
    std::fs::remove_file(&bus_path).expect("remove fake bus");

    // 3. Real Unix socket owned by `uid` -> sets BOTH XDG_RUNTIME_DIR and DBUS_SESSION_BUS_ADDRESS.
    let listener = UnixListener::bind(&bus_path).expect("bind unix bus socket");
    let mut env_both = Vec::new();
    apply_linux_user_runtime_env_with_base(&mut env_both, uid, &base, false, false);
    assert_eq!(
        env_both,
        vec![
            (
                "XDG_RUNTIME_DIR".to_owned(),
                user_dir.to_string_lossy().into_owned()
            ),
            (
                "DBUS_SESSION_BUS_ADDRESS".to_owned(),
                format!("unix:path={}", bus_path.to_string_lossy())
            ),
        ]
    );

    // 4. Existing explicit env entries or inherited same-user env are NEVER overwritten.
    let mut env_override = vec![
        ("XDG_RUNTIME_DIR".to_owned(), "/custom/xdg".to_owned()),
        (
            "DBUS_SESSION_BUS_ADDRESS".to_owned(),
            "unix:path=/custom/bus".to_owned(),
        ),
    ];
    apply_linux_user_runtime_env_with_base(&mut env_override, uid, &base, false, false);
    assert_eq!(env_override.len(), 2);
    assert_eq!(env_override[0].1, "/custom/xdg");
    assert_eq!(env_override[1].1, "unix:path=/custom/bus");

    let mut env_inherited = Vec::new();
    apply_linux_user_runtime_env_with_base(&mut env_inherited, uid, &base, true, true);
    assert!(env_inherited.is_empty());

    // 5. Wrong UID (directory owned by `uid`, querying `uid + 1`) -> sets NOTHING.
    let other_uid = uid.wrapping_add(1);
    let other_dir = base.join(other_uid.to_string());
    std::fs::create_dir(&other_dir).expect("create other dir owned by current uid");
    let other_bus = UnixListener::bind(other_dir.join("bus")).expect("bind other bus");
    let mut env_wrong_uid = Vec::new();
    apply_linux_user_runtime_env_with_base(&mut env_wrong_uid, other_uid, &base, false, false);
    assert!(
        env_wrong_uid.is_empty(),
        "must reject runtime dir not owned by target uid"
    );

    // 6. Symlink directory -> rejected by symlink_metadata!
    let sym_uid = uid.wrapping_add(2);
    std::os::unix::fs::symlink(&user_dir, base.join(sym_uid.to_string())).expect("create symlink");
    let mut env_sym = Vec::new();
    apply_linux_user_runtime_env_with_base(&mut env_sym, sym_uid, &base, false, false);
    assert!(env_sym.is_empty(), "must reject symlink runtime dir");

    drop(other_bus);
    drop(listener);
    let _ = std::fs::remove_dir_all(&base);
}
