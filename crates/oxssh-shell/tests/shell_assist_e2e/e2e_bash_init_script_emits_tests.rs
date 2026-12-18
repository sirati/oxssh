use super::*;

/// 7. Verify the generated `.bashrc` hook script emits a genuine, CRC32-valid
///    `ShellHookHello` APC frame (and tmux-wrapped frame when `$TMUX` is set)
///    when executed by the real system `bash`.
#[cfg(unix)]
#[test]
fn e2e_bash_init_script_emits_valid_apc_frame_in_real_bash() {
    let Some(bash_bin) = find_system_bash() else {
        return;
    };
    let script = generate_bash_init();

    // Run real interactive bash (non-TTY) evaluating the init script, seeding 7 history items,
    // and invoking `_oxssh_prompt_hook` (must emit only the last 5!).
    // CRITICAL: isolate HISTFILE/HISTFILESIZE so interactive bash never touches the host user's ~/.bash_history.
    let driver = concat!(
        "unset HISTFILE; HISTFILESIZE=0; ",
        "eval \"$1\"; ",
        "history -c; ",
        "history -s 'cmd1'; history -s 'cmd2'; history -s 'cmd3'; ",
        "history -s 'cmd4'; history -s 'cmd5'; history -s 'cmd6'; history -s 'cmd7'; ",
        "_oxssh_prompt_hook; ",
        "history -s ' private'; ",
        "TMUX=/tmp/tmux-1000/default,1,0 _oxssh_prompt_hook"
    );
    let output = std::process::Command::new(&bash_bin)
        .args([
            "--noprofile",
            "--norc",
            "-i",
            "-c",
            driver,
            "oxssh-test",
            script,
        ])
        .stdin(std::process::Stdio::null())
        .env("TERM", "xterm-256color")
        .env("HISTFILE", "/dev/null")
        .env("HISTFILESIZE", "0")
        .env_remove("TMUX")
        .output()
        .expect("execute real bash");

    assert!(
        output.status.success(),
        "bash hook test failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut parser = AnsiExtStreamParser::new(true);
    let (_clean, msgs) = parser.feed(&output.stdout);
    assert_eq!(
        msgs.len(),
        2,
        "expected both raw APC and tmux DCS frames from real bash; raw stdout={:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(parser.malformed_frames(), 0);

    match &msgs[0] {
        AnsiExtMessage::ShellHookHello {
            shell,
            shell_binary_path,
            cwd,
            prompt_epoch,
            recent_history,
        } => {
            assert_eq!(*shell, ShellKind::Bash);
            assert_eq!(*prompt_epoch, 1);
            assert!(cwd.is_some());
            assert_eq!(
                recent_history,
                &vec![
                    "cmd3".to_owned(),
                    "cmd4".to_owned(),
                    "cmd5".to_owned(),
                    "cmd6".to_owned(),
                    "cmd7".to_owned(),
                ]
            );
            let reported = shell_binary_path.as_deref().expect("BASH path reported");
            assert!(verify_trusted_shell_binary(Path::new(reported)).is_ok());
        }
        other => panic!("unexpected first hook message: {other:?}"),
    }

    match &msgs[1] {
        AnsiExtMessage::ShellHookHello {
            prompt_epoch,
            recent_history,
            ..
        } => {
            assert_eq!(*prompt_epoch, 2);
            assert_eq!(recent_history, &["cmd4", "cmd5", "cmd6", "cmd7"]);
        }
        other => panic!("unexpected second (tmux) hook message: {other:?}"),
    }
}
