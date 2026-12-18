use super::*;
use tokio::time::{Duration, timeout};

#[cfg(unix)]
#[tokio::test]
async fn pty_echo_command_and_exit_code() {
    let mut pty = spawn_pty(
        PtyCommand::Exec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), "echo hello-oxssh".to_owned()],
        },
        &[],
        None,
        WindowSize::default(),
        None,
    )
    .expect("spawn_pty");

    let exit_rx = pty.wait_exit();
    let mut output = Vec::new();
    while let Ok(Some(chunk)) = timeout(Duration::from_secs(5), pty.stdout_rx.recv()).await {
        output.extend_from_slice(&chunk);
    }

    let code = timeout(Duration::from_secs(5), exit_rx)
        .await
        .expect("exit timeout")
        .expect("exit oneshot");

    let text = String::from_utf8_lossy(&output);
    assert!(
        text.contains("hello-oxssh"),
        "expected PTY output to contain 'hello-oxssh', got: {text:?}"
    );
    assert_eq!(code, 0);
}

#[cfg(unix)]
#[tokio::test]
async fn pty_cat_roundtrip_resize_and_shutdown() {
    let mut pty = spawn_pty(
        PtyCommand::Exec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), "cat".to_owned()],
        },
        &[],
        None,
        WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        },
        None,
    )
    .expect("spawn_pty cat");

    pty.resize(WindowSize {
        cols: 120,
        rows: 40,
        pixel_width: 960,
        pixel_height: 640,
    })
    .await
    .expect("resize");

    pty.stdin_tx
        .send(b"ping-from-pty\n".to_vec())
        .await
        .expect("send stdin");

    let mut captured = Vec::new();
    let found = timeout(Duration::from_secs(5), async {
        while let Some(chunk) = pty.stdout_rx.recv().await {
            captured.extend_from_slice(&chunk);
            if String::from_utf8_lossy(&captured).contains("ping-from-pty") {
                return true;
            }
        }
        false
    })
    .await
    .expect("cat output timeout");

    assert!(
        found,
        "expected 'ping-from-pty' in output, got: {:?}",
        String::from_utf8_lossy(&captured)
    );

    let exit_rx = pty.wait_exit();
    pty.shutdown().await.expect("shutdown");
    let _code = timeout(Duration::from_secs(5), exit_rx)
        .await
        .expect("shutdown exit timeout")
        .expect("exit oneshot");
}

#[cfg(unix)]
#[tokio::test]
async fn pty_spawn_with_user_drop_to_self() {
    let me = UserIdentity::current().expect("current user");
    let mut pty = spawn_pty(
        PtyCommand::Command("echo dropped-ok".to_owned()),
        &[("OXSSH_TEST_ENV".to_owned(), "42".to_owned())],
        None,
        WindowSize::default(),
        Some(me),
    )
    .expect("spawn_pty with self user_drop");

    let exit_rx = pty.wait_exit();
    let mut output = Vec::new();
    while let Ok(Some(chunk)) = timeout(Duration::from_secs(5), pty.stdout_rx.recv()).await {
        output.extend_from_slice(&chunk);
    }
    let code = timeout(Duration::from_secs(5), exit_rx)
        .await
        .expect("exit timeout")
        .expect("exit oneshot");
    assert!(
        String::from_utf8_lossy(&output).contains("dropped-ok"),
        "unexpected output: {:?}",
        String::from_utf8_lossy(&output)
    );
    assert_eq!(code, 0);
}

#[cfg(unix)]
#[tokio::test]
async fn pty_nonzero_exit_code_and_signal_termination() {
    let pty = spawn_pty(
        PtyCommand::Exec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), "exit 42".to_owned()],
        },
        &[],
        None,
        WindowSize::default(),
        None,
    )
    .expect("spawn exit 42");
    let code = timeout(Duration::from_secs(5), pty.wait_exit())
        .await
        .expect("exit timeout")
        .expect("exit oneshot");
    assert_eq!(code, 42);

    // Verify send_signal("TERM") terminates a long-running child promptly.
    let pty_sleep = spawn_pty(
        PtyCommand::Exec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".to_owned(), "sleep 30".to_owned()],
        },
        &[],
        None,
        WindowSize::default(),
        None,
    )
    .expect("spawn sleep");
    let exit_rx = pty_sleep.wait_exit();
    tokio::time::sleep(Duration::from_millis(50)).await;
    pty_sleep.send_signal("TERM").await.expect("send TERM");
    let term_code = timeout(Duration::from_secs(5), exit_rx)
        .await
        .expect("TERM exit timeout")
        .expect("exit oneshot");
    assert_ne!(term_code, 0);
}

#[cfg(unix)]
#[tokio::test]
async fn pty_user_drop_closes_extra_inherited_fds() {
    use std::os::unix::io::AsRawFd;

    // Open a regular file in the parent (default std::fs::File sets CLOEXEC,
    // so duplicate it with `dup` which clears CLOEXEC to ensure
    // `close_extra_fds_pre_exec` actively closes non-CLOEXEC FDs!).
    let devnull = std::fs::File::open("/dev/null").expect("open /dev/null");
    #[allow(unsafe_code)]
    // SAFETY: `dup` duplicates a valid open file descriptor.
    let leaked_fd = unsafe { libc::dup(devnull.as_raw_fd()) };
    assert!(leaked_fd > 2);

    let me = UserIdentity::current().expect("current user");
    let fd_path = if cfg!(target_os = "linux") {
        format!("/proc/self/fd/{leaked_fd}")
    } else {
        format!("/dev/fd/{leaked_fd}")
    };
    let cmd = format!("test ! -e {fd_path} && echo FD_CLOSED");
    let mut pty = spawn_pty(
        PtyCommand::Command(cmd),
        &[],
        None,
        WindowSize::default(),
        Some(me),
    )
    .expect("spawn_pty");

    #[allow(unsafe_code)]
    // SAFETY: Closing our duplicated descriptor in the parent after spawn.
    unsafe {
        libc::close(leaked_fd);
    }

    let exit_rx = pty.wait_exit();
    let mut output = Vec::new();
    while let Ok(Some(chunk)) = timeout(Duration::from_secs(5), pty.stdout_rx.recv()).await {
        output.extend_from_slice(&chunk);
    }
    let code = timeout(Duration::from_secs(5), exit_rx)
        .await
        .expect("exit timeout")
        .expect("oneshot");
    assert_eq!(code, 0);
    assert!(
        String::from_utf8_lossy(&output).contains("FD_CLOSED"),
        "child should not inherit extra parent FD {leaked_fd}, got: {:?}",
        String::from_utf8_lossy(&output)
    );
}

#[cfg(unix)]
#[test]
fn parse_ssh_signal_names() {
    assert_eq!(
        unix_signals::parse_signal_name("TERM").unwrap(),
        libc::SIGTERM
    );
    assert_eq!(
        unix_signals::parse_signal_name("SIGINT").unwrap(),
        libc::SIGINT
    );
    assert_eq!(
        unix_signals::parse_signal_name("hup").unwrap(),
        libc::SIGHUP
    );
    assert!(unix_signals::parse_signal_name("BOGUS").is_err());
}

#[cfg(unix)]
#[test]
fn pty_slave_tty_group_and_mode_selection() {
    assert_eq!(
        unix_spawn::pty_slave_gid_and_mode(1000, Some(5)),
        (5, 0o620)
    );
    assert_eq!(
        unix_spawn::pty_slave_gid_and_mode(1000, None),
        (1000, 0o600)
    );
    // Verify getgrnam_r returns cleanly for a missing group without panicking.
    assert_eq!(
        crate::privsep::lookup_group_gid("oxssh_nonexistent_group_xyz_99999"),
        None
    );
}
