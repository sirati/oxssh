//! Real-binary E2E regression tests for Audits 1A & 1B:
//! - Simulated `tmux` + `OXSSH_NESTED_SOCK`: zero stdout APC/DCS leak, zero stdin APC injection,
//!   immediate 0 ms lone `Esc` / `Alt-_` / `Alt-P` delivery!
//! - Non-OxSSH `SSH_CONNECTION` jump host (no `OXSSH_NESTED_SOCK`): zero `ClientBeacon` stdout leak!

use super::harness::{ThreeHopHarness, gen_key_file};
use super::*;

fn spawn_inner_oxssh_with_env(
    tmp_dir: &Path,
    key_path: &Path,
    target_port: u16,
    enable_predict: bool,
    extra_env: &[(&str, &str)],
) -> PtyChild {
    let flags = OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC;
    let master = File::from(pty::openpt(flags).expect("openpt"));
    pty::unlockpt(&master).expect("unlockpt");
    let _ = tcsetwinsize(
        &master,
        Winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        },
    );
    let slave = File::from(pty::ioctl_tiocgptpeer(&master, flags).expect("tiocgptpeer"));

    let stdin_f = slave.try_clone().expect("clone slave stdin");
    let stdout_f = slave.try_clone().expect("clone slave stdout");
    let stderr_f = slave;

    let port_str = target_port.to_string();
    let key_str = key_path.to_string_lossy().into_owned();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxssh"));
    cmd.env_remove("RUST_LOG")
        .env_remove("TMUX")
        .env_remove("STY")
        .env_remove("SSH_AUTH_SOCK")
        .env_remove("SSH_CONNECTION")
        .env_remove("SSH_TTY")
        .env_remove("SSH_CLIENT")
        .env_remove("OXSSH_NESTED_SOCK")
        .env("TERM", "xterm-256color")
        .env("HOME", tmp_dir)
        .env("OXSSH_CONFIG_DIR", tmp_dir);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args([
        "-F", "none", "-tt", "-p", &port_str, "-i", &key_str,
        "-o", "StrictHostKeyChecking=no",
        "-o", "UserKnownHostsFile=/dev/null",
        "-o", "BatchMode=yes",
        "-o", "IdentityAgent=none",
        "-o", "TcpCompanion=no",
        "--transport", "ssh2",
    ]);
    if enable_predict {
        cmd.args(["--predict", "yes", "--predict-underline"]);
    }
    cmd.arg("alice@127.0.0.1")
        .stdin(Stdio::from(stdin_f))
        .stdout(Stdio::from(stdout_f))
        .stderr(Stdio::from(stderr_f));

    let child = cmd.spawn().expect("spawn inner oxssh");
    let mut master_read = master.try_clone().expect("clone master");
    let mut master_write = master;
    let (pty_out_tx, pty_rx) = mpsc::channel::<Vec<u8>>(256);
    let (pty_tx, mut pty_in_rx) = mpsc::channel::<Vec<u8>>(256);

    tokio::task::spawn_blocking(move || {
        let mut buf = [0u8; 4096];
        loop {
            match master_read.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if pty_out_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    tokio::task::spawn_blocking(move || {
        while let Some(chunk) = pty_in_rx.blocking_recv() {
            if master_write.write_all(&chunk).is_err() {
                break;
            }
            let _ = master_write.flush();
        }
    });

    PtyChild {
        child,
        pty_rx,
        pty_tx,
    }
}

#[tokio::test]
async fn tmux_with_nested_sock_delivers_lone_esc_immediately_with_zero_apc_leak() {
    let tmp = TempDirGuard::new("tmux-nested-sock");
    let (user_key, key_path) = gen_key_file(&tmp.path);
    let mut target = StockSsh2Target::start(&user_key, Duration::from_millis(20)).await;
    let mut h = ThreeHopHarness::new(&tmp.path);
    let sock_str = h.nested_sock_path.to_string_lossy().into_owned();
    let mut inner = spawn_inner_oxssh_with_env(
        &tmp.path,
        &key_path,
        target.port,
        true,
        &[
            ("TMUX", "/tmp/tmux-1000/default,1234,0"),
            ("OXSSH_NESTED_SOCK", &sock_str),
        ],
    );

    h.pump_until(
        &mut inner,
        Duration::from_secs(10),
        "tmux socket handshake + target prompt",
        |s| s.saw_session_begin && s.decoder_text().contains("alice@target-sshd:~$"),
    )
    .await;

    // Lone Esc (0x1b), Alt-_ (\x1b_), and Alt-P (\x1bP) MUST arrive immediately at Target!
    for seq in [&b"\x1b"[..], &b"\x1b_"[..], &b"\x1bP"[..]] {
        let t0 = Instant::now();
        inner.pty_tx.send(seq.to_vec()).await.unwrap();
        let mut received = Vec::new();
        timeout(Duration::from_secs(2), async {
            while received.len() < seq.len() {
                if let Some(chunk) = target.target_stdin_rx.recv().await {
                    received.extend_from_slice(&chunk);
                }
            }
        })
        .await
        .expect("lone Esc / Alt key must not stall under OXSSH_NESTED_SOCK");
        assert_eq!(received, seq);
        assert!(
            t0.elapsed() < Duration::from_millis(500),
            "key {seq:?} delivered too slowly: {:?}",
            t0.elapsed()
        );
    }

    inner.pty_tx.send(b"\rquit\r".to_vec()).await.unwrap();
    h.pump_until(&mut inner, Duration::from_secs(5), "NestedSessionEnd", |s| {
        s.saw_session_end
    })
    .await;
    let _ = timeout(Duration::from_secs(5), inner.child.wait()).await;

    assert!(
        !h.raw_jump_pty_log
            .windows(b"OXSSH1;".len())
            .any(|w| w == b"OXSSH1;"),
        "tmux + OXSSH_NESTED_SOCK must emit zero OXSSH1 APC/DCS frames to stdout"
    );
    let _ = target.shutdown_tx.send(true);
}

#[tokio::test]
async fn non_oxssh_jump_host_with_ssh_connection_emits_zero_client_beacon_bytes() {
    let tmp = TempDirGuard::new("non-oxssh-jump");
    let (user_key, key_path) = gen_key_file(&tmp.path);
    let target = StockSsh2Target::start(&user_key, Duration::from_millis(20)).await;
    let mut inner = spawn_inner_oxssh_with_env(
        &tmp.path,
        &key_path,
        target.port,
        true,
        &[
            ("SSH_CONNECTION", "10.0.0.1 50000 10.0.0.2 22"),
            ("TMUX", "/tmp/tmux-1000/default,99,0"),
        ],
    );

    let mut raw_stdout = Vec::new();
    timeout(Duration::from_secs(10), async {
        while !String::from_utf8_lossy(&raw_stdout).contains("alice@target-sshd:~$ ") {
            let chunk = inner.pty_rx.recv().await.expect("prompt");
            raw_stdout.extend_from_slice(&chunk);
        }
    })
    .await
    .expect("timed out waiting for prompt");

    inner.pty_tx.send(b"\rquit\r".to_vec()).await.unwrap();
    let _ = timeout(Duration::from_secs(5), inner.child.wait()).await;
    while let Ok(chunk) = inner.pty_rx.try_recv() {
        raw_stdout.extend_from_slice(&chunk);
    }

    assert!(
        !raw_stdout
            .windows(b"OXSSH1;".len())
            .any(|w| w == b"OXSSH1;"),
        "non-OxSSH jump host without OXSSH_NESTED_SOCK or --nested-passthrough must emit ZERO ClientBeacon bytes!"
    );
    let _ = target.shutdown_tx.send(true);
}

#[tokio::test]
async fn jump_with_disabled_screen_diff_still_coordinates_rtt_and_password_hints_over_socket() {
    let tmp = TempDirGuard::new("disabled-jump-sd");
    let (user_key, key_path) = gen_key_file(&tmp.path);
    let target = StockSsh2Target::start(&user_key, Duration::from_millis(80)).await;
    let mut h = ThreeHopHarness::new(&tmp.path);
    // Simulate Jump1 server policy disabling ScreenDiff while user wants ScreenDiff + Predict!
    h.jump_relay.set_local_screen_diff_active(false);
    h.jump_relay.set_outer_feature_intent(true, true, false);
    let sock_str = h.nested_sock_path.to_string_lossy().into_owned();
    let mut inner = spawn_inner_oxssh_with_env(
        &tmp.path,
        &key_path,
        target.port,
        true,
        &[("OXSSH_NESTED_SOCK", &sock_str)],
    );

    h.pump_until(
        &mut inner,
        Duration::from_secs(10),
        "disabled-jump socket handshake + RTT + prompt",
        |s| {
            s.saw_session_begin
                && s.saw_metrics_hint
                && s.decoder_text().contains("alice@target-sshd:~$")
        },
    )
    .await;
    assert!(h.inner_rtt_ms >= 40.0);

    inner.pty_tx.send(b"pw\r".to_vec()).await.unwrap();
    h.pump_until(&mut inner, Duration::from_secs(5), "pw suppress", |s| {
        s.saw_pw_suppress
    })
    .await;
    assert!(h.outer_predictor.external_suppress());

    inner.pty_tx.send(b"secret\r\nquit\r".to_vec()).await.unwrap();
    h.pump_until(&mut inner, Duration::from_secs(5), "NestedSessionEnd", |s| {
        s.saw_session_end
    })
    .await;
    let _ = timeout(Duration::from_secs(5), inner.child.wait()).await;
    assert!(!h.jump_relay.has_active_session());
    let _ = target.shutdown_tx.send(true);
}
