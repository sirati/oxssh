//! Real-binary end-to-end tests for nested 3-hop interactive convenience features:
//! `OuterClient -> JumpHost (oxsshd relay + ScreenDiffEngine) -> InnerOxssh (real binary) -> StockSsh2Target`.
//!
//! Proves:
//! 1. Inner `oxssh` hosted inside an outer `oxsshd` PTY suppresses local predictive echo
//!    (zero remote dim+underline sequences on the jump host) and relays RTT, password-prompt,
//!    alt-screen, and session-end coordination telemetry upstream.
//! 2. Outer client keeps predictive local echo at 0ms local latency using combined end-to-end
//!    RTT, reconciles cleanly against `ScreenDiffFrame` output, suppresses on relayed target
//!    password/alt-screen states, and cleanly restores jump-host state on exit.
//! 3. Direct non-nested `oxssh` to a stock SSHv2 server keeps local predictive echo active
//!    and emits zero nested telemetry frames.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use oxssh_core::WindowSize;
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair};
use oxssh_shell::{AnsiExtMessage, AnsiExtStreamParser, NestedRelayState, encode_apc_frame};
use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
use oxssh_ssh2::{
    SessionRequestReply, Ssh2Server, Ssh2ServerAuth, Ssh2ServerConfig, Ssh2ServerEvent,
};
use oxssh_term::{
    ClientScreenDecoder, LocalEchoPredictor, PredictiveEchoMode, ScreenDiffEngine, TerminalMirror,
};
use rand::RngCore;
use rustix::pty::{self, OpenptFlags};
use rustix::termios::{Winsize, tcsetwinsize};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch};
use tokio::time::timeout;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 6];
        rand::rng().fill_bytes(&mut rnd);
        let path = std::env::temp_dir().join(format!("oxssh-{prefix}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

struct StockSsh2Target {
    port: u16,
    shutdown_tx: watch::Sender<bool>,
    target_stdin_rx: mpsc::Receiver<Vec<u8>>,
}

impl StockSsh2Target {
    async fn start(key: &PrivateKey, echo_delay: Duration) -> Self {
        let host_key = HostKeyPair::generate_ed25519("target-sshd").expect("host key");
        let verifier = AuthorizedKeysVerifier::parse(&key.public_key().to_openssh().unwrap());
        let cfg = Ssh2ServerConfig::from_host_key_pair(
            &host_key,
            Ssh2ServerAuth::authorized_keys(verifier),
        );
        let (server, mut backend) = Ssh2Server::new(cfg).expect("ssh2 server");
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (stdin_tx, target_stdin_rx) = mpsc::channel::<Vec<u8>>(128);

        tokio::spawn(async move {
            let mut active_handle: Option<oxssh_ssh2::russh::server::Handle> = None;
            let mut active_channel = None;
            let mut line_buf = String::new();
            let mut in_password = false;
            let mut in_alt = false;

            while let Some(ev) = backend.next_event().await {
                match ev {
                    Ssh2ServerEvent::SessionOpened { reply, .. } => {
                        // Simulate 80ms WAN RTT on SSH_MSG_CHANNEL_OPEN_CONFIRMATION.
                        tokio::time::sleep(Duration::from_millis(80)).await;
                        let _ = reply.send(Ok(()));
                    }
                    Ssh2ServerEvent::PtyRequest { reply, .. } => {
                        let _ = reply.send(true);
                    }
                    Ssh2ServerEvent::ShellRequest {
                        channel_id,
                        session_handle,
                        reply,
                        ..
                    } => {
                        let _ = reply.send(SessionRequestReply::AcceptEvents);
                        let _ = session_handle
                            .data(channel_id, b"alice@target-sshd:~$ ".to_vec())
                            .await;
                        active_handle = Some(session_handle);
                        active_channel = Some(channel_id);
                    }
                    Ssh2ServerEvent::ChannelData { data, .. } => {
                        let _ = stdin_tx.try_send(data.to_vec());
                        let (Some(handle), Some(ch)) = (active_handle.clone(), active_channel)
                        else {
                            continue;
                        };
                        tokio::time::sleep(echo_delay).await;
                        for &b in &data {
                            if in_alt {
                                if b == b'q' {
                                    in_alt = false;
                                    let _ = handle
                                        .data(ch, b"\x1b[?1049l\r\nalice@target-sshd:~$ ".to_vec())
                                        .await;
                                }
                                continue;
                            }
                            if in_password {
                                if b == b'\r' || b == b'\n' {
                                    in_password = false;
                                    let _ = handle
                                        .data(ch, b"\r\nPW_OK\r\nalice@target-sshd:~$ ".to_vec())
                                        .await;
                                }
                                continue;
                            }
                            if b == b'\r' || b == b'\n' {
                                let cmd = std::mem::take(&mut line_buf);
                                match cmd.trim() {
                                    "pw" => {
                                        in_password = true;
                                        let _ = handle.data(ch, b"\r\nPassword: ".to_vec()).await;
                                    }
                                    "alt" => {
                                        in_alt = true;
                                        let _ = handle
                                            .data(ch, b"\r\n\x1b[?1049hALT_APP".to_vec())
                                            .await;
                                    }
                                    "quit" => {
                                        let _ = handle.data(ch, b"\r\nbye\r\n".to_vec()).await;
                                        let _ = handle.eof(ch).await;
                                        let _ = handle.exit_status_request(ch, 0).await;
                                        let _ = handle.close(ch).await;
                                        return;
                                    }
                                    other => {
                                        let reply_out =
                                            format!("\r\nRAN:{other}\r\nalice@target-sshd:~$ ");
                                        let _ = handle.data(ch, reply_out.into_bytes()).await;
                                    }
                                }
                            } else if b.is_ascii_graphic() || b == b' ' {
                                line_buf.push(b as char);
                                let _ = handle.data(ch, vec![b]).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
        });

        tokio::spawn(async move {
            let _ = server.serve_listener(listener, shutdown_rx).await;
        });

        Self {
            port,
            shutdown_tx,
            target_stdin_rx,
        }
    }
}

struct PtyChild {
    child: Child,
    pty_rx: mpsc::Receiver<Vec<u8>>,
    pty_tx: mpsc::Sender<Vec<u8>>,
}

fn spawn_inner_oxssh(
    tmp_dir: &Path,
    key_path: &Path,
    target_port: u16,
    enable_predict: bool,
    with_ssh_conn_env: bool,
    nested_sock: Option<&Path>,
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
    if with_ssh_conn_env {
        cmd.env("SSH_CONNECTION", "127.0.0.1 40000 127.0.0.1 22");
    }
    if let Some(sock) = nested_sock {
        cmd.env("OXSSH_NESTED_SOCK", sock);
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

#[path = "nested_hop_e2e/audit_e2e_tests.rs"]
mod audit_e2e_tests;
#[path = "nested_hop_e2e/harness.rs"]
mod harness;
#[path = "nested_hop_e2e/hosted_and_direct_tests.rs"]
mod hosted_and_direct_tests;
