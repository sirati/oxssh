//! Integration tests for strict post-connect stderr silence and pre-session setup errors.
//!
//! Verifies:
//! 1. Pre-session `-L` bind failures (e.g. occupied local port) without `-v` print a clean
//!    OpenSSH-style `oxssh: forward ...` error (never `WARN` / `Warning:`) strictly BEFORE
//!    remote stdout arrives, and are suppressed cleanly under `-q`.
//! 2. Active `oxssh` sessions without `-v` remain 100% silent on stderr across background
//!    QUIC disconnects, failed reconnect retries, and truncated replay notifications, while
//!    `-v` and `-E <log_file>` still capture those diagnostics.
//! 3. `OpenSshDiagLayer` + `SessionEstablishedGuard` drop every background `oxssh_*`
//!    `warn!`/`error!` event while the guard is held without `-v`/`-E`/`RUST_LOG`.

#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use oxssh_client::diag::{
    self, OpenSshDiagLayer, SessionEstablishedGuard, has_explicit_rust_log, has_log_file,
};
use oxssh_config::LogLevel;
use oxssh_core::{ResumeSecret, SessionId};
use oxssh_crypto::{AuthorizedKeysVerifier, AuthorizedPermissions, HostKeyPair};
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
use oxssh_transport::{
    DdosConfig, DualServer, DualServerConfig, OxQuicServerConfig, OxServerAuth, OxServerEvent,
};
use rand::RngCore;
use tokio::net::TcpListener;
use tokio::process::Command;
use tracing::{Event, Metadata, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};

struct CountingDiagLayer {
    inner: OpenSshDiagLayer,
    emitted: Arc<AtomicUsize>,
}

impl<S: Subscriber> Layer<S> for CountingDiagLayer {
    fn register_callsite(
        &self,
        metadata: &'static Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        <OpenSshDiagLayer as Layer<S>>::register_callsite(&self.inner, metadata)
    }

    fn enabled(&self, metadata: &Metadata<'_>, ctx: Context<'_, S>) -> bool {
        self.inner.enabled(metadata, ctx)
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        if self.inner.enabled(event.metadata(), ctx) {
            self.emitted.fetch_add(1, Ordering::SeqCst);
        }
    }
}

#[test]
fn session_established_guard_suppresses_live_oxssh_warn_and_error_events() {
    assert!(!has_log_file(), "test binary must not have -E log file active");
    assert!(
        !has_explicit_rust_log(),
        "test binary must not have explicit RUST_LOG installed"
    );

    diag::set_log_level(LogLevel::Info);
    diag::set_session_established(false);

    let emitted = Arc::new(AtomicUsize::new(0));
    let subscriber = tracing_subscriber::registry().with(CountingDiagLayer {
        inner: OpenSshDiagLayer,
        emitted: Arc::clone(&emitted),
    });

    tracing::subscriber::with_default(subscriber, || {
        // Pre-session: WARN and ERROR from oxssh_* crates are enabled at LogLevel::Info.
        tracing::warn!(target: "oxssh_transport::racer", "pre-session warn");
        tracing::error!(target: "oxssh_client::runner", "pre-session error");
        assert_eq!(emitted.load(Ordering::SeqCst), 2);

        // Active session without `-v`: ZERO events leak while `SessionEstablishedGuard` is held!
        {
            let _guard = SessionEstablishedGuard::enter();
            tracing::warn!(
                target: "oxssh_transport::racer",
                "post-connect transport reconnect warning"
            );
            tracing::error!(
                target: "oxssh_transport::oxssh_quic",
                "post-connect transport error"
            );
            tracing::warn!(
                target: "oxssh_client::runner",
                "reconnect attempt failed; retrying"
            );
            tracing::error!(
                target: "oxssh_client::runner",
                "post-connect client error"
            );
            tracing::warn!(
                target: "oxssh_session::holder",
                "post-connect holder warning"
            );
            tracing::info!(target: "oxssh_client::runner", "post-connect info");
            tracing::debug!(target: "oxssh_diag::d1", "post-connect debug1");
            assert_eq!(
                emitted.load(Ordering::SeqCst),
                2,
                "zero tracing events may pass while SessionEstablishedGuard is held without -v"
            );
        }

        // After session ends and guard drops, pre-session filtering resumes.
        tracing::warn!(target: "oxssh_client::runner", "after-guard warn");
        assert_eq!(emitted.load(Ordering::SeqCst), 3);
    });
}

fn setup_test_keys_and_dir(prefix: &str) -> (PathBuf, PathBuf, Arc<HostKeyPair>, AuthorizedKeysVerifier) {
    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519(prefix).expect("gen host key"));
    let pub_line = user_key.public_key().to_openssh().expect("openssh pubkey");
    let verifier = AuthorizedKeysVerifier::parse(&pub_line);

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-{prefix}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let key_path = tmp_dir.join("id_ed25519");
    std::fs::write(
        &key_path,
        user_key.to_openssh(LineEnding::LF).expect("format key").as_bytes(),
    )
    .expect("write key");
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod key");

    (tmp_dir, key_path, host_key, verifier)
}

fn base_oxssh_command(tmp_dir: &std::path::Path, key_path: &std::path::Path, port: u16) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxssh"));
    cmd.env_remove("RUST_LOG")
        .env_remove("SSH_AUTH_SOCK")
        .env("HISTFILE", "/dev/null")
        .env("OXSSH_CONFIG_DIR", tmp_dir)
        .args([
            "-F",
            "none",
            "-p",
            &port.to_string(),
            "-i",
            &key_path.to_string_lossy(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "TcpCompanion=no",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "TransportMode=quic",
        ]);
    cmd
}

#[cfg(unix)]
#[tokio::test]
async fn occupied_local_forward_prints_clean_error_before_remote_stdout() {
    let (tmp_dir, key_path, host_key, verifier) = setup_test_keys_and_dir("fwd-err");

    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    );
    ox_cfg.auth_failure_floor = Duration::ZERO;

    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    srv_cfg.ddos = DdosConfig::default();
    srv_cfg.ddos.penalties.enabled = false;

    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let port = server.local_addr().port();

    let server_driver = tokio::spawn(async move {
        let mut sid_counter: u8 = 1;
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen {
                mut send,
                mut recv,
                ..
            } = ev
            {
                let tag = sid_counter;
                sid_counter = sid_counter.wrapping_add(1);
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([tag; 16]),
                            resume_secret: ResumeSecret([0x22; 32]),
                        },
                    )
                    .await;
                    while let Ok(msg) = read_message(&mut recv).await {
                        if let OxMessage::ExecRequest { .. } = msg {
                            let _ = write_message(
                                &mut send,
                                &OxMessage::SessionData {
                                    offset: 0,
                                    is_stderr: false,
                                    compressed_zstd: false,
                                    payload: b"REMOTE_STDOUT_OK\n".to_vec(),
                                },
                            )
                            .await;
                            let _ =
                                write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                            let _ = send.finish();
                            break;
                        }
                    }
                });
            }
        }
    });

    // Occupy a local loopback port so `-L 127.0.0.1:<occupied_port>:127.0.0.1:9` fails to bind.
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind occupied listener");
    let occupied_port = occupied.local_addr().expect("occupied addr").port();
    let fwd_spec = format!("127.0.0.1:{occupied_port}:127.0.0.1:9");

    // 1. Separate stdout/stderr check without `-v`: stderr must contain clean `oxssh:` error,
    //    NOT `WARN` or `Warning:`, while remote stdout still arrives cleanly.
    let mut cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    cmd.args(["-L", &fwd_spec, "alice@127.0.0.1", "echo_marker"]);
    let out = cmd.output().await.expect("run oxssh with occupied -L");
    assert!(
        out.status.success(),
        "expected exit 0 when ExitOnForwardFailure=no, got {:?}, stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout), "REMOTE_STDOUT_OK\n");

    let stderr_str = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_str.starts_with("oxssh: forward "),
        "expected clean 'oxssh: forward ...' error on stderr, got:\n{stderr_str}"
    );
    assert!(
        stderr_str.contains(&format!("bind [127.0.0.1]:{occupied_port}:")),
        "expected explicit bind address/port in forward error, got:\n{stderr_str}"
    );
    assert!(
        !stderr_str.contains("WARN") && !stderr_str.contains("Warning:"),
        "forward bind failure must be a clean error, NOT a warning:\n{stderr_str}"
    );

    // 2. Chronological ordering check: redirect stdout and stderr to the same append-mode file
    //    and verify the pre-session forward error appears strictly BEFORE remote stdout!
    let combined_path = tmp_dir.join("combined.out");
    let combined_file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&combined_path)
        .expect("open combined output file");
    let combined_stdout = combined_file.try_clone().expect("clone combined file");

    let mut ordered_cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    ordered_cmd
        .args(["-L", &fwd_spec, "alice@127.0.0.1", "echo_marker"])
        .stdout(Stdio::from(combined_stdout))
        .stderr(Stdio::from(combined_file));
    let ordered_status = ordered_cmd
        .status()
        .await
        .expect("run oxssh with merged output");
    assert!(ordered_status.success());

    let combined_text = std::fs::read_to_string(&combined_path).expect("read combined output");
    let err_pos = combined_text
        .find("oxssh: forward ")
        .expect("combined output missing forward error");
    let stdout_pos = combined_text
        .find("REMOTE_STDOUT_OK")
        .expect("combined output missing remote stdout");
    assert!(
        err_pos < stdout_pos,
        "pre-session forward error must appear strictly BEFORE remote stdout:\n{combined_text}"
    );

    // 3. `-q` suppresses the non-fatal forward error cleanly.
    let mut quiet_cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    quiet_cmd.args(["-q", "-L", &fwd_spec, "alice@127.0.0.1", "echo_marker"]);
    let quiet_out = quiet_cmd.output().await.expect("run oxssh -q");
    assert!(quiet_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&quiet_out.stdout),
        "REMOTE_STDOUT_OK\n"
    );
    assert!(
        quiet_out.stderr.is_empty(),
        "-q must suppress non-fatal forward error, got:\n{}",
        String::from_utf8_lossy(&quiet_out.stderr)
    );

    drop(occupied);
    server_driver.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[cfg(unix)]
#[tokio::test]
async fn active_session_suppresses_reconnect_warnings_without_verbose_and_routes_with_flags() {
    let (tmp_dir, key_path, host_key, verifier) = setup_test_keys_and_dir("post-silence");

    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    );
    ox_cfg.auth_failure_floor = Duration::ZERO;

    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    srv_cfg.ddos = DdosConfig::default();
    srv_cfg.ddos.penalties.enabled = false;

    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let port = server.local_addr().port();

    // Per-session resume attempt counter (reset on each new SessionOpen).
    let resume_attempts = Arc::new(AtomicUsize::new(0));
    let resume_attempts_srv = Arc::clone(&resume_attempts);
    let server_driver = tokio::spawn(async move {
        let mut sid_counter: u8 = 1;
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            match ev {
                OxServerEvent::ZeroRttResumeCheck { reply, .. } => {
                    let _ = reply.send(Some(AuthorizedPermissions {
                        force_command: None,
                        allow_pty: true,
                        allow_port_forwarding: true,
                        allow_agent_forwarding: true,
                        allow_x11_forwarding: true,
                        allow_user_rc: true,
                        permit_open: None,
                        permit_listen: None,
                        environment: Vec::new(),
                        no_touch_required: false,
                        verify_required: false,
                        cert_key_id: None,
                        cert_serial: None,
                    }));
                }
                OxServerEvent::SessionOpen {
                    conn,
                    mut send,
                    mut recv,
                    ..
                } => {
                    resume_attempts_srv.store(0, Ordering::SeqCst);
                    let tag = sid_counter;
                    sid_counter = sid_counter.wrapping_add(1);
                    tokio::spawn(async move {
                        let _ = write_message(
                            &mut send,
                            &OxMessage::SessionOpened {
                                session_id: SessionId([tag; 16]),
                                resume_secret: ResumeSecret([0x33; 32]),
                            },
                        )
                        .await;
                        while let Ok(msg) = read_message(&mut recv).await {
                            if let OxMessage::ExecRequest { .. } = msg {
                                let _ = write_message(
                                    &mut send,
                                    &OxMessage::SessionData {
                                        offset: 0,
                                        is_stderr: false,
                                        compressed_zstd: false,
                                        payload: b"BEFORE_DROP\n".to_vec(),
                                    },
                                )
                                .await;
                                tokio::time::sleep(Duration::from_millis(60)).await;
                                // Force a sudden QUIC disconnect to trigger client auto-reconnect!
                                conn.close(b"simulated network drop");
                                break;
                            }
                        }
                    });
                }
                OxServerEvent::SessionResume {
                    conn,
                    session_id,
                    last_acked_offset,
                    mut send,
                    ..
                } => {
                    let attempt = resume_attempts_srv.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        if attempt == 0 {
                            // Fail the first reconnect attempt with a transport drop so the client
                            // hits `warn!("reconnect attempt failed; retrying")` inside an active session!
                            conn.close(b"simulated transient reconnect failure");
                            return;
                        }
                        let next_offset = last_acked_offset.max(b"BEFORE_DROP\n".len() as u64);
                        let _ = write_message(
                            &mut send,
                            &OxMessage::SessionResumed {
                                session_id,
                                replay_from_offset: next_offset,
                                truncated: true,
                                last_input_seq: 0,
                            },
                        )
                        .await;
                        let _ = write_message(
                            &mut send,
                            &OxMessage::SessionData {
                                offset: next_offset,
                                is_stderr: false,
                                compressed_zstd: false,
                                payload: b"AFTER_RECONNECT\n".to_vec(),
                            },
                        )
                        .await;
                        let _ =
                            write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                        let _ = send.finish();
                    });
                }
                _ => {}
            }
        }
    });

    // 1. Default run WITHOUT `-v`, `-E`, or `RUST_LOG`: reconnect warnings and truncated replay
    //    notice MUST produce ZERO bytes on stderr!
    let mut silent_cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    silent_cmd.args([
        "-o",
        "PersistSession=yes",
        "-o",
        "ZeroRtt=no",
        "alice@127.0.0.1",
        "reconnect_test",
    ]);
    let silent_out = tokio::time::timeout(Duration::from_secs(15), silent_cmd.output())
        .await
        .expect("silent reconnect timed out")
        .expect("run silent reconnect");
    assert!(
        silent_out.status.success(),
        "silent reconnect failed: {:?}, stderr={}",
        silent_out.status,
        String::from_utf8_lossy(&silent_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&silent_out.stdout),
        "BEFORE_DROP\nAFTER_RECONNECT\n"
    );
    assert!(
        silent_out.stderr.is_empty(),
        "active session without -v must emit ZERO bytes on stderr during reconnect/retry, got:\n{}",
        String::from_utf8_lossy(&silent_out.stderr)
    );
    assert!(
        resume_attempts.load(Ordering::SeqCst) >= 2,
        "test must exercise at least one failed reconnect retry before succeeding"
    );

    // 2. Same scenario WITH `-v`: diagnostics ARE emitted on stderr.
    let mut verbose_cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    verbose_cmd.args([
        "-v",
        "-o",
        "PersistSession=yes",
        "-o",
        "ZeroRtt=no",
        "alice@127.0.0.1",
        "reconnect_test",
    ]);
    let verbose_out = tokio::time::timeout(Duration::from_secs(15), verbose_cmd.output())
        .await
        .expect("verbose reconnect timed out")
        .expect("run verbose reconnect");
    assert!(verbose_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&verbose_out.stdout),
        "BEFORE_DROP\nAFTER_RECONNECT\n"
    );
    let verbose_err = String::from_utf8_lossy(&verbose_out.stderr);
    assert!(
        verbose_err.contains("Warning: reconnect attempt failed; retrying"),
        "-v must still show reconnect warnings:\n{verbose_err}"
    );
    assert!(
        verbose_err.contains("Reconnected; some output exceeded server replay buffer."),
        "-v must still show truncated replay diagnostic:\n{verbose_err}"
    );

    // 3. Same scenario WITH `-E <log_file>` (without `-v`): stderr stays 100% empty and log file
    //    receives the reconnect warning + truncated replay diagnostic.
    let log_file = tmp_dir.join("reconnect.log");
    let mut logfile_cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    logfile_cmd.args([
        "-E",
        &log_file.to_string_lossy(),
        "-o",
        "PersistSession=yes",
        "-o",
        "ZeroRtt=no",
        "alice@127.0.0.1",
        "reconnect_test",
    ]);
    let logfile_out = tokio::time::timeout(Duration::from_secs(15), logfile_cmd.output())
        .await
        .expect("-E reconnect timed out")
        .expect("run -E reconnect");
    assert!(logfile_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&logfile_out.stdout),
        "BEFORE_DROP\nAFTER_RECONNECT\n"
    );
    assert!(
        logfile_out.stderr.is_empty(),
        "-E without -v must keep stderr empty, got:\n{}",
        String::from_utf8_lossy(&logfile_out.stderr)
    );
    let logged = std::fs::read_to_string(&log_file).expect("read reconnect log file");
    assert!(
        logged.contains("Warning: reconnect attempt failed; retrying"),
        "-E log file must capture reconnect warnings:\n{logged}"
    );
    assert!(
        logged.contains("Reconnected; some output exceeded server replay buffer."),
        "-E log file must capture truncated replay diagnostic:\n{logged}"
    );

    server_driver.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
