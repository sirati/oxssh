use super::*;

#[cfg(unix)]
#[tokio::test]
async fn cli_half_close_resilience_no_ephemeral_acks_and_real_drop_errors() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use oxssh_core::{ResumeSecret, SessionId};
    use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair};
    use oxssh_proto::{OxMessage, read_message, write_message};
    use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
    use oxssh_transport::{
        DdosConfig, DualServer, DualServerConfig, OxQuicServerConfig, OxServerAuth, OxServerEvent,
    };
    use rand::RngCore;
    use tokio::process::Command;

    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cli-halfclose").unwrap());
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());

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
    let ephemeral_acks_seen = Arc::new(AtomicUsize::new(0));
    let acks_srv = Arc::clone(&ephemeral_acks_seen);

    let driver = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen {
                conn,
                mut send,
                mut recv,
                ..
            } = ev
            {
                let acks_c = Arc::clone(&acks_srv);
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([0x51; 16]),
                            resume_secret: ResumeSecret([0x62; 32]),
                        },
                    )
                    .await;
                    let cmd = loop {
                        match read_message(&mut recv).await {
                            Ok(OxMessage::ExecRequest { command }) => break command,
                            Ok(_) => {}
                            Err(_) => return,
                        }
                    };
                    if cmd.starts_with("LARGE_OPEN_STDIN:") {
                        let reader = tokio::spawn(async move {
                            while let Ok(msg) = read_message(&mut recv).await {
                                if matches!(msg, OxMessage::SessionAck { .. }) {
                                    acks_c.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        });
                        for i in 0..32u64 {
                            let _ = write_message(
                                &mut send,
                                &OxMessage::SessionData {
                                    offset: i * 16_384,
                                    is_stderr: false,
                                    compressed_zstd: false,
                                    payload: vec![b'K'; 16_384],
                                },
                            )
                            .await;
                        }
                        let _ = write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                        let _ = send.finish();
                        let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
                        reader.abort();
                    } else if cmd == "UNPATCHED_DROP_RECV" {
                        // Drop `recv` (emitting STOP_SENDING(0)) BEFORE writing stdout+stderr+exit!
                        drop(recv);
                        tokio::time::sleep(Duration::from_millis(40)).await;
                        for i in 0..32u64 {
                            let _ = write_message(
                                &mut send,
                                &OxMessage::SessionData {
                                    offset: i * 16_384,
                                    is_stderr: false,
                                    compressed_zstd: false,
                                    payload: vec![b'U'; 16_384],
                                },
                            )
                            .await;
                        }
                        let _ = write_message(
                            &mut send,
                            &OxMessage::SessionData {
                                offset: 32 * 16_384,
                                is_stderr: true,
                                compressed_zstd: false,
                                payload: b"remote-err-detail\n".to_vec(),
                            },
                        )
                        .await;
                        let _ = write_message(&mut send, &OxMessage::ExitStatus { code: 7 }).await;
                        let _ = send.finish();
                        let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
                    } else if cmd == "HARD_CONN_DROP" {
                        let _ = write_message(
                            &mut send,
                            &OxMessage::SessionData {
                                offset: 0,
                                is_stderr: false,
                                compressed_zstd: false,
                                payload: vec![b'D'; 4096],
                            },
                        )
                        .await;
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        conn.connection()
                            .close(quinn::VarInt::from_u32(9), b"forced transport drop");
                    }
                });
            }
        }
    });

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-cli-halfclose-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key_path = tmp_dir.join("id_ed25519");
    std::fs::write(&key_path, user_key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let oxssh_bin = env!("CARGO_BIN_EXE_oxssh");
    let spawn_oxssh = |remote_cmd: &str| {
        Command::new(oxssh_bin)
            .args([
                "-F",
                "/dev/null",
                "-p",
                &port.to_string(),
                "-i",
                key_path.to_str().unwrap(),
                "-o",
                "StrictHostKeyChecking=no",
                "-o",
                "UserKnownHostsFile=/dev/null",
                "-o",
                "BatchMode=yes",
                "-o",
                "PersistSession=no",
                "-o",
                "TcpCompanion=no",
                "alice@127.0.0.1",
                "--",
                remote_cmd,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn oxssh")
    };

    // 1. Large (~20 KB) command with open stdin (no `-n`) + 512 KiB stdout -> 0 SessionAcks, exit 0.
    let large_cmd = format!("LARGE_OPEN_STDIN:{}", "x".repeat(20 * 1024));
    let mut child1 = spawn_oxssh(&large_cmd);
    let _keep_stdin_open = child1.stdin.take().unwrap();
    let out1 = tokio::time::timeout(Duration::from_secs(15), child1.wait_with_output())
        .await
        .expect("large open-stdin command timeout")
        .expect("wait_with_output");
    assert_eq!(out1.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out1.stderr));
    assert_eq!(out1.stdout.len(), 512 * 1024);
    assert!(out1.stdout.iter().all(|&b| b == b'K'));
    assert_eq!(
        ephemeral_acks_seen.load(Ordering::Relaxed),
        0,
        "non-persistent exec must not send SessionAck"
    );

    // 2. Unpatched server drops `recv` (STOP_SENDING(0)) BEFORE 512 KiB stdout + stderr + exit 7
    //    while client pipes 4 MiB stdin -> exact stdout, exact stderr, exit code 7 (never 255).
    let mut child2 = spawn_oxssh("UNPATCHED_DROP_RECV");
    let mut sin2 = child2.stdin.take().unwrap();
    let feeder = tokio::spawn(async move {
        let chunk = vec![b'P'; 64 * 1024];
        for _ in 0..64 {
            if sin2.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = sin2.shutdown().await;
    });
    let out2 = tokio::time::timeout(Duration::from_secs(15), child2.wait_with_output())
        .await
        .expect("unpatched peer STOP_SENDING timeout")
        .expect("wait_with_output");
    feeder.abort();
    let err2 = String::from_utf8_lossy(&out2.stderr);
    assert_eq!(out2.status.code(), Some(7), "unexpected exit; stderr={err2}");
    assert_eq!(out2.stdout.len(), 512 * 1024);
    assert!(out2.stdout.iter().all(|&b| b == b'U'));
    assert!(err2.contains("remote-err-detail"), "missing remote stderr: {err2}");
    assert!(!err2.contains("sending stopped by peer"), "spurious stop error: {err2}");
    assert!(!err2.contains("session writer closed"), "spurious writer closed: {err2}");

    // 3. Real QUIC connection drop MUST still fail with non-zero exit (255), never exit 0.
    let mut child3 = spawn_oxssh("HARD_CONN_DROP");
    let _keep_stdin3 = child3.stdin.take().unwrap();
    let out3 = tokio::time::timeout(Duration::from_secs(15), child3.wait_with_output())
        .await
        .expect("hard conn drop timeout")
        .expect("wait_with_output");
    assert_eq!(
        out3.status.code(),
        Some(255),
        "real QUIC connection drop must return 255, stderr={}",
        String::from_utf8_lossy(&out3.stderr)
    );

    driver.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
