use super::*;

#[cfg(unix)]
#[tokio::test]
async fn cli_normal_exit_flushes_quic_application_close_zero_to_server() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::sync::Arc;

    use oxssh_core::{ResumeSecret, SessionId};
    use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair};
    use oxssh_proto::{OxMessage, read_message, write_message};
    use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
    use oxssh_transport::{
        DdosConfig, DualServer, DualServerConfig, OxQuicServerConfig, OxServerAuth, OxServerEvent,
    };
    use rand::RngCore;
    use tokio::process::Command;
    use tokio::sync::mpsc;

    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cli-graceful-close").unwrap());
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());

    let mut ox_cfg =
        OxQuicServerConfig::new(Arc::clone(&host_key), OxServerAuth::authorized_keys(verifier));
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
    let (conn_tx, mut conn_rx) = mpsc::channel::<quinn::Connection>(8);

    let driver = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            match ev {
                OxServerEvent::Authenticated { conn, .. } => {
                    let _ = conn_tx.send(conn.connection().clone()).await;
                }
                OxServerEvent::SessionList { reply, .. } => {
                    let _ = reply.send(Vec::new());
                }
                OxServerEvent::SessionOpen {
                    mut send, mut recv, ..
                } => {
                    tokio::spawn(async move {
                        let _ = write_message(
                            &mut send,
                            &OxMessage::SessionOpened {
                                session_id: SessionId([0x91; 16]),
                                resume_secret: ResumeSecret([0x92; 32]),
                            },
                        )
                        .await;
                        while let Ok(msg) = read_message(&mut recv).await {
                            if matches!(msg, OxMessage::ExecRequest { .. }) {
                                break;
                            }
                        }
                        let _ = write_message(
                            &mut send,
                            &OxMessage::SessionData {
                                offset: 0,
                                is_stderr: false,
                                compressed_zstd: false,
                                payload: b"ok\n".to_vec(),
                            },
                        )
                        .await;
                        let _ = write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                        let _ = send.finish();
                        let _ = tokio::time::timeout(Duration::from_secs(5), send.stopped()).await;
                    });
                }
                _ => {}
            }
        }
    });

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-cli-graceful-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key_path = tmp_dir.join("id_ed25519");
    std::fs::write(&key_path, user_key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let oxssh_bin = env!("CARGO_BIN_EXE_oxssh");
    let run_cli_case = |extra_args: &[&str]| {
        let mut cmd = Command::new(oxssh_bin);
        cmd.args([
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
        ])
        .args(extra_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        cmd.spawn().expect("spawn oxssh")
    };

    // 1. Normal command exit (`cli.rs` -> `active_transport.close_graceful().await`).
    let child1 = run_cli_case(&["alice@127.0.0.1", "--", "echo ok"]);
    let out1 = tokio::time::timeout(Duration::from_secs(15), child1.wait_with_output())
        .await
        .expect("cli exec timeout")
        .expect("wait_with_output");
    assert_eq!(out1.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out1.stderr));
    assert_eq!(out1.stdout, b"ok\n");
    let srv_conn1 = tokio::time::timeout(Duration::from_secs(2), conn_rx.recv())
        .await
        .expect("server conn1 timeout")
        .expect("server conn1");
    let reason1 = tokio::time::timeout(Duration::from_secs(2), srv_conn1.closed())
        .await
        .expect("server must receive CONNECTION_CLOSE(0) promptly without waiting for TimedOut");
    assert!(
        matches!(
            reason1,
            quinn::ConnectionError::ApplicationClosed(ref c) if c.error_code.into_inner() == 0
        ),
        "expected ApplicationClosed(0) on normal CLI exit, got: {reason1:?}"
    );

    // 2. Remote subcommand exit (`--list-sessions` in `local_cli.rs`).
    let child2 = run_cli_case(&["--list-sessions", "alice@127.0.0.1"]);
    let out2 = tokio::time::timeout(Duration::from_secs(15), child2.wait_with_output())
        .await
        .expect("cli list-sessions timeout")
        .expect("wait_with_output");
    assert_eq!(out2.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&out2.stderr));
    let srv_conn2 = tokio::time::timeout(Duration::from_secs(2), conn_rx.recv())
        .await
        .expect("server conn2 timeout")
        .expect("server conn2");
    let reason2 = tokio::time::timeout(Duration::from_secs(2), srv_conn2.closed())
        .await
        .expect("server must receive CONNECTION_CLOSE(0) on --list-sessions exit");
    assert!(
        matches!(
            reason2,
            quinn::ConnectionError::ApplicationClosed(ref c) if c.error_code.into_inner() == 0
        ),
        "expected ApplicationClosed(0) on --list-sessions exit, got: {reason2:?}"
    );

    driver.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
