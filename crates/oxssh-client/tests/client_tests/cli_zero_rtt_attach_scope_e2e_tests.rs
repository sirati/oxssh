//! Regression test for Audit 8A Finding #4: `oxssh -o ZeroRtt=yes --attach <name>` with
//! forwarding (`-L`) and `ControlMaster` (`-M -S`) MUST authenticate with live-signed
//! `FreshConnect` (`FullAccount` scope, NOT `SessionResume` scope) and fall back cleanly to
//! `SessionOpen` with a single 0-RTT sign when the saved session already exited.

use super::*;

#[cfg(unix)]
#[tokio::test]
async fn cli_zero_rtt_attach_keeps_full_account_scope_for_forwards_control_master_and_exited_session()
{
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use oxssh_core::{ResumeSecret, SessionId};
    use oxssh_crypto::{
        AuthorizedKeysVerifier, CLIENT_CHALLENGE_VAULT_FILENAME, ClientChallengeVault, HostKeyPair,
        ServerChallengePool, ServerChallengePoolConfig,
    };
    use oxssh_proto::{
        FORWARD_RESUME_V1, ForwardGrantReply, OxMessage, read_message, write_message,
    };
    use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
    use oxssh_transport::oxssh_quic::{ForwardGrantOp, ForwardGrantStreamRequest};
    use oxssh_transport::{
        DdosConfig, DualServer, DualServerConfig, ExtensionNegotiateAnswer, OxMultipathHub,
        OxQuicServerConfig, OxServerAuth, OxServerEvent,
    };
    use rand::RngCore;
    use tokio::process::Command;
    use tokio::sync::mpsc;

    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).unwrap();
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cli-0rtt-attach").unwrap());
    let host_fp = host_key.fingerprint_sha256().to_owned();
    let host_x25519 = host_key.x25519_public_bytes();
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());

    let pool = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig { data_dir: None, ..Default::default() },
    )
    .unwrap();
    let hub = OxMultipathHub::spawn_default();
    let (grant_tx, mut grant_rx) = mpsc::channel::<ForwardGrantStreamRequest>(32);
    hub.set_forward_grant_handler(grant_tx);

    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key), OxServerAuth::authorized_keys(verifier),
    )
    .with_challenge_pool(pool.clone())
    .with_multipath_hub(hub);
    ox_cfg.auth_failure_floor = Duration::ZERO;
    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), host_key, Some(ox_cfg), None, None,
    );
    srv_cfg.ddos = DdosConfig::default();
    srv_cfg.ddos.penalties.enabled = false;

    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let port = server.local_addr().port();

    let (auth_count, zrtt_fresh_count, zrtt_resume_scope_count) = (
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    );
    let (resume_attempt_count, mint_count) =
        (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (auth_bg, fresh_bg, rscope_bg, resume_bg, mint_bg, pool_bg) = (
        Arc::clone(&auth_count),
        Arc::clone(&zrtt_fresh_count),
        Arc::clone(&zrtt_resume_scope_count),
        Arc::clone(&resume_attempt_count),
        Arc::clone(&mint_count),
        pool.clone(),
    );

    let driver = tokio::spawn(async move {
        loop {
            tokio::select! {
                ev = backends.ox_quic_rx.recv() => {
                    let Some(ev) = ev else { break };
                    match ev {
                        OxServerEvent::Authenticated {
                            conn,
                            resumed_session,
                            zero_rtt_fresh,
                            ..
                        } => {
                            conn.disable_forward_leases();
                            auth_bg.fetch_add(1, Ordering::SeqCst);
                            if zero_rtt_fresh.is_some() {
                                fresh_bg.fetch_add(1, Ordering::SeqCst);
                            }
                            if resumed_session.is_some() {
                                rscope_bg.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                        OxServerEvent::ExtensionNegotiate { extensions, reply, .. } => {
                            let supported = extensions.into_iter().filter(|e| e == FORWARD_RESUME_V1).collect();
                            let _ = reply.send(ExtensionNegotiateAnswer {
                                supported, max_rx_ram_bytes: 0, max_datagram_bytes: 0,
                            });
                        }
                        OxServerEvent::SessionResume { mut send, .. } => {
                            resume_bg.fetch_add(1, Ordering::SeqCst);
                            tokio::spawn(async move {
                                let _ = write_message(&mut send, &OxMessage::ErrorNotice {
                                    code: 404, message: "saved session already exited".into(),
                                }).await;
                                let _ = send.finish();
                            });
                        }
                        OxServerEvent::SessionOpen { mut send, mut recv, .. } => {
                            let pool_s = pool_bg.clone();
                            tokio::spawn(async move {
                                let _ = write_message(
                                    &mut send,
                                    &OxMessage::SessionOpened {
                                        session_id: SessionId([0xA1; 16]),
                                        resume_secret: ResumeSecret([0xA2; 32]),
                                    },
                                )
                                .await;
                                while let Ok(msg) = read_message(&mut recv).await {
                                    if matches!(msg, OxMessage::ExecRequest { .. }) {
                                        break;
                                    }
                                }
                                for _ in 0..40 {
                                    if pool_s.stats().await.is_ok_and(|s| s.total_issued > 0) {
                                        break;
                                    }
                                    tokio::time::sleep(Duration::from_millis(25)).await;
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
                req = grant_rx.recv() => {
                    let Some(req) = req else { break };
                    let reply = match req.op {
                        ForwardGrantOp::Mint => {
                            let n = mint_bg.fetch_add(1, Ordering::SeqCst) as u8 + 1;
                            ForwardGrantReply {
                                ok: true,
                                grant_id: Some(SessionId([n; 16])),
                                grant_secret: Some(ResumeSecret([n.wrapping_add(0x40); 32])),
                                message: String::new(),
                            }
                        }
                        _ => ForwardGrantReply {
                            ok: true,
                            grant_id: None,
                            grant_secret: None,
                            message: String::new(),
                        },
                    };
                    let _ = req.reply.send(reply);
                }
            }
        }
    });

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-cli-0rtt-att-{}", hex::encode(rnd)));
    let cfg_home = tmp_dir.join("xdg-config");
    let ox_cfg_dir = cfg_home.join("oxssh");
    std::fs::create_dir_all(&ox_cfg_dir).unwrap();
    std::fs::set_permissions(&ox_cfg_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let key_path = tmp_dir.join("id_ed25519");
    std::fs::write(&key_path, user_key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let oxssh_bin = env!("CARGO_BIN_EXE_oxssh");
    let run_cli = |extra: &[&str]| {
        let mut cmd = Command::new(oxssh_bin);
        cmd.env("HOME", &tmp_dir)
            .env("XDG_CONFIG_HOME", &cfg_home)
            .args([
                "-F", "/dev/null",
                "-p", &port.to_string(),
                "-i", key_path.to_str().unwrap(),
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "BatchMode=yes",
                "-o", "PersistSession=no",
                "-o", "TcpCompanion=no",
                "-o", "ZeroRtt=yes",
            ])
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.spawn().expect("spawn oxssh")
    };

    // 1. Seed alice's 0-RTT vault bucket.
    let o1 = tokio::time::timeout(
        Duration::from_secs(15),
        run_cli(&["alice@127.0.0.1", "--", "echo seed"]).wait_with_output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(o1.status.code(), Some(0));
    for _ in 0..40 {
        if ox_cfg_dir.join(CLIENT_CHALLENGE_VAULT_FILENAME).is_file() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let alice_bucket = format!("{host_fp}\0alice");
    let before_attach = ClientChallengeVault::open_default(&ox_cfg_dir)
        .unwrap()
        .unused_count(&alice_bucket);
    assert!(before_attach >= 4);

    // 2. Write a saved session record named "dev" (whose remote session already exited).
    let saved_json = serde_json::json!([{
        "remote_user": "alice",
        "host": "127.0.0.1",
        "quic_port": port,
        "session_id": serde_json::to_value(SessionId([0x55; 16])).unwrap(),
        "name": "dev",
        "resume_secret": serde_json::to_value(ResumeSecret([0x66; 32])).unwrap(),
        "server_x25519_pub": host_x25519.to_vec(),
        "host_key_fingerprint": host_fp,
    }]);
    let saved_path = ox_cfg_dir.join("client_sessions.json");
    std::fs::write(&saved_path, serde_json::to_vec(&saved_json).unwrap()).unwrap();
    std::fs::set_permissions(&saved_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    // 3. Run `--attach dev -L ... -M -S ...` with `ZeroRtt=yes`!
    let ctl_str = tmp_dir.join("ctl.sock").to_str().unwrap().to_owned();
    let o2 = tokio::time::timeout(
        Duration::from_secs(15),
        run_cli(&[
            "--attach", "dev", "-L", "127.0.0.1:0:127.0.0.1:9999",
            "-M", "-S", &ctl_str, "-o", "ControlPersist=no",
            "alice@127.0.0.1", "--", "echo attached",
        ])
        .wait_with_output(),
    )
    .await.unwrap().unwrap();
    assert_eq!(o2.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&o2.stderr));
    assert_eq!(o2.stdout, b"ok\n");

    // Must have authenticated ONCE via 0-RTT FreshConnect (FullAccount scope), NOT SessionResume!
    assert_eq!(auth_count.load(Ordering::SeqCst), 2, "must not re-authenticate on exited saved session");
    assert_eq!(zrtt_fresh_count.load(Ordering::SeqCst), 1, "--attach must use FreshConnect 0-RTT");
    assert_eq!(zrtt_resume_scope_count.load(Ordering::SeqCst), 0, "must NEVER downgrade to SessionResume scope");
    assert_eq!(resume_attempt_count.load(Ordering::SeqCst), 1, "must attempt SessionResume then fall back to SessionOpen");
    assert_eq!(mint_count.load(Ordering::SeqCst), 1, "-L + -M must mint ForwardGrant under FullAccount scope");

    let after_attach = ClientChallengeVault::open_default(&ox_cfg_dir)
        .unwrap()
        .unused_count(&alice_bucket);
    assert_eq!(after_attach, before_attach - 1, "must consume strictly 1 challenge");

    driver.abort();
    server.shutdown().await;
    let _ = pool.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
