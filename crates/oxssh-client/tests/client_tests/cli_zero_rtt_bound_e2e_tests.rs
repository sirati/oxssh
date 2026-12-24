use super::*;

#[cfg(unix)]
#[tokio::test]
async fn cli_zero_rtt_yes_replenishes_and_authenticates_live_tls_bound_general_login() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use oxssh_core::{ResumeSecret, SessionId};
    use oxssh_crypto::{
        AuthorizedKeysVerifier, CLIENT_CHALLENGE_VAULT_FILENAME, ClientChallengeVault, HostKeyPair,
        ServerChallengePool, ServerChallengePoolConfig,
    };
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
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cli-0rtt-bound").unwrap());
    let host_fp = host_key.fingerprint_sha256().to_owned();
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());

    let pool = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig {
            data_dir: None,
            ..Default::default()
        },
    )
    .expect("spawn challenge pool");

    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    )
    .with_challenge_pool(pool.clone());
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

    let zrtt_fresh_count = Arc::new(AtomicUsize::new(0));
    let zrtt_fresh_bg = Arc::clone(&zrtt_fresh_count);
    let pool_bg = pool.clone();

    let driver = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            match ev {
                OxServerEvent::Authenticated {
                    conn,
                    zero_rtt_fresh,
                    ..
                } => {
                    conn.disable_forward_leases();
                    if zero_rtt_fresh.is_some() {
                        zrtt_fresh_bg.fetch_add(1, Ordering::SeqCst);
                    }
                }
                OxServerEvent::SessionOpen {
                    mut send, mut recv, ..
                } => {
                    let pool_s = pool_bg.clone();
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
                        // Allow the background ZeroRttDeviceRegister replenish RPC on run #1 to
                        // complete deterministically before the short CLI command exits.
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
    });

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-cli-0rtt-{}", hex::encode(rnd)));
    let cfg_home = tmp_dir.join("xdg-config");
    std::fs::create_dir_all(&cfg_home).unwrap();
    let key_path = tmp_dir.join("id_ed25519");
    std::fs::write(&key_path, user_key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let oxssh_bin = env!("CARGO_BIN_EXE_oxssh");
    let run_cli = |cmd_str: &str| {
        let mut cmd = Command::new(oxssh_bin);
        cmd.env("HOME", &tmp_dir)
            .env("XDG_CONFIG_HOME", &cfg_home)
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
                "-o",
                "ZeroRtt=yes",
                "alice@127.0.0.1",
                "--",
                cmd_str,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.spawn().expect("spawn oxssh")
    };

    // 1. First run with `ZeroRtt=yes` authenticates in 1-RTT and replenishes local vault.
    let out1 = tokio::time::timeout(Duration::from_secs(15), run_cli("echo first").wait_with_output())
        .await
        .expect("run 1 timeout")
        .expect("run 1 wait");
    assert_eq!(out1.status.code(), Some(0));
    assert_eq!(out1.stdout, b"ok\n");
    assert_eq!(zrtt_fresh_count.load(Ordering::SeqCst), 0);

    let ox_cfg_dir = cfg_home.join("oxssh");
    // Give the detached replenish task a moment to flush atomic vault rename if needed.
    for _ in 0..40 {
        if ox_cfg_dir.join(CLIENT_CHALLENGE_VAULT_FILENAME).is_file() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let vault = ClientChallengeVault::open_default(&ox_cfg_dir).expect("open replenished vault");
    assert_eq!(vault.backend_name(), "local-file");
    let alice_bucket = format!("{host_fp}\0alice");
    let count_after_1 = vault.unused_count(&alice_bucket);
    assert!(
        count_after_1 >= 4,
        "expected replenished challenges in alice vault bucket, got {count_after_1}"
    );

    // 2. Second run with `ZeroRtt=yes` pops one challenge and authenticates via live TLS-bound
    //    `ZeroRttChallengeHello` (2 RTT, zero pre-signing!).
    let out2 = tokio::time::timeout(Duration::from_secs(15), run_cli("echo second").wait_with_output())
        .await
        .expect("run 2 timeout")
        .expect("run 2 wait");
    assert_eq!(out2.status.code(), Some(0));
    assert_eq!(out2.stdout, b"ok\n");
    assert_eq!(
        zrtt_fresh_count.load(Ordering::SeqCst),
        1,
        "second CLI run with ZeroRtt=yes must authenticate via live TLS-bound 0-RTT FreshConnect"
    );

    let vault2 = ClientChallengeVault::open_default(&ox_cfg_dir).expect("reopen vault");
    assert_eq!(vault2.unused_count(&alice_bucket), count_after_1 - 1);

    driver.abort();
    server.shutdown().await;
    let _ = pool.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
