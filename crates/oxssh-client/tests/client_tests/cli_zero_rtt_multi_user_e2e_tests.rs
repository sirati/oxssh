//! Regression test for Audit 8A Finding #3: multi-user `ZeroRtt=yes` logins (`alice@host`
//! then `root@host`) against the same host fingerprint MUST NOT collide in `ClientChallengeVault`
//! or `zero_rtt_vault_keys.json` and MUST NOT trigger `InvalidEnvelope` or DDoS penalties.

use super::*;

#[cfg(unix)]
#[tokio::test]
async fn cli_zero_rtt_multi_user_same_host_keeps_isolated_buckets_and_zero_ddos_penalty() {
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use oxssh_config::PenaltyConfig;
    use oxssh_core::{ResumeSecret, SessionId};
    use oxssh_crypto::{
        AuthorizedKeysVerifier, CLIENT_CHALLENGE_VAULT_FILENAME, ClientChallengeVault, HostKeyPair,
        ServerChallengePool, ServerChallengePoolConfig, ssh_fingerprint_sha256,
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
    let alice_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).unwrap();
    let root_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).unwrap();
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cli-0rtt-multi-user").unwrap());
    let host_fp = host_key.fingerprint_sha256().to_owned();
    let auth_lines = format!(
        "{}\n{}",
        alice_key.public_key().to_openssh().unwrap(),
        root_key.public_key().to_openssh().unwrap()
    );
    let verifier = AuthorizedKeysVerifier::parse(&auth_lines);

    let pool = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig {
            data_dir: None,
            ..Default::default()
        },
    )
    .unwrap();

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
    // Keep DDoS penalties enabled (NOT exempting loopback) so any cross-user InvalidEnvelope
    // would immediately penalize 127.0.0.1 and fail the test!
    srv_cfg.ddos = DdosConfig {
        penalties: PenaltyConfig {
            enabled: true,
            authfail_secs: 5,
            min_secs: 5,
            max_secs: 30,
            ..PenaltyConfig::default()
        },
        ..DdosConfig::default()
    };

    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let port = server.local_addr().port();

    let zrtt_alice = Arc::new(AtomicUsize::new(0));
    let zrtt_root = Arc::new(AtomicUsize::new(0));
    let za_bg = Arc::clone(&zrtt_alice);
    let zr_bg = Arc::clone(&zrtt_root);
    let pool_bg = pool.clone();

    let driver = tokio::spawn(async move {
        let mut expected_issued = 0u64;
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            match ev {
                OxServerEvent::Authenticated {
                    conn,
                    zero_rtt_fresh,
                    ..
                } => {
                    conn.disable_forward_leases();
                    if zero_rtt_fresh.is_some() {
                        if conn.username == "alice" {
                            za_bg.fetch_add(1, Ordering::SeqCst);
                        } else if conn.username == "root" {
                            zr_bg.fetch_add(1, Ordering::SeqCst);
                        }
                    } else {
                        expected_issued += 1;
                    }
                }
                OxServerEvent::SessionOpen {
                    mut send,
                    mut recv,
                    ..
                } => {
                    let pool_s = pool_bg.clone();
                    let min_batches = expected_issued;
                    tokio::spawn(async move {
                        let _ = write_message(
                            &mut send,
                            &OxMessage::SessionOpened {
                                session_id: SessionId([0x93; 16]),
                                resume_secret: ResumeSecret([0x94; 32]),
                            },
                        )
                        .await;
                        while let Ok(msg) = read_message(&mut recv).await {
                            if matches!(msg, OxMessage::ExecRequest { .. }) {
                                break;
                            }
                        }
                        for _ in 0..40 {
                            if pool_s
                                .stats()
                                .await
                                .is_ok_and(|s| s.total_issued >= min_batches * 8)
                            {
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
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-cli-0rtt-mu-{}", hex::encode(rnd)));
    let cfg_home = tmp_dir.join("xdg-config");
    std::fs::create_dir_all(&cfg_home).unwrap();
    let alice_key_path = tmp_dir.join("id_alice");
    let root_key_path = tmp_dir.join("id_root");
    std::fs::write(&alice_key_path, alice_key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    std::fs::write(&root_key_path, root_key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    std::fs::set_permissions(&alice_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(&root_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let oxssh_bin = env!("CARGO_BIN_EXE_oxssh");
    let run_as = |user: &str, key_path: &std::path::Path, cmd_str: &str| {
        let mut cmd = Command::new(oxssh_bin);
        cmd.env("HOME", &tmp_dir)
            .env("XDG_CONFIG_HOME", &cfg_home)
            .args([
                "-F", "/dev/null",
                "-p", &port.to_string(),
                "-i", key_path.to_str().unwrap(),
                "-o", "IdentitiesOnly=yes",
                "-o", "StrictHostKeyChecking=no",
                "-o", "UserKnownHostsFile=/dev/null",
                "-o", "BatchMode=yes",
                "-o", "PersistSession=no",
                "-o", "TcpCompanion=no",
                "-o", "ZeroRtt=yes",
                &format!("{user}@127.0.0.1"),
                "--",
                cmd_str,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.spawn().expect("spawn oxssh")
    };

    let ox_cfg_dir = cfg_home.join("oxssh");
    let alice_bucket = format!("{host_fp}\0alice");
    let root_bucket = format!("{host_fp}\0root");

    // 1. alice@127.0.0.1 replenishes alice's bucket.
    let o1 = tokio::time::timeout(
        Duration::from_secs(15),
        run_as("alice", &alice_key_path, "echo a1").wait_with_output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(o1.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&o1.stderr));
    for _ in 0..40 {
        if ox_cfg_dir.join(CLIENT_CHALLENGE_VAULT_FILENAME).is_file() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let alice_after_1 = ClientChallengeVault::open_default(&ox_cfg_dir)
        .unwrap()
        .unused_count(&alice_bucket);
    assert!(alice_after_1 >= 4);

    // 2. root@127.0.0.1 MUST NOT pop alice's challenge, MUST NOT trigger DDoS penalty, and MUST
    //    replenish root's own bucket cleanly.
    let o2 = tokio::time::timeout(
        Duration::from_secs(15),
        run_as("root", &root_key_path, "echo r1").wait_with_output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(o2.status.code(), Some(0), "stderr: {}", String::from_utf8_lossy(&o2.stderr));
    assert_eq!(zrtt_alice.load(Ordering::SeqCst), 0);
    assert_eq!(zrtt_root.load(Ordering::SeqCst), 0);
    let v_after_2 = ClientChallengeVault::open_default(&ox_cfg_dir).unwrap();
    assert_eq!(
        v_after_2.unused_count(&alice_bucket),
        alice_after_1,
        "root login MUST NOT burn alice's cached challenges"
    );
    let root_after_2 = v_after_2.unused_count(&root_bucket);
    assert!(root_after_2 >= 4, "root login must replenish its own vault bucket");

    // 3. Second alice login uses alice's 0-RTT bucket; second root login uses root's 0-RTT bucket!
    let o3 = tokio::time::timeout(
        Duration::from_secs(15),
        run_as("alice", &alice_key_path, "echo a2").wait_with_output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(o3.status.code(), Some(0));
    assert_eq!(zrtt_alice.load(Ordering::SeqCst), 1);

    let o4 = tokio::time::timeout(
        Duration::from_secs(15),
        run_as("root", &root_key_path, "echo r2").wait_with_output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(o4.status.code(), Some(0));
    assert_eq!(zrtt_root.load(Ordering::SeqCst), 1);

    let v_final = ClientChallengeVault::open_default(&ox_cfg_dir).unwrap();
    assert_eq!(v_final.unused_count(&alice_bucket), alice_after_1 - 1);
    assert_eq!(v_final.unused_count(&root_bucket), root_after_2 - 1);
    assert!(
        server
            .ddos()
            .is_blocked(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
            .unwrap()
            .is_none(),
        "multi-user ZeroRtt=yes logins must incur zero DDoS penalty"
    );

    // Key hints file must keep separate per-account key fingerprints without clobbering.
    let hints_raw = std::fs::read(ox_cfg_dir.join("zero_rtt_vault_keys.json")).unwrap();
    let hints: HashMap<String, String> = serde_json::from_slice(&hints_raw).unwrap();
    assert_eq!(
        hints.get(&alice_bucket).map(String::as_str),
        Some(ssh_fingerprint_sha256(alice_key.public_key()).as_str())
    );
    assert_eq!(
        hints.get(&root_bucket).map(String::as_str),
        Some(ssh_fingerprint_sha256(root_key.public_key()).as_str())
    );

    driver.abort();
    server.shutdown().await;
    let _ = pool.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
