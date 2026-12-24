use super::*;

#[cfg(unix)]
#[tokio::test]
async fn cli_plain_connection_skips_forward_grant_and_vault_while_forwards_and_control_master_mint()
{
    use std::os::unix::fs::PermissionsExt;
    use std::process::Stdio;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use oxssh_core::{ResumeSecret, SessionId};
    use oxssh_crypto::{
        AuthorizedKeysVerifier, CLIENT_CHALLENGE_VAULT_FILENAME, CLIENT_LOCAL_SEALER_KEY_FILENAME,
        HostKeyPair,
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
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cli-grant-policy").unwrap());
    let verifier = AuthorizedKeysVerifier::parse(&user_key.public_key().to_openssh().unwrap());

    let hub = OxMultipathHub::spawn_default();
    let (grant_tx, mut grant_rx) = mpsc::channel::<ForwardGrantStreamRequest>(32);
    hub.set_forward_grant_handler(grant_tx);

    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    )
    .with_multipath_hub(hub);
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

    let mint_count = Arc::new(AtomicUsize::new(0));
    let revoke_count = Arc::new(AtomicUsize::new(0));
    let mint_bg = Arc::clone(&mint_count);
    let revoke_bg = Arc::clone(&revoke_count);

    let driver = tokio::spawn(async move {
        loop {
            tokio::select! {
                ev = backends.ox_quic_rx.recv() => {
                    let Some(ev) = ev else { break };
                    match ev {
                        OxServerEvent::Authenticated { conn, .. } => {
                            conn.disable_forward_leases();
                        }
                        OxServerEvent::ExtensionNegotiate { extensions, reply, .. } => {
                            let supported = extensions
                                .into_iter()
                                .filter(|e| e == FORWARD_RESUME_V1)
                                .collect();
                            let _ = reply.send(ExtensionNegotiateAnswer {
                                supported,
                                max_rx_ram_bytes: 0,
                                max_datagram_bytes: 0,
                            });
                        }
                        OxServerEvent::SessionOpen { mut send, mut recv, .. } => {
                            tokio::spawn(async move {
                                let _ = write_message(
                                    &mut send,
                                    &OxMessage::SessionOpened {
                                        session_id: SessionId([0x81; 16]),
                                        resume_secret: ResumeSecret([0x82; 32]),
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
                req = grant_rx.recv() => {
                    let Some(req) = req else { break };
                    let reply = match req.op {
                        ForwardGrantOp::Mint => {
                            let n = mint_bg.fetch_add(1, Ordering::SeqCst) as u8 + 1;
                            ForwardGrantReply {
                                ok: true,
                                grant_id: Some(SessionId([n; 16])),
                                grant_secret: Some(ResumeSecret([n.wrapping_add(0x30); 32])),
                                message: String::new(),
                            }
                        }
                        ForwardGrantOp::Revoke { .. } => {
                            revoke_bg.fetch_add(1, Ordering::SeqCst);
                            ForwardGrantReply {
                                ok: true,
                                grant_id: None,
                                grant_secret: None,
                                message: "revoked".into(),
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
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-cli-grant-pol-{}", hex::encode(rnd)));
    let cfg_home = tmp_dir.join("xdg-config");
    std::fs::create_dir_all(&cfg_home).unwrap();
    let key_path = tmp_dir.join("id_ed25519");
    std::fs::write(&key_path, user_key.to_openssh(LineEnding::LF).unwrap()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let oxssh_bin = env!("CARGO_BIN_EXE_oxssh");
    let run_cli = |extra_args: &[&str]| {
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
            ])
            .args(extra_args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        cmd.spawn().expect("spawn oxssh")
    };

    // 1. Plain `oxssh host -- echo ok` (0 forwards, no ControlMaster):
    //    MUST NOT mint a ForwardGrant and MUST NOT create zero_rtt_vault.bin/.key!
    let out_plain = tokio::time::timeout(
        Duration::from_secs(15),
        run_cli(&["alice@127.0.0.1", "--", "echo ok"]).wait_with_output(),
    )
    .await
    .expect("plain cli timeout")
    .expect("plain cli wait");
    assert_eq!(out_plain.status.code(), Some(0));
    assert_eq!(out_plain.stdout, b"ok\n");
    assert_eq!(
        mint_count.load(Ordering::SeqCst),
        0,
        "plain oxssh command with zero forwards must NOT mint a ForwardGrant"
    );
    let ox_cfg_dir = cfg_home.join("oxssh");
    assert!(
        !ox_cfg_dir.join(CLIENT_CHALLENGE_VAULT_FILENAME).exists()
            && !ox_cfg_dir.join(CLIENT_LOCAL_SEALER_KEY_FILENAME).exists(),
        "client must NOT create disk-backed GeneralLogin 0-RTT vault files"
    );

    // 2. Connection with `-L` DOES mint 1 ForwardGrant and revokes it cleanly on exit!
    let out_fwd = tokio::time::timeout(
        Duration::from_secs(15),
        run_cli(&["-L", "127.0.0.1:0:127.0.0.1:9999", "alice@127.0.0.1", "--", "echo ok"])
            .wait_with_output(),
    )
    .await
    .expect("local forward cli timeout")
    .expect("local forward cli wait");
    assert_eq!(out_fwd.status.code(), Some(0));
    assert_eq!(out_fwd.stdout, b"ok\n");
    assert_eq!(mint_count.load(Ordering::SeqCst), 1);
    assert_eq!(revoke_count.load(Ordering::SeqCst), 1);

    // 3. Connection with `-M -S <ctl>` (ControlMaster) DOES mint 1 ForwardGrant & revokes on exit!
    let ctl_path = tmp_dir.join("ctl.sock");
    let ctl_str = ctl_path.to_str().unwrap().to_owned();
    let out_cm = tokio::time::timeout(
        Duration::from_secs(15),
        run_cli(&[
            "-M",
            "-S",
            &ctl_str,
            "-o",
            "ControlPersist=no",
            "alice@127.0.0.1",
            "--",
            "echo ok",
        ])
        .wait_with_output(),
    )
    .await
    .expect("control master cli timeout")
    .expect("control master cli wait");
    assert_eq!(out_cm.status.code(), Some(0));
    assert_eq!(out_cm.stdout, b"ok\n");
    assert_eq!(mint_count.load(Ordering::SeqCst), 2);
    assert_eq!(revoke_count.load(Ordering::SeqCst), 2);

    driver.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
