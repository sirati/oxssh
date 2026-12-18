use super::*;

#[cfg(unix)]
#[tokio::test]
async fn cli_bulk_half_duplex_stdin_without_eof_with_warm_tcp_companion_never_stalls() {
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

    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cli-halfduplex").unwrap());
    let pub_line = user_key.public_key().to_openssh().unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&pub_line);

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

    // Server backend: reads exact `target_bytes` from `SessionInput` WITHOUT waiting for stdin
    // EOF, then immediately replies with `<count>\n` + `ExitStatus { code: 0 }`, mirroring
    // `nix-daemon --stdio` waiting on a NAR upload while stdin stays open.
    let server_driver = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen {
                mut send, mut recv, ..
            } = ev
            {
                tokio::spawn(async move {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionOpened {
                            session_id: SessionId([0x42; 16]),
                            resume_secret: ResumeSecret([0x24; 32]),
                        },
                    )
                    .await;
                    let target_bytes: usize = loop {
                        match read_message(&mut recv).await {
                            Ok(OxMessage::ExecRequest { command }) => {
                                break command.trim().parse().unwrap_or(0);
                            }
                            Ok(_) => {}
                            Err(_) => return,
                        }
                    };
                    let mut received: usize = 0;
                    while received < target_bytes {
                        match read_message(&mut recv).await {
                            Ok(OxMessage::SessionInput { payload, .. }) => {
                                received += payload.len();
                            }
                            Ok(_) => {}
                            Err(_) => return,
                        }
                    }
                    let reply = format!("{received}\n").into_bytes();
                    let _ = write_message(
                        &mut send,
                        &OxMessage::SessionData {
                            offset: 0,
                            is_stderr: false,
                            compressed_zstd: false,
                            payload: reply,
                        },
                    )
                    .await;
                    let _ = write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                    let _ = send.finish();
                });
            }
        }
    });

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-cli-halfduplex-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let key_path = tmp_dir.join("id_ed25519");
    std::fs::write(
        &key_path,
        user_key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let oxssh_bin = env!("CARGO_BIN_EXE_oxssh");

    // Test an exact 8 KiB multiple (stdin BufReader tail regression), a non-aligned byte count,
    // AND a 12 MiB+ upload (> 256 x 32 KiB writer queue depth) to verify smooth backpressure
    // during `nix copy` / `scp` / `rsync` bulk uploads.
    for &total_bytes in &[
        2 * 1024 * 1024usize,
        2 * 1024 * 1024 + 13_712usize,
        12 * 1024 * 1024 + 13_712usize,
    ] {
        let mut child = Command::new(oxssh_bin)
            .arg("-F")
            .arg("/dev/null")
            .arg("-p")
            .arg(port.to_string())
            .arg("-i")
            .arg(&key_path)
            .arg("-o")
            .arg("StrictHostKeyChecking=no")
            .arg("-o")
            .arg("UserKnownHostsFile=/dev/null")
            .arg("-o")
            .arg("BatchMode=yes")
            .arg("-o")
            .arg("TcpCompanion=auto")
            .arg("alice@127.0.0.1")
            .arg("--")
            .arg(total_bytes.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn oxssh");

        let mut sin = child.stdin.take().unwrap();
        let mut sout = child.stdout.take().unwrap();

        let writer = tokio::spawn(async move {
            let chunk = vec![0x5Au8; 64 * 1024];
            let mut rem = total_bytes;
            while rem > 0 {
                let n = rem.min(chunk.len());
                sin.write_all(&chunk[..n]).await.expect("write oxssh stdin");
                rem -= n;
            }
            sin.flush().await.expect("flush oxssh stdin");
            // Keep `sin` open WITHOUT closing stdin (no EOF!) until stdout reply arrives.
            sin
        });

        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(15), async {
            let mut buf = [0u8; 64];
            loop {
                let n = sout.read(&mut buf).await.expect("read oxssh stdout");
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
                if out.ends_with(b"\n") {
                    break;
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "oxssh CLI stalled on {total_bytes}-byte half-duplex transfer without stdin EOF!"
            )
        });

        assert_eq!(
            String::from_utf8_lossy(&out).trim(),
            total_bytes.to_string(),
            "byte-exact delivery mismatch for {total_bytes} bytes"
        );
        let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .expect("oxssh exit timeout")
            .expect("oxssh wait");
        assert!(status.success(), "oxssh exited with {status:?}");
        let _sin = writer.await.expect("writer join");
    }

    server_driver.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
