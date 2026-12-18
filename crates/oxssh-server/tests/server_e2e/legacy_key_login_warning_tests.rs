use oxssh_ssh2::SessionChannelEvent;
use ssh_key::{EcdsaCurve, HashAlg};

use super::*;

fn gen_key(alg: Algorithm) -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, alg).expect("generate test key")
}

async fn run_quic_pty_shell(port: u16, key: PrivateKey) -> (Vec<u8>, Vec<u8>) {
    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        key,
        TransportMode::Quic,
    ))
    .await
    .expect("QUIC connect")
    .into_ox_quic()
    .unwrap();

    let (_sid, _sec, mut sess) = client.open_session(None, false).await.unwrap();
    sess.set_env("HISTFILE", "/dev/null").await.unwrap();
    sess.request_pty(
        "xterm-256color",
        WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        },
        Vec::new(),
    )
    .await
    .unwrap();
    sess.request_shell().await.unwrap();
    sess.send_input(1, b" exit 0\n".to_vec()).await.unwrap();

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    timeout(Duration::from_secs(10), async {
        while let Some(msg) = sess.recv_message().await.unwrap() {
            match msg {
                OxMessage::SessionData {
                    is_stderr: true,
                    payload,
                    ..
                } => stderr.extend_from_slice(&payload),
                OxMessage::SessionData {
                    is_stderr: false,
                    payload,
                    ..
                } => stdout.extend_from_slice(&payload),
                OxMessage::SystemNotice { message, .. } => {
                    stderr.extend_from_slice(message.as_bytes());
                }
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("QUIC PTY shell timeout");
    client.close();
    (stdout, stderr)
}

async fn run_ssh2_pty_shell(port: u16, key: PrivateKey) -> (Vec<u8>, Vec<u8>) {
    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        key,
        TransportMode::Ssh2Tcp,
    ))
    .await
    .expect("SSH2 connect")
    .into_ssh2()
    .unwrap();

    let mut ch = client.open_session().await.unwrap();
    ch.set_env("HISTFILE", "/dev/null", false).await.unwrap();
    ch.request_pty(
        "xterm-256color",
        WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        },
        &[],
        true,
    )
    .await
    .unwrap();
    ch.request_shell(true).await.unwrap();
    ch.write_stdin(&b" exit 0\n"[..]).await.unwrap();

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    timeout(Duration::from_secs(10), async {
        while let Some(ev) = ch.next_event().await {
            match ev {
                SessionChannelEvent::Stdout(d) => stdout.extend_from_slice(&d),
                SessionChannelEvent::Stderr(d) => stderr.extend_from_slice(&d),
                SessionChannelEvent::ExitStatus(_) | SessionChannelEvent::Closed => break,
                _ => {}
            }
        }
    })
    .await
    .expect("SSH2 PTY shell timeout");
    let _ = client.disconnect().await;
    (stdout, stderr)
}

fn assert_legacy_warning(stderr: &[u8], expected_alg_substr: &str) {
    let text = String::from_utf8_lossy(stderr);
    assert!(
        text.contains("\x1b[31mWARNING:"),
        "expected red warning on stderr, got: {text:?}"
    );
    assert!(
        text.contains(expected_alg_substr),
        "expected algorithm {expected_alg_substr:?} in warning, got: {text:?}"
    );
    assert!(text.contains("not considered future-proof"), "got: {text:?}");
    assert!(text.contains("ssh-ed25519"), "got: {text:?}");
    assert!(text.contains("sk-ssh-ed25519@openssh.com"), "got: {text:?}");
    assert!(text.contains("mldsa44-ed25519"), "got: {text:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn legacy_key_warning_only_on_interactive_pty_shells() {
    let tmp = TempDirGuard::new("oxsshd-legacy-key-warn");
    let host_key = HostKeyPair::generate_ed25519("legacy-warn-host").unwrap();
    let rsa_key = gen_key(Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    });
    let ecdsa_key = gen_key(Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    });
    let ed25519_key = gen_key(Algorithm::Ed25519);
    let mldsa_key = gen_key(Algorithm::MlDsa44Ed25519);

    let mut cfg = base_test_server_config();
    cfg.subsystems.insert("sftp".into(), "internal-sftp".into());
    let server = RunningServer::start(make_server_options(
        cfg,
        host_key,
        tmp.path(),
        &[&rsa_key, &ecdsa_key, &ed25519_key, &mldsa_key],
    ))
    .await
    .expect("start server");
    let port = server.local_addr().port();

    // 1. QUIC interactive PTY shells: RSA & ECDSA warn; Ed25519 & ML-DSA do not.
    let (_, quic_rsa_err) = run_quic_pty_shell(port, rsa_key.clone()).await;
    assert_legacy_warning(&quic_rsa_err, "ssh-rsa");

    let (_, quic_ecdsa_err) = run_quic_pty_shell(port, ecdsa_key.clone()).await;
    assert_legacy_warning(&quic_ecdsa_err, "ecdsa-sha2-nistp256");

    let (_, quic_ed_err) = run_quic_pty_shell(port, ed25519_key.clone()).await;
    assert!(
        quic_ed_err.is_empty(),
        "ed25519 QUIC shell must not warn: {:?}",
        String::from_utf8_lossy(&quic_ed_err)
    );

    let (_, quic_pq_err) = run_quic_pty_shell(port, mldsa_key.clone()).await;
    assert!(
        quic_pq_err.is_empty(),
        "mldsa44-ed25519 QUIC shell must not warn: {:?}",
        String::from_utf8_lossy(&quic_pq_err)
    );

    // 2. SSHv2 interactive PTY shells: RSA & ECDSA warn; Ed25519 does not.
    let (_, ssh2_rsa_err) = run_ssh2_pty_shell(port, rsa_key.clone()).await;
    assert_legacy_warning(&ssh2_rsa_err, "rsa-sha2-");

    let (_, ssh2_ecdsa_err) = run_ssh2_pty_shell(port, ecdsa_key.clone()).await;
    assert_legacy_warning(&ssh2_ecdsa_err, "ecdsa-sha2-nistp256");

    let (_, ssh2_ed_err) = run_ssh2_pty_shell(port, ed25519_key.clone()).await;
    assert!(
        ssh2_ed_err.is_empty(),
        "ed25519 SSH2 shell must not warn: {:?}",
        String::from_utf8_lossy(&ssh2_ed_err)
    );

    // 3. Non-interactive `exec` with RSA & ECDSA must emit ZERO stderr warning.
    for key in [&rsa_key, &ecdsa_key] {
        let q = HandshakeRacer::connect(make_connect_params(
            port,
            "alice",
            key.clone(),
            TransportMode::Quic,
        ))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
        let (out, err, code) = ox_exec_collect(&q, "printf clean-quic").await;
        assert_eq!(code, 0);
        assert_eq!(out, b"clean-quic");
        assert!(err.is_empty(), "QUIC exec leaked stderr: {err:?}");
        q.close();

        let s = HandshakeRacer::connect(make_connect_params(
            port,
            "alice",
            key.clone(),
            TransportMode::Ssh2Tcp,
        ))
        .await
        .unwrap()
        .into_ssh2()
        .unwrap();
        let out = s.exec_capture("printf clean-ssh2").await.unwrap();
        assert_eq!(out.exit_status, Some(0));
        assert_eq!(out.stdout, b"clean-ssh2");
        assert!(out.stderr.is_empty(), "SSH2 exec leaked stderr: {:?}", out.stderr);
        let _ = s.disconnect().await;
    }

    // 4. Non-interactive SFTP with RSA must emit ZERO warning or framing pollution.
    let q_sftp = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        rsa_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();
    let (_sid, _sec, mut sess) = q_sftp.open_session(None, false).await.unwrap();
    sess.request_subsystem("sftp").await.unwrap();
    let (mut send, mut recv) = sess.into_raw_streams();
    sftp_write_pkt(&mut send, SSH_FXP_INIT, &3u32.to_be_bytes()).await;
    let (ty, _) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_VERSION);
    q_sftp.close();

    let s_sftp = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        rsa_key,
        TransportMode::Ssh2Tcp,
    ))
    .await
    .unwrap()
    .into_ssh2()
    .unwrap();
    let ch = s_sftp.open_session().await.unwrap();
    ch.request_subsystem("sftp", true).await.unwrap();
    let mut stream = ch.into_stream();
    sftp_write_pkt(&mut stream, SSH_FXP_INIT, &3u32.to_be_bytes()).await;
    let (ty, _) = sftp_read_pkt(&mut stream).await;
    assert_eq!(ty, SSH_FXP_VERSION);
    let _ = s_sftp.disconnect().await;

    server.shutdown().await;
}
