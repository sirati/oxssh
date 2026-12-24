//! Deterministic E2E regression tests for Audit 4A #4 and Audit 4B #1 & #3:
//! - Audit 4A #4: `SessionResume` must not auto-activate `nested_passthrough_enabled` before an
//!   explicit `ShellAssistConfig` frame.
//! - Audit 4B #1: Re-binding a different grant on `SessionResume` immediately cancels prior
//!   non-lease reverse listeners (`entry.forwards.cancel_all()`).
//! - Audit 4B #3: In-process sessions opened or resumed BEFORE `mint_forward_grant` are tracked
//!   per `OxConnEntry` and still revoke the grant on `SessionEnded`.

use super::*;
use oxssh_core::WindowSize;
use oxssh_shell::{ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, encode_apc_frame};
use tokio::net::TcpStream;

async fn assert_port_closed(port: u16, label: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).await.is_err() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: reverse listener port {port} stayed open"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn rebind_different_grant_cancels_prior_non_lease_reverse_listener() {
    let dir = TempDirGuard::new("oxssh-audit4b-rebind-rev");
    let host_key = HostKeyPair::generate_ed25519("a4b-rebind.local").unwrap();
    let user_key = gen_ed25519_key();
    let auth_keys = user_key.public_key().to_openssh().unwrap();

    let server = RunningServer::start(make_server_options(host_key, dir.path(), &auth_keys))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();

    let c1 = HandshakeRacer::connect(pubkey_params(port, "alice", user_key))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (grant_1, secret_1) = c1.mint_forward_grant().await.unwrap();
    let (grant_2, secret_2) = c1.mint_forward_grant().await.unwrap();
    let (sid, s_sec, sess) = start_persistent_sleep_session(&c1, "rebind-rev").await;
    drop(sess);

    let active_res = HandshakeRacer::connect(session_resume_params(port, "alice", sid, s_sec))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    active_res
        .bind_forward_grant(grant_1, &secret_1)
        .await
        .unwrap();

    // Open a non-lease reverse TCP listener under `grant_1` and establish a live stream on it.
    let mut rev_1 = active_res
        .listen_reverse_tcp("127.0.0.1", 0)
        .await
        .expect("listen_reverse_tcp under grant_1");
    let rev_port_1 = rev_1.bound_port();
    assert!(rev_port_1 > 0);

    let mut tcp_peer = TcpStream::connect(("127.0.0.1", rev_port_1))
        .await
        .expect("connect to grant_1 reverse listener");
    let mut incoming = timeout(Duration::from_secs(3), rev_1.accept())
        .await
        .expect("accept timeout")
        .expect("accept reverse stream under grant_1");
    tcp_peer.write_all(b"g1-ping").await.unwrap();
    let mut rbuf = [0u8; 7];
    timeout(Duration::from_secs(3), incoming.stream.read_exact(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf, b"g1-ping");

    // Re-bind `grant_2` on the same SessionResume connection -> MUST cancel `grant_1`'s listener!
    active_res
        .bind_forward_grant(grant_2, &secret_2)
        .await
        .unwrap();

    assert_port_closed(rev_port_1, "rebind grant_1 -> grant_2").await;
    let mut after = [0u8; 16];
    let peer_eof = timeout(Duration::from_secs(2), tcp_peer.read(&mut after)).await;
    assert!(
        matches!(peer_eof, Ok(Ok(0)) | Ok(Err(_))),
        "active non-lease reverse stream from grant_1 must terminate on re-bind"
    );

    // Opening a fresh reverse listener under `grant_2` still succeeds and cancels on grant_2 revoke.
    let rev_2 = active_res
        .listen_reverse_tcp("127.0.0.1", 0)
        .await
        .expect("listen_reverse_tcp under grant_2");
    let rev_port_2 = rev_2.bound_port();
    assert!(TcpStream::connect(("127.0.0.1", rev_port_2)).await.is_ok());

    c1.revoke_forward_grant(grant_2, secret_2).await.unwrap();
    assert_port_closed(rev_port_2, "revoke grant_2").await;

    drop(rev_1);
    drop(rev_2);
    active_res.close();
    c1.close();
    let _ = server.sessions().terminate(sid).await;
    server.shutdown().await;
}

#[tokio::test]
async fn preexisting_in_process_session_opened_or_resumed_before_mint_revokes_on_session_end() {
    let dir = TempDirGuard::new("oxssh-audit4b-pre-sess");
    let host_key = HostKeyPair::generate_ed25519("a4b-presess.local").unwrap();
    let user_key = gen_ed25519_key();
    let auth_keys = user_key.public_key().to_openssh().unwrap();

    let server = RunningServer::start(make_server_options(host_key, dir.path(), &auth_keys))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();

    // 1. Open an in-process persistent session FIRST, then mint grant SECOND.
    let c1 = HandshakeRacer::connect(pubkey_params(port, "alice", user_key.clone()))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (sid1, _sec1, sess1) = start_persistent_sleep_session(&c1, "pre-open").await;
    drop(sess1);
    let (g1, gsec1) = c1.mint_forward_grant().await.unwrap();

    let fwd1 = HandshakeRacer::connect(forward_resume_params(port, "alice", g1, gsec1.clone()))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    c1.end_session(sid1).await.unwrap();
    timeout(Duration::from_secs(3), fwd1.connection().closed())
        .await
        .expect("grant minted after pre-existing session open must revoke on SessionEnded");
    assert!(
        HandshakeRacer::connect(forward_resume_params(port, "alice", g1, gsec1))
            .await
            .is_err(),
        "grant minted after pre-existing session open must reject new ForwardResume after SessionEnded"
    );

    // 2. Resume an existing in-process session on a fresh FullAccount connection FIRST, then mint.
    let (sid2, sec2, sess2) = start_persistent_sleep_session(&c1, "pre-resume").await;
    drop(sess2);
    c1.close();

    let c2 = HandshakeRacer::connect(pubkey_params(port, "alice", user_key))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (_info, resumed2) = c2.resume_session(sid2, sec2, 0).await.unwrap();
    let (g2, gsec2) = c2.mint_forward_grant().await.unwrap();
    drop(resumed2);

    let fwd2 = HandshakeRacer::connect(forward_resume_params(port, "alice", g2, gsec2.clone()))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    c2.end_session(sid2).await.unwrap();
    timeout(Duration::from_secs(3), fwd2.connection().closed())
        .await
        .expect("grant minted after session resume must revoke on SessionEnded");
    assert!(
        HandshakeRacer::connect(forward_resume_params(port, "alice", g2, gsec2))
            .await
            .is_err(),
        "grant minted after session resume must reject new ForwardResume after SessionEnded"
    );

    c2.close();
    server.shutdown().await;
}

#[tokio::test]
async fn session_resume_does_not_auto_enable_nested_passthrough_without_shell_assist_config() {
    let dir = TempDirGuard::new("oxssh-audit4a-resume-np");
    let host_key = HostKeyPair::generate_ed25519("a4a-resnp.local").unwrap();
    let user_key = gen_ed25519_key();
    let auth_keys = user_key.public_key().to_openssh().unwrap();

    let server = RunningServer::start(make_server_options(host_key, dir.path(), &auth_keys))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();

    let mut p1 = pubkey_params(port, "alice", user_key);
    p1.capabilities.shell_assist = true;
    p1.capabilities.nested_passthrough = true;
    let c1 = HandshakeRacer::connect(p1).await.unwrap().into_ox_quic().unwrap();
    let (sid, secret, mut sess) = c1.open_session(Some("np-resume".into()), true).await.unwrap();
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
    sess.request_exec("stty -echo raw 2>/dev/null || true; printf 'READY\\n'; cat")
        .await
        .unwrap();
    timeout(Duration::from_secs(5), async {
        loop {
            match sess.recv_message().await.unwrap() {
                Some(OxMessage::SessionData { payload, .. })
                    if payload.windows(5).any(|w| w == b"READY") =>
                {
                    break;
                }
                Some(_) => {}
                None => panic!("session closed before READY"),
            }
        }
    })
    .await
    .unwrap();
    drop(sess);
    c1.close();

    // Resume with capabilities.nested_passthrough = true, WITHOUT sending ShellAssistConfig!
    let mut p2 = session_resume_params(port, "alice", sid, secret.clone());
    p2.capabilities.shell_assist = true;
    p2.capabilities.nested_passthrough = true;
    let c2 = HandshakeRacer::connect(p2).await.unwrap().into_ox_quic().unwrap();
    let (_info, mut resumed) = c2.resume_session(sid, secret, 0).await.unwrap();

    let beacon = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 999,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let mut input = beacon.clone();
    input.extend_from_slice(b"END_MARK\n");
    resumed.send_input(1, input).await.unwrap();

    let mut raw_out = Vec::new();
    let mut saw_assist_payload = false;
    timeout(Duration::from_secs(5), async {
        loop {
            match resumed.recv_message().await.unwrap() {
                Some(OxMessage::SessionData { payload, .. }) => {
                    raw_out.extend_from_slice(&payload);
                    if raw_out.windows(8).any(|w| w == b"END_MARK") {
                        break;
                    }
                }
                Some(OxMessage::ShellAssistPayload { .. }) => {
                    saw_assist_payload = true;
                }
                Some(_) => {}
                None => break,
            }
        }
    })
    .await
    .expect("timed out waiting for echoed END_MARK");

    assert!(
        !saw_assist_payload,
        "SessionResume must not emit ShellAssistPayload before explicit ShellAssistConfig"
    );
    assert!(
        raw_out.windows(beacon.len()).any(|w| w == beacon.as_slice()),
        "SessionResume must leave nested_passthrough_enabled=false so raw APC bytes pass untouched"
    );

    drop(resumed);
    c2.close();
    let _ = server.sessions().terminate(sid).await;
    server.shutdown().await;
}
