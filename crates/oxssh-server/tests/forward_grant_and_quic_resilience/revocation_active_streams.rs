//! Active-stream and reverse-listener termination tests across `revoke_forward_grant` and
//! `SessionEnded` (Audit 3B Finding #1).

use super::*;
use tokio::net::TcpStream;

async fn open_lease_with_meta(
    client: &OxQuicClient,
    lease: &ForwardLease,
) -> oxssh_core::Result<(OxByteStream, Option<u16>)> {
    let (send, recv) = client
        .connection()
        .open_bi()
        .await
        .map_err(|e| oxssh_core::OxError::Transport(e.to_string()))?;
    let mut wire = OxByteStream::new(send, recv);
    write_forward_lease(&mut wire, lease).await?;
    match timeout(Duration::from_secs(5), read_message(&mut wire))
        .await
        .map_err(|_| oxssh_core::OxError::Timeout("lease reply timeout".into()))??
    {
        OxMessage::ChannelResponse {
            ok: true,
            bound_port,
            ..
        } => Ok((wire, bound_port)),
        OxMessage::ChannelResponse {
            ok: false, message, ..
        } => Err(oxssh_core::OxError::PermissionDenied(message)),
        _ => Err(oxssh_core::OxError::Protocol("unexpected lease reply".into())),
    }
}

async fn assert_stream_terminates(mut stream: OxByteStream, label: &str) {
    let mut buf = [0u8; 64];
    let res = timeout(Duration::from_secs(2), async {
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return true,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert_eq!(res, Ok(true), "{label} must terminate immediately on revoke");
}

async fn assert_listener_port_closed(port: u16, label: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if TcpStream::connect(("127.0.0.1", port)).await.is_err() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{label}: reverse listener port {port} stayed open after revoke"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn run_active_revocation_check(via_session_end: bool) {
    let tag = if via_session_end { "sess-end" } else { "explicit" };
    let dir = TempDirGuard::new(&format!("oxssh-audit3b-f1-{tag}"));
    let host_key = HostKeyPair::generate_ed25519("f1act.local").unwrap();
    let user_key = gen_ed25519_key();
    let auth_keys = user_key.public_key().to_openssh().unwrap();

    let server = RunningServer::start(make_server_options(host_key, dir.path(), &auth_keys))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();
    let echo = spawn_echo_tcp_server().await;

    let c1 = HandshakeRacer::connect(pubkey_params(port, "alice", user_key))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (grant_id, grant_secret) = c1.mint_forward_grant().await.unwrap();
    let (sid, s_sec, sess) = start_persistent_sleep_session(&c1, "f1-active").await;
    drop(sess);

    let active_res =
        HandshakeRacer::connect(session_resume_params(port, "alice", sid, s_sec))
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();
    active_res
        .bind_forward_grant(grant_id, &grant_secret)
        .await
        .unwrap();

    // 1) Active `ForwardLease` (`Connect`) proxy stream kept OPEN across revocation.
    let connect_lease = ForwardLease {
        id: SessionId(rand::random()),
        secret: ResumeSecret(rand::random()),
        generation: 0,
        endpoint: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: echo.port(),
        },
        kind: LeaseKind::Connect,
    };
    let (mut connect_wire, _) = open_lease_with_meta(&active_res, &connect_lease)
        .await
        .expect("open Connect lease");
    // Pump one live echo payload over ReplayStream and KEEP the stream open!
    let (mut lease_cli, mut lease_pump_end) = tokio::io::duplex(64 * 1024);
    let lease_task = tokio::spawn(async move {
        let mut replay = oxssh_transport::replay_stream::ReplayStream::default();
        let _ = replay.attach(&mut lease_pump_end, &mut connect_wire).await;
    });
    lease_cli.write_all(b"lease-live").await.unwrap();
    let mut lbuf = [0u8; 10];
    timeout(Duration::from_secs(3), lease_cli.read_exact(&mut lbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&lbuf, b"lease-live");

    // 2) Active `LeaseKind::Listen` reverse TCP listener kept OPEN across revocation.
    let listen_lease = ForwardLease {
        id: SessionId(rand::random()),
        secret: ResumeSecret(rand::random()),
        generation: 0,
        endpoint: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 0,
        },
        kind: LeaseKind::Listen {
            mask: 0,
            unlink: false,
        },
    };
    let (listen_wire, bound_port) = open_lease_with_meta(&active_res, &listen_lease)
        .await
        .expect("open Listen lease");
    let bound_port = bound_port.expect("Listen lease must return bound_port");
    // Confirm the backend listener accepts TCP connections BEFORE revocation.
    let probe_before = TcpStream::connect(("127.0.0.1", bound_port)).await;
    assert!(probe_before.is_ok(), "Listen lease port must accept before revoke");
    drop(probe_before);

    // 3) Active direct TCP relay stream (`open_direct_tcp`) kept OPEN across revocation.
    let mut direct_stream = active_res
        .open_direct_tcp("127.0.0.1", echo.port(), "127.0.0.1", 8010)
        .await
        .expect("open direct TCP relay");
    direct_stream.write_all(b"direct-live").await.unwrap();
    let mut dbuf = [0u8; 11];
    timeout(Duration::from_secs(3), direct_stream.read_exact(&mut dbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&dbuf, b"direct-live");

    // Trigger revocation via either `revoke_forward_grant` or `SessionEnded`.
    if via_session_end {
        c1.end_session(sid).await.unwrap();
    } else {
        c1.revoke_forward_grant(grant_id, grant_secret).await.unwrap();
    }

    // ALL THREE active forwards MUST terminate immediately!
    let mut after_lease = [0u8; 16];
    let lease_eof = timeout(Duration::from_secs(2), lease_cli.read(&mut after_lease)).await;
    assert!(
        matches!(lease_eof, Ok(Ok(0)) | Ok(Err(_))),
        "{tag}: active Connect ForwardLease proxy stream must terminate on revoke"
    );
    let _ = timeout(Duration::from_secs(2), lease_task).await;

    assert_stream_terminates(listen_wire, &format!("{tag}: Listen ForwardLease wire")).await;
    assert_listener_port_closed(bound_port, tag).await;
    assert_stream_terminates(direct_stream, &format!("{tag}: active direct TCP relay")).await;

    // Neither revoked lease may reattach (generation 1) even on full-account `c1`!
    let mut reattach_connect = connect_lease;
    reattach_connect.generation = 1;
    assert!(
        open_lease_with_meta(&c1, &reattach_connect).await.is_err(),
        "{tag}: revoked Connect lease must NOT be reattachable"
    );
    let mut reattach_listen = listen_lease;
    reattach_listen.generation = 1;
    assert!(
        open_lease_with_meta(&c1, &reattach_listen).await.is_err(),
        "{tag}: revoked Listen lease must NOT be reattachable"
    );

    active_res.close();
    c1.close();
    let _ = server.sessions().terminate(sid).await;
    server.shutdown().await;
}

#[tokio::test]
async fn revoke_forward_grant_kills_active_connect_lease_listen_lease_and_direct_relay() {
    run_active_revocation_check(false).await;
}

#[tokio::test]
async fn session_ended_kills_active_connect_lease_listen_lease_and_direct_relay() {
    run_active_revocation_check(true).await;
}
