use super::*;

#[path = "echo_servers.rs"]
mod echo_servers;

// ============================================================================
// Test 5: TCP, UDP, Unix Socket, Agent, and X11 Forwarding + Policy Checks
// ============================================================================

#[tokio::test]
async fn test5_all_forwarding_modes_and_policy_enforcement() {
    let tmp = TempDirGuard::new("oxsshd-fwd");
    let host_key = HostKeyPair::generate_ed25519("fwd-test-host").unwrap();
    let user_key = gen_ed25519_key();

    let (tcp_echo_port, udp_echo_port) = echo_servers::start().await;

    let mut cfg = base_test_server_config();
    cfg.allow_tcp_forwarding = AllowForwarding::Yes;
    cfg.allow_udp_forwarding = AllowForwarding::Yes;
    cfg.allow_stream_local_forwarding = AllowForwarding::Yes;
    cfg.allow_agent_forwarding = true;
    cfg.x11_forwarding = true;
    cfg.x11_display_offset = 40;
    cfg.permit_tunnel = PermitTunnel::No;

    let server = RunningServer::start(make_server_options(cfg, host_key, tmp.path(), &[&user_key]))
        .await
        .expect("start fwd server");
    let port = server.local_addr().port();

    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();

    // 5a. Direct TCP forwarding (`-L`) & Stdio forwarding (`-W`)
    let mut tcp_ch = client
        .open_direct_tcp("127.0.0.1", tcp_echo_port, "127.0.0.1", 5555)
        .await
        .expect("open_direct_tcp");
    tcp_ch.write_all(b"tcp-direct-ping").await.unwrap();
    let mut buf = [0u8; 32];
    let n = tcp_ch.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"tcp-direct-ping");
    drop(tcp_ch);

    let mut stdio_ch = client
        .open_stdio("127.0.0.1", tcp_echo_port)
        .await
        .expect("open_stdio");
    stdio_ch.write_all(b"stdio-ping").await.unwrap();
    let n = stdio_ch.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"stdio-ping");
    drop(stdio_ch);

    // 5b. Reverse TCP forwarding (`-R`) + Cancel
    let mut rev_tcp = client
        .listen_reverse_tcp("127.0.0.1", 0)
        .await
        .expect("listen_reverse_tcp");
    let rev_port = rev_tcp.bound_port();
    assert!(rev_port > 0);

    let rev_client_task = tokio::spawn(async move {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", rev_port))
            .await
            .unwrap();
        s.write_all(b"rev-tcp-req").await.unwrap();
        let mut r = [0u8; 32];
        let n = s.read(&mut r).await.unwrap();
        r[..n].to_vec()
    });
    let mut incoming = timeout(Duration::from_secs(5), rev_tcp.accept())
        .await
        .unwrap()
        .expect("accept reverse tcp");
    let n = incoming.stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"rev-tcp-req");
    incoming.stream.write_all(b"rev-tcp-resp").await.unwrap();
    let reply = rev_client_task.await.unwrap();
    assert_eq!(reply, b"rev-tcp-resp");
    rev_tcp.cancel().await.expect("cancel reverse tcp");

    // 5c. Direct UDP forwarding (`-L udp:...`)
    let mut udp_ch = client
        .open_direct_udp("127.0.0.1", udp_echo_port)
        .await
        .expect("open_direct_udp");
    udp_ch.send("", b"udp-direct-hello".to_vec()).await.unwrap();
    let (_peer, payload) = timeout(Duration::from_secs(5), udp_ch.recv())
        .await
        .unwrap()
        .expect("udp recv");
    assert_eq!(payload, b"udp-direct-hello");
    drop(udp_ch);

    // 5d. Reverse UDP forwarding (`-R udp:...`) + Cancel
    let mut rev_udp = client
        .listen_reverse_udp("127.0.0.1", 0)
        .await
        .expect("listen_reverse_udp");
    let rev_udp_port = rev_udp.bound_port().expect("bound UDP port");
    let rev_udp_ch_id = rev_udp.channel_id();

    let ext_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    ext_udp
        .send_to(b"rev-udp-q", ("127.0.0.1", rev_udp_port))
        .await
        .unwrap();
    let (peer_str, q_payload) = timeout(Duration::from_secs(5), rev_udp.recv())
        .await
        .unwrap()
        .expect("rev udp recv");
    assert_eq!(q_payload, b"rev-udp-q");
    rev_udp.send(peer_str, b"rev-udp-a".to_vec()).await.unwrap();
    let mut rbuf = [0u8; 64];
    let (rn, _) = timeout(Duration::from_secs(5), ext_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..rn], b"rev-udp-a");
    client
        .cancel_reverse_udp(rev_udp_ch_id)
        .await
        .expect("cancel reverse udp");

    // 5e. Unix domain socket forwarding (`StreamLocalOpen`, `StreamLocalListen` + mask/unlink, `Cancel`)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let local_uds_path = tmp.path().join("echo.sock");
        let uds_listener = tokio::net::UnixListener::bind(&local_uds_path).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = uds_listener.accept().await {
                let mut b = [0u8; 64];
                if let Ok(n) = s.read(&mut b).await {
                    let _ = s.write_all(&b[..n]).await;
                }
            }
        });

        let mut sl_open = client
            .open_streamlocal(local_uds_path.to_str().unwrap())
            .await
            .expect("open_streamlocal");
        sl_open.write_all(b"uds-direct").await.unwrap();
        let n = sl_open.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"uds-direct");

        // Remote StreamLocalListen with bind_mask=0o177 -> mode 0o600
        let rev_uds_path = tmp.path().join("rev.sock");
        let mut rev_sl = client
            .listen_streamlocal(rev_uds_path.to_str().unwrap(), 0o177, true)
            .await
            .expect("listen_streamlocal");
        let mode = std::fs::metadata(&rev_uds_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let rev_uds_clone = rev_uds_path.clone();
        let uds_peer = tokio::spawn(async move {
            let mut s = tokio::net::UnixStream::connect(&rev_uds_clone)
                .await
                .unwrap();
            s.write_all(b"uds-rev-in").await.unwrap();
            let mut r = [0u8; 32];
            let n = s.read(&mut r).await.unwrap();
            r[..n].to_vec()
        });
        let mut accepted_sl = timeout(Duration::from_secs(5), rev_sl.accept())
            .await
            .unwrap()
            .expect("accept streamlocal");
        let n = accepted_sl.stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"uds-rev-in");
        accepted_sl.stream.write_all(b"uds-rev-out").await.unwrap();
        assert_eq!(uds_peer.await.unwrap(), b"uds-rev-out");

        rev_sl.cancel().await.expect("cancel streamlocal");
        assert!(!rev_uds_path.exists(), "socket must be unlinked on cancel");
    }

    // 5f. Agent forwarding (`SSH_AUTH_SOCK` + `SO_PEERCRED` -> `AgentChannelOpen`)
    #[cfg(unix)]
    {
        let mut agent_rx = client
            .request_agent_forwarding()
            .await
            .expect("request_agent_forwarding");

        // Run a tiny command inside the server session that prints $SSH_AUTH_SOCK!
        let (sock_out, _, sock_code) =
            ox_exec_collect(&client, "printf '%s' \"$SSH_AUTH_SOCK\"").await;
        assert_eq!(sock_code, 0);
        let agent_sock_path = PathBuf::from(String::from_utf8(sock_out).unwrap());
        assert!(
            agent_sock_path.exists(),
            "SSH_AUTH_SOCK path {} must exist",
            agent_sock_path.display()
        );

        let agent_client_task = tokio::spawn(async move {
            let mut s = tokio::net::UnixStream::connect(&agent_sock_path)
                .await
                .expect("connect to forwarded SSH_AUTH_SOCK");
            s.write_all(b"agent-identities-req").await.unwrap();
            let mut r = [0u8; 64];
            let n = s.read(&mut r).await.unwrap();
            r[..n].to_vec()
        });

        let mut agent_ch = timeout(Duration::from_secs(5), agent_rx.recv())
            .await
            .unwrap()
            .expect("receive AgentChannelOpen");
        let n = agent_ch.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"agent-identities-req");
        agent_ch.write_all(b"agent-identities-ok").await.unwrap();
        assert_eq!(agent_client_task.await.unwrap(), b"agent-identities-ok");
    }

    // 5g. X11 forwarding (`DISPLAY` bound -> `X11ChannelOpen`)
    #[cfg(unix)]
    {
        let cookie = oxssh_platform::generate_mit_magic_cookie().unwrap();
        let mut x11_rx = client
            .request_x11_forwarding(true, oxssh_platform::X11_AUTH_PROTOCOL, &cookie, 0)
            .await
            .expect("request_x11_forwarding");

        let (disp_out, _, disp_code) = ox_exec_collect(&client, "printf '%s' \"$DISPLAY\"").await;
        assert_eq!(disp_code, 0);
        let disp_str = String::from_utf8(disp_out).unwrap();
        let parsed = oxssh_platform::parse_display(&disp_str).expect("parse remote DISPLAY");
        let x11_port = oxssh_platform::X11_TCP_BASE_PORT + parsed.display_number;

        let x11_peer = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", x11_port))
                .await
                .unwrap();
            s.write_all(b"x11-setup").await.unwrap();
            let mut r = [0u8; 32];
            let n = s.read(&mut r).await.unwrap();
            r[..n].to_vec()
        });
        let mut x11_ch = timeout(Duration::from_secs(5), x11_rx.recv())
            .await
            .unwrap()
            .expect("receive X11ChannelOpen");
        let n = x11_ch.stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"x11-setup");
        x11_ch.stream.write_all(b"x11-ok").await.unwrap();
        assert_eq!(x11_peer.await.unwrap(), b"x11-ok");
    }

    // 5h. Policy enforcement: PermitTunnel=no rejects TunnelOpen
    let tun_err = client
        .open_tunnel(oxssh_core::TunnelMode::PointToPoint, None)
        .await;
    assert!(tun_err.is_err(), "PermitTunnel=no must reject TunnelOpen");

    client.close();
    server.shutdown().await;
}
