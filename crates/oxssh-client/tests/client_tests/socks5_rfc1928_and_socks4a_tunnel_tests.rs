use super::*;

#[tokio::test]
async fn socks5_rfc1928_and_socks4a_tunnel_forwarding_end_to_end() {
    let echo_addr = spawn_tcp_echo_server().await;
    let registry =
        ForwardRegistryActor::spawn(ForwardConnector::DirectLocal, ForwardOptions::default());

    let entry = registry
        .add_forward(ForwardSpec::DynamicSocks {
            bind_host: "127.0.0.1".into(),
            bind_port: 0,
        })
        .await
        .expect("start dynamic SOCKS listener");
    let socks_addr: SocketAddr = entry.bound_addr.parse().expect("valid SOCKS bound addr");

    // (a) SOCKS5 IPv4 CONNECT handshake + bidirectional echo.
    {
        let mut client = TcpStream::connect(socks_addr)
            .await
            .expect("connect socks5");
        // Greeting: VER=5, NMETHODS=2, METHODS=[0x02(userpass), 0x00(noauth)]
        client.write_all(&[0x05, 0x02, 0x02, 0x00]).await.unwrap();
        let mut method_rep = [0u8; 2];
        client.read_exact(&mut method_rep).await.unwrap();
        assert_eq!(method_rep, [0x05, 0x00]);

        // Request: VER=5, CMD=1(CONNECT), RSV=0, ATYP=1(IPv4), 127.0.0.1, port
        let p = echo_addr.port().to_be_bytes();
        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, p[0], p[1]])
            .await
            .unwrap();
        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], 0x00); // succeeded

        // Pump payload through tunnel.
        client.write_all(b"hello-socks5-ipv4").await.unwrap();
        let mut echoed = [0u8; 17];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello-socks5-ipv4");
    }

    // (b) SOCKS5 DOMAINNAME (ATYP=0x03) CONNECT handshake.
    {
        let mut client = TcpStream::connect(socks_addr)
            .await
            .expect("connect socks5 domain");
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut method_rep = [0u8; 2];
        client.read_exact(&mut method_rep).await.unwrap();
        assert_eq!(method_rep, [0x05, 0x00]);

        let domain = b"localhost";
        let p = echo_addr.port().to_be_bytes();
        let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&p);
        client.write_all(&req).await.unwrap();

        let mut rep = [0u8; 10];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0], 0x05);
        assert_eq!(rep[1], 0x00);

        client.write_all(b"socks5-domain-ok").await.unwrap();
        let mut echoed = [0u8; 16];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"socks5-domain-ok");
    }

    // (c) SOCKS5 rejects client offering only unsupported auth methods (`0xFF`).
    {
        let mut client = TcpStream::connect(socks_addr)
            .await
            .expect("connect socks5 bad auth");
        client.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
        let mut rep = [0u8; 2];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0xFF]);
    }

    // (d) SOCKS4a domain resolution & tunnel.
    {
        let mut client = TcpStream::connect(socks_addr)
            .await
            .expect("connect socks4a");
        let p = echo_addr.port().to_be_bytes();
        // VER=4, CD=1, PORT, DSTIP=0.0.0.1 (SOCKS4a), userid="", domain="localhost\0"
        let mut req = vec![0x04, 0x01, p[0], p[1], 0, 0, 0, 1, 0x00];
        req.extend_from_slice(b"localhost\0");
        client.write_all(&req).await.unwrap();

        let mut rep = [0u8; 8];
        client.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep[0], 0x00);
        assert_eq!(rep[1], 0x5A); // granted

        client.write_all(b"socks4a-works!").await.unwrap();
        let mut echoed = [0u8; 14];
        client.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"socks4a-works!");
    }

    registry.shutdown().await.expect("shutdown registry");
}

// ============================================================================
// 4. ForwardRegistryActor Live Add / List / Cancel + UDP NAT GC Tests
// ============================================================================

#[tokio::test]
async fn forward_registry_actor_live_add_list_cancel_and_tcp_relay() {
    let echo_addr = spawn_tcp_echo_server().await;
    let registry =
        ForwardRegistryActor::spawn(ForwardConnector::DirectLocal, ForwardOptions::default());

    assert!(registry.list_forwards().await.unwrap().is_empty());

    // Live add local TCP forward (`-L 127.0.0.1:0:127.0.0.1:<echo_port>`).
    let local_spec = ForwardSpec::Local {
        bind: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 0,
        },
        target: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
        },
    };
    let added_local = registry
        .add_forward(local_spec.clone())
        .await
        .expect("add -L");
    let local_bound: SocketAddr = added_local.bound_addr.parse().unwrap();

    // Live add dynamic SOCKS forward (`-D 127.0.0.1:0`).
    let socks_spec = ForwardSpec::DynamicSocks {
        bind_host: "127.0.0.1".into(),
        bind_port: 0,
    };
    let added_socks = registry
        .add_forward(socks_spec.clone())
        .await
        .expect("add -D");

    // List active forwards (`~#`).
    let list = registry.list_forwards().await.expect("list forwards");
    assert_eq!(list.len(), 2);
    let formatted = format_active_forwards(&list);
    assert!(formatted.contains("local"));
    assert!(formatted.contains("dynamic-socks"));

    // Verify TCP forwarding pumps bytes cleanly.
    {
        let mut stream = TcpStream::connect(local_bound).await.expect("connect -L");
        stream.write_all(b"ping-local-tcp").await.unwrap();
        let mut buf = [0u8; 14];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-local-tcp");
    }

    // Cancel local forward by exact spec.
    registry
        .cancel_forward(&local_spec)
        .await
        .expect("cancel -L");
    let list_after_1 = registry.list_forwards().await.unwrap();
    assert_eq!(list_after_1.len(), 1);
    assert_eq!(list_after_1[0].id, added_socks.id);

    // Cancel SOCKS forward via `~C` `CancelTarget::DynamicBind`.
    let cancelled = registry
        .cancel_by_target(&CancelTarget::DynamicBind {
            bind_host: "127.0.0.1".into(),
            bind_port: 0,
        })
        .await
        .expect("cancel -KD");
    assert_eq!(cancelled, socks_spec);
    assert!(registry.list_forwards().await.unwrap().is_empty());

    // Give stopped listener a moment to drop and confirm the port is closed.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(TcpStream::connect(local_bound).await.is_err());

    registry.shutdown().await.expect("shutdown registry");
}

#[tokio::test]
async fn forward_registry_local_udp_nat_forwarding_and_idle_gc() {
    // Spawn local UDP echo target.
    let echo_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let echo_addr = echo_udp.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = echo_udp.recv_from(&mut buf).await {
            let _ = echo_udp.send_to(&buf[..n], peer).await;
        }
    });

    // Configure fast idle timeout & GC interval so we empirically verify GC cleanup.
    let opts = ForwardOptions {
        udp_nat_idle_timeout: Duration::from_millis(200),
        udp_nat_gc_interval: Duration::from_millis(100),
        ..ForwardOptions::default()
    };
    let registry = ForwardRegistryActor::spawn(ForwardConnector::DirectLocal, opts);

    let udp_spec = ForwardSpec::Local {
        bind: ForwardEndpoint::Udp {
            host: "127.0.0.1".into(),
            port: 0,
        },
        target: ForwardEndpoint::Udp {
            host: "127.0.0.1".into(),
            port: echo_addr.port(),
        },
    };
    let entry = registry
        .add_forward(udp_spec.clone())
        .await
        .expect("add -L udp");
    let fwd_addr: SocketAddr = entry
        .bound_addr
        .strip_prefix("udp/")
        .expect("udp/ prefix")
        .parse()
        .expect("valid udp bound addr");

    let client_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    client_udp
        .send_to(b"oxssh-udp-datagram", fwd_addr)
        .await
        .unwrap();
    let mut resp = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), client_udp.recv_from(&mut resp))
        .await
        .expect("udp reply timeout")
        .unwrap();
    assert_eq!(&resp[..n], b"oxssh-udp-datagram");

    // Active NAT table should report 1 peer.
    let list_active = registry.list_forwards().await.unwrap();
    assert_eq!(list_active[0].active_connections, 1);

    // Wait past idle timeout + GC sweep and confirm NAT entry was garbage-collected!
    tokio::time::sleep(Duration::from_millis(400)).await;
    let list_after_gc = registry.list_forwards().await.unwrap();
    assert_eq!(list_after_gc[0].active_connections, 0);

    registry.cancel_forward(&udp_spec).await.unwrap();
    registry.shutdown().await.unwrap();
}
