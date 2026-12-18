use super::*;
use crate::frame::{random_session_token, read_hello};
use crate::pool::{MuxPool, MuxPoolConfig, TcpLinkConnector, spawn_link_supervisors};
use std::time::Duration;
use tokio::net::TcpListener;

#[test]
fn session_tokens_are_omitted_from_debug_output() {
    let token = [171; 16];
    let hello = crate::frame::Hello::new(token, 0, 1).unwrap();
    let connector = TcpLinkConnector::new("127.0.0.1:22".parse().unwrap(), token, 1);
    assert!(!format!("{hello:?} {connector:?}").contains("171"));
}

#[tokio::test]
async fn only_configured_udp_service_can_reply() {
    let service = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (pool, inbound) = MuxPool::spawn(MuxPoolConfig {
        num_links: 1,
        enable_keepalives: false,
        telemetry_interval: Duration::ZERO,
        ..Default::default()
    })
    .unwrap();
    let (local, mut remote) = tokio::io::duplex(1024);
    let (rd, wr) = tokio::io::split(local);
    let _down = pool
        .install_link(0, Box::new(rd), Box::new(wr))
        .await
        .unwrap();
    let bridge = MuxRawUdpBridge::spawn_server(
        pool,
        inbound,
        RawUdpServerConfig::new(vec![service.local_addr().unwrap()]),
    )
    .await
    .unwrap();
    let addr = bridge.local_addrs()[0];
    other.send_to(b"unrelated", addr).await.unwrap();
    service.send_to(b"reply", addr).await.unwrap();
    let frame = tokio::time::timeout(
        Duration::from_secs(2),
        crate::frame::read_frame(&mut remote),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&frame.payload[..], b"reply");
    bridge.shutdown().await;
}

#[tokio::test]
async fn raw_udp_multi_port_forwarding_over_20_tcp_links() {
    const LINKS: usize = 20;

    // Spawn two dummy UDP echo services representing remote services behind a bastion.
    let svc0 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let svc1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let svc0_addr = svc0.local_addr().unwrap();
    let svc1_addr = svc1.local_addr().unwrap();

    let (svc_stop_tx, _) = watch::channel(false);
    let mut svc_tasks = Vec::new();
    for (tag, sock) in [(b"svc0:", svc0), (b"svc1:", svc1)] {
        let mut stop_rx = svc_stop_tx.subscribe();
        svc_tasks.push(tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    res = sock.recv_from(&mut buf) => {
                        let Ok((n, from)) = res else { break; };
                        let mut reply = Vec::with_capacity(tag.len() + n);
                        reply.extend_from_slice(tag);
                        reply.extend_from_slice(&buf[..n]);
                        let _ = sock.send_to(&reply, from).await;
                    }
                }
            }
        }));
    }

    // Stand up 20-link client & server MuxPools connected over loopback TCP.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let token = random_session_token();

    let (srv_pool, srv_in) = MuxPool::spawn(MuxPoolConfig {
        num_links: LINKS,
        enable_keepalives: false,
        ..Default::default()
    })
    .unwrap();
    let srv_accept_pool = srv_pool.clone();
    let accept_task = tokio::spawn(async move {
        for _ in 0..LINKS {
            let (mut stream, _) = listener.accept().await.unwrap();
            let hello = read_hello(&mut stream).await.unwrap();
            let _link = srv_accept_pool
                .install_tcp_link(hello.slot_idx as usize, stream)
                .await
                .unwrap();
        }
    });

    let (cli_pool, cli_in) = MuxPool::spawn(MuxPoolConfig {
        num_links: LINKS,
        enable_keepalives: false,
        ..Default::default()
    })
    .unwrap();
    let connector = Arc::new(TcpLinkConnector::new(tcp_addr, token, LINKS as u16));
    let supervisors = spawn_link_supervisors(cli_pool.clone(), connector, LINKS);

    assert_eq!(
        cli_pool.wait_for_links(LINKS, Duration::from_secs(5)).await,
        LINKS
    );
    assert_eq!(
        srv_pool.wait_for_links(LINKS, Duration::from_secs(5)).await,
        LINKS
    );
    accept_task.await.unwrap();

    // Spawn raw UDP bridges on both ends covering both services.
    let server_bridge = MuxRawUdpBridge::spawn_server(
        srv_pool.clone(),
        srv_in,
        RawUdpServerConfig::new(vec![svc0_addr, svc1_addr]),
    )
    .await
    .unwrap();

    let client_bridge = MuxRawUdpBridge::spawn_client(
        cli_pool.clone(),
        cli_in,
        RawUdpClientConfig::new(vec![
            "127.0.0.1:0".parse().unwrap(),
            "127.0.0.1:0".parse().unwrap(),
        ]),
    )
    .await
    .unwrap();

    let local_port0 = client_bridge.local_addrs()[0];
    let local_port1 = client_bridge.local_addrs()[1];

    // Send 50 datagrams to each local forwarded port and verify distinct echoed replies.
    let app0 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let app1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut rbuf = [0u8; 2048];

    for i in 0..50u32 {
        let msg0 = format!("ping0-{i}");
        app0.send_to(msg0.as_bytes(), local_port0).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), app0.recv_from(&mut rbuf))
            .await
            .expect("port 0 reply timeout")
            .unwrap();
        assert_eq!(&rbuf[..n], format!("svc0:{msg0}").as_bytes());

        let msg1 = format!("ping1-{i}");
        app1.send_to(msg1.as_bytes(), local_port1).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), app1.recv_from(&mut rbuf))
            .await
            .expect("port 1 reply timeout")
            .unwrap();
        assert_eq!(&rbuf[..n], format!("svc1:{msg1}").as_bytes());
    }

    let _ = svc_stop_tx.send(true);
    for t in svc_tasks {
        let _ = t.await;
    }
    client_bridge.shutdown().await;
    server_bridge.shutdown().await;
    supervisors.shutdown().await;
    cli_pool.shutdown().await.unwrap();
    srv_pool.shutdown().await.unwrap();
}
