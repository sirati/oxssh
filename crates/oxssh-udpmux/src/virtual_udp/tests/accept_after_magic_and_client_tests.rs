use super::*;

#[tokio::test]
async fn accept_after_magic_and_client_shutdown_frame_work() {
    use crate::frame::{MAGIC, write_hello};
    use tokio::io::AsyncReadExt;

    let dummy_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target_addr = dummy_udp.local_addr().unwrap();

    let bridge = MuxServerBridge::spawn(MuxServerConfig::new(target_addr));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_addr = listener.local_addr().unwrap();
    let token = random_session_token();

    // Simulate oxsshd reading the 4-byte magic prefix before handing off to accept_after_magic.
    let bridge_accept = bridge.clone();
    let accept_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut magic = [0u8; 4];
        stream.read_exact(&mut magic).await.unwrap();
        assert_eq!(&magic, MAGIC);
        bridge_accept.accept_after_magic(stream).await.unwrap();
    });

    let (client_pool, _rx) = MuxPool::spawn(MuxPoolConfig {
        num_links: 1,
        enable_keepalives: false,
        ..Default::default()
    })
    .unwrap();

    let mut stream = TcpStream::connect(tcp_addr).await.unwrap();
    write_hello(&mut stream, &Hello::new(token, 0, 1).unwrap())
        .await
        .unwrap();
    let _down = client_pool.install_tcp_link(0, stream).await.unwrap();
    accept_task.await.unwrap();

    assert_eq!(bridge.active_sessions().await.unwrap(), 1);

    // Send one UDP payload through the demuxed link and confirm arrival on dummy_udp.
    client_pool
        .send_frame(Frame::data(0, Bytes::from_static(b"demux-ok"), false))
        .await
        .unwrap();
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(Duration::from_secs(3), dummy_udp.recv_from(&mut buf))
        .await
        .expect("UDP delivery timed out")
        .unwrap();
    assert_eq!(&buf[..n], b"demux-ok");

    // Broadcast KIND_SHUTDOWN and confirm the server bridge reaps the session cleanly.
    assert_eq!(client_pool.broadcast(Frame::shutdown()).await.unwrap(), 1);
    tokio::time::timeout(Duration::from_secs(3), async {
        while bridge.active_sessions().await.unwrap() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("server bridge should reap session on KIND_SHUTDOWN");

    client_pool.shutdown().await.unwrap();
    bridge.shutdown().await.unwrap();
}
