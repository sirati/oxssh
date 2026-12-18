//! Loopback echo targets for direct TCP, stdio and UDP forwarding.
use super::*;

pub(super) async fn start() -> (u16, u16) {
    // Local TCP echo server
    let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Local UDP echo server
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_port = udp_echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    (tcp_echo_port, udp_echo_port)
}
