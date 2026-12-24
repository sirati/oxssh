use std::future::poll_fn;

use quinn::AsyncUdpSocket;
use quinn::udp::Transmit;
use quinn_flaky::redundancy::RedundancyHeader;
use tokio::net::UdpSocket;

use super::*;

async fn send_datagram(sock: &Arc<AdaptiveRedundancySocket>, dst: SocketAddr, payload: &[u8]) {
    let tx = Transmit {
        destination: dst,
        ecn: None,
        contents: payload,
        segment_size: None,
        src_ip: None,
    };
    let mut poller = Arc::clone(sock).create_io_poller();
    loop {
        match sock.try_send(&tx) {
            Ok(()) => return,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                poll_fn(|cx| poller.as_mut().poll_writable(cx))
                    .await
                    .expect("poll_writable");
            }
            Err(e) => panic!("unexpected try_send error: {e}"),
        }
    }
}

#[tokio::test]
async fn apply_redundancy_mode_pins_fixed_under_high_loss_and_unpins_on_auto() {
    let raw_rx = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let rx_addr = raw_rx.local_addr().unwrap();

    let sock = AdaptiveRedundancySocket::bind(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        RedundancyConfig::client(),
    )
    .unwrap();

    // Fixed(1) pins the socket at 1x and resists high-loss telemetry & server feedback hints.
    apply_redundancy_mode(&sock, RedundancyMode::Fixed(1));
    assert!(sock.is_enabled());
    assert_eq!(sock.pinned_redundancy_factor(), Some(1));
    assert_eq!(sock.redundancy_factor(), 1);

    for _ in 0..10 {
        sock.feed_quic_path_sample(Some(rx_addr), 0.50, 200.0);
    }
    sock.set_redundancy_factor(3);
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(sock.pinned_redundancy_factor(), Some(1));
    assert_eq!(sock.redundancy_factor(), 1);
    assert_eq!(sock.peer_redundancy_factor(rx_addr), 1);
    let m = sock.metrics();
    assert_eq!(m.redundancy_factor, 1);
    assert!(
        m.quic_loss_rate > 0.30,
        "expected telemetry to observe high loss, got {}",
        m.quic_loss_rate
    );

    let small = vec![0x40u8; 64];
    send_datagram(&sock, rx_addr, &small).await;
    assert_eq!(sock.metrics().duplicates_sent, 0);

    let mut wire = [0u8; 256];
    let (n, _) = raw_rx.recv_from(&mut wire).await.unwrap();
    let (hdr, _) = RedundancyHeader::decode(&wire[..n]).expect("wrapped datagram");
    assert_eq!(hdr.total_copies, 1);

    // Fixed(2) pins at 2x without escalating to 3x under the same 50% loss.
    apply_redundancy_mode(&sock, RedundancyMode::Fixed(2));
    assert!(sock.is_enabled());
    assert_eq!(sock.pinned_redundancy_factor(), Some(2));
    assert_eq!(sock.redundancy_factor(), 2);

    // Auto unpins and lets adaptive scaling take over from the high-loss telemetry.
    apply_redundancy_mode(&sock, RedundancyMode::Auto);
    assert!(sock.is_enabled());
    assert_eq!(sock.pinned_redundancy_factor(), None);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(sock.redundancy_factor(), 3);

    send_datagram(&sock, rx_addr, &small).await;
    assert_eq!(sock.metrics().duplicates_sent, 2);
    for expected_copy in 0..3u8 {
        let (n, _) = raw_rx.recv_from(&mut wire).await.unwrap();
        let (hdr, _) = RedundancyHeader::decode(&wire[..n]).expect("wrapped datagram");
        assert_eq!(hdr.total_copies, 3);
        assert_eq!(hdr.copy_idx, expected_copy);
    }

    // Fixed(0) disables outer redundancy framing completely (raw vanilla QUIC passthrough).
    apply_redundancy_mode(&sock, RedundancyMode::Fixed(0));
    assert!(!sock.is_enabled());
    assert_eq!(sock.pinned_redundancy_factor(), None);

    send_datagram(&sock, rx_addr, &small).await;
    let (n, _) = raw_rx.recv_from(&mut wire).await.unwrap();
    assert_eq!(&wire[..n], small.as_slice());
    assert!(RedundancyHeader::decode(&wire[..n]).is_none());
}
