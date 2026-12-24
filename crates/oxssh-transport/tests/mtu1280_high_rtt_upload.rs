//! Regression tests for `oxssh_transport_config` (`LossTolerantBbrFactory` + 2 MiB
//! `stream_receive_window`) + `AdaptiveRedundancySocket` over a simulated 1280-MTU
//! (1252 B max UDP payload), 235 ms RTT, 10 MB/s (`qlen=300`) bottleneck path.

#[path = "mtu1280_high_rtt_upload/bridge.rs"]
mod bridge;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bridge::{MtuBottleBridge, MtuBridgeConfig, MtuBridgeStats};
use oxssh_core::ALPN_OXSSH_V1;
use oxssh_crypto::{
    ClientTlsOptions, HostKeyPair, HostKeyPolicy, KnownHostsStore, ServerTlsOptions,
    build_client_tls_config, build_server_tls_config,
};
use oxssh_transport::oxssh_transport_config;
use quinn_flaky::{
    AdaptiveRedundancySocket, FlakyMetrics, RedundancyConfig, build_client_config,
    build_server_config, flaky_endpoint_config, spawn_quinn_loss_feeder,
};

const MTU1280_MAX_UDP_PAYLOAD: usize = 1252;
const ONE_WAY_DELAY: Duration = Duration::from_micros(117_500); // 235 ms RTT
const BOTTLENECK_BPS: f64 = 10_000_000.0; // 10 MB/s
const BOTTLENECK_QLEN: usize = 300;
const CHUNK_SIZE: usize = 64 * 1024;

struct UploadBurstReport {
    bytes_received: usize,
    elapsed: Duration,
    throughput_bps: f64,
    client_metrics: FlakyMetrics,
    server_metrics: FlakyMetrics,
    bridge_stats: MtuBridgeStats,
}

async fn run_upload_burst(
    total_bytes: usize,
    loss_rate: f64,
    seed: u64,
) -> UploadBurstReport {
    let host = Arc::new(HostKeyPair::generate_ed25519("mtu1280-upload-host").unwrap());
    let server_tls = build_server_tls_config(
        &host,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
            server_names: vec!["localhost".into()],
            enable_zero_rtt: false,
        },
    )
    .unwrap();
    let srv_transport = Arc::new(oxssh_transport_config(true, 60, 10));
    let server_cfg = build_server_config(server_tls, srv_transport).unwrap();
    let server_sock = AdaptiveRedundancySocket::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        RedundancyConfig::server(),
    )
    .unwrap();
    let server_ep = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        Some(server_cfg),
        Arc::clone(&server_sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let bridge = MtuBottleBridge::start(
        server_addr,
        MtuBridgeConfig {
            max_udp_payload: MTU1280_MAX_UDP_PAYLOAD,
            one_way_delay: ONE_WAY_DELAY,
            rate_bps: BOTTLENECK_BPS,
            qlen: BOTTLENECK_QLEN,
            loss_rate,
            seed,
        },
    )
    .await
    .unwrap();
    let target_addr = bridge.client_facing_addr();

    let server_task = tokio::spawn(async move {
        let incoming = server_ep.accept().await.expect("incoming quic conn");
        let conn = incoming.await.expect("accept quic conn");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept upload stream");
        let mut hasher = blake3::Hasher::new();
        let mut received = 0usize;
        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            match recv.read(&mut buf).await {
                Ok(Some(n)) => {
                    hasher.update(&buf[..n]);
                    received += n;
                }
                Ok(None) => break,
                Err(e) => panic!(
                    "server upload stream read failed after {received} bytes (close={:?}): {e}",
                    conn.close_reason()
                ),
            }
        }
        assert!(
            conn.close_reason().is_none(),
            "unexpected server connection close during upload: {:?}",
            conn.close_reason()
        );
        let digest = hasher.finalize();
        send.write_all(digest.as_bytes()).await.expect("write digest");
        send.finish().expect("finish server reply");
        let _ = send.stopped().await;
        (received, *digest.as_bytes(), conn)
    });

    let client_sock = AdaptiveRedundancySocket::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        RedundancyConfig::client(),
    )
    .unwrap();
    let (client_tls, _verified_rx) = build_client_tls_config(ClientTlsOptions {
        target_host: "localhost".into(),
        target_port: target_addr.port(),
        known_hosts: KnownHostsStore::default(),
        policy: HostKeyPolicy::AcceptNew,
        prompt_callback: None,
        alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
        enable_zero_rtt: false,
    })
    .unwrap();
    let cli_transport = Arc::new(oxssh_transport_config(true, 60, 10));
    let client_cfg = build_client_config(client_tls, cli_transport).unwrap();
    let mut client_ep = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        None,
        Arc::clone(&client_sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    client_ep.set_default_client_config(client_cfg);

    let client_conn = tokio::time::timeout(
        Duration::from_secs(10),
        client_ep.connect(target_addr, "localhost").unwrap(),
    )
    .await
    .expect("handshake timed out")
    .expect("handshake failed");
    let feeder = spawn_quinn_loss_feeder(client_conn.clone(), Arc::clone(&client_sock));

    let mut chunk = vec![0u8; CHUNK_SIZE];
    blake3::Hasher::new()
        .update(b"oxssh-mtu1280-high-rtt-burst")
        .finalize_xof()
        .fill(&mut chunk);

    let started = Instant::now();
    let (mut send, mut recv) = client_conn.open_bi().await.expect("open upload stream");
    let mut expected_hasher = blake3::Hasher::new();
    let mut remaining = total_bytes;
    while remaining > 0 {
        let take = remaining.min(chunk.len());
        expected_hasher.update(&chunk[..take]);
        send.write_all(&chunk[..take]).await.unwrap_or_else(|e| {
            panic!(
                "client upload write failed with {remaining} bytes left (close={:?}): {e}",
                client_conn.close_reason()
            )
        });
        remaining -= take;
    }
    send.finish().expect("finish upload stream");

    let mut reply_digest = [0u8; 32];
    recv.read_exact(&mut reply_digest)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "failed reading server digest (close={:?}): {e}",
                client_conn.close_reason()
            )
        });
    let elapsed = started.elapsed();

    assert!(
        client_conn.close_reason().is_none(),
        "unexpected client connection close: {:?}",
        client_conn.close_reason()
    );
    assert_eq!(reply_digest, *expected_hasher.finalize().as_bytes());

    let (bytes_received, server_digest, server_conn) = server_task.await.expect("server task");
    assert_eq!(server_digest, reply_digest);

    // Let telemetry actors process the final batch of RedundancyHeaders.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let client_metrics = client_sock.metrics();
    let server_metrics = server_sock.metrics();
    let bridge_stats = bridge.stats();

    feeder.abort();
    client_conn.close(0u32.into(), b"done");
    server_conn.close(0u32.into(), b"done");

    let throughput_bps = total_bytes as f64 / elapsed.as_secs_f64();
    UploadBurstReport {
        bytes_received,
        elapsed,
        throughput_bps,
        client_metrics,
        server_metrics,
        bridge_stats,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtu1280_high_rtt_clean_10mib_upload_burst_preserves_zero_bulk_dup_and_low_raw_loss() {
    const TOTAL_BYTES: usize = 10 * 1024 * 1024;
    let report = tokio::time::timeout(
        Duration::from_secs(15),
        run_upload_burst(TOTAL_BYTES, 0.0, 0x1280_0001),
    )
    .await
    .expect("clean 10 MiB upload burst timed out");

    assert_eq!(report.bytes_received, TOTAL_BYTES);
    assert!(report.bridge_stats.forwarded > 5_000, "{:?}", report.bridge_stats);
    assert!(report.bridge_stats.mtu_dropped > 0, "PMTUD must hit 1280-MTU cap: {:?}", report.bridge_stats);
    assert_eq!(report.bridge_stats.random_dropped, 0);
    assert!(
        report.bridge_stats.queue_dropped < 50,
        "unexpected qlen=300 congestion collapse: {:?}",
        report.bridge_stats
    );
    assert!(
        report.server_metrics.raw_loss_rate < 0.01,
        "expected upload receiver raw_loss < 1% during clean PMTUD, got {:.4} (bridge={:?}, server={:?})",
        report.server_metrics.raw_loss_rate,
        report.bridge_stats,
        report.server_metrics
    );
    assert!(
        report.client_metrics.quic_loss_rate < 0.01,
        "expected upload sender quic_loss < 1% during clean PMTUD, got {:.4} (client={:?})",
        report.client_metrics.quic_loss_rate,
        report.client_metrics
    );
    assert_eq!(report.server_metrics.redundancy_factor, 1, "{:?}", report.server_metrics);
    assert_eq!(
        report.bridge_stats.bulk_duplicated, 0,
        "bulk short-header packets must never be duplicated: {:?}",
        report.bridge_stats
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtu1280_high_rtt_5pct_random_loss_upload_burst_sustains_bbr_throughput() {
    const TOTAL_BYTES: usize = 6 * 1024 * 1024;
    const MIN_THROUGHPUT_BPS: f64 = 1_500_000.0; // >= 1.5 MB/s

    let report = tokio::time::timeout(
        Duration::from_secs(15),
        run_upload_burst(TOTAL_BYTES, 0.05, 0x1280_0005),
    )
    .await
    .expect("5% loss upload burst timed out");

    assert_eq!(report.bytes_received, TOTAL_BYTES);
    assert!(report.bridge_stats.random_dropped > 100, "{:?}", report.bridge_stats);
    assert_eq!(
        report.bridge_stats.bulk_duplicated, 0,
        "bulk short-header packets must never be duplicated under 5% loss: {:?}",
        report.bridge_stats
    );
    assert!(
        report.throughput_bps >= MIN_THROUGHPUT_BPS,
        "expected LossTolerantBbrFactory throughput >= 1.5 MB/s under 5% loss at 235 ms RTT, \
         got {:.2} MB/s in {:.2}s (bridge={:?}, client={:?}, server={:?})",
        report.throughput_bps / 1_000_000.0,
        report.elapsed.as_secs_f64(),
        report.bridge_stats,
        report.client_metrics,
        report.server_metrics
    );
}
