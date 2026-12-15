//! End-to-end integration tests for `oxssh-multipath`:
//! 1. Dual-stack IPv4+IPv6 interleaving & multi-target alias parsing.
//! 2. Shared `handshake_id` multipath group bonding + strict anti-replay & MAC checks.
//! 3. Balanced 50/50 split-tunneling of 512 KiB with SHA-256 byte-exact ordered reassembly.
//! 4. Dominant fastest-path preference (>90% routed over fast path).
//! 5. Mid-transfer live path kill & instant 0-RTT failover with 100% lossless SHA-256 completion.
//! 6. Path-diverse interactive redundancy under 20% packet loss on BOTH paths.
//!
//! Zero locks, `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use bytes::Bytes;
use oxssh_core::HandshakeId;
use oxssh_multipath::{
    AddrFamily, AddressFamilyFilter, DEFAULT_JOIN_MAX_SKEW_MS, DialPlan, JoinOutcome,
    MultipathBond, MultipathBondConfig, MultipathGroupId, MultipathGroupRegistry,
    MultipathJoinPacket, PathId, PathIdentity, PathMetrics, ResolvedTarget, SplitPolicy,
    StripeFrame, TrafficClass, derive_group_secret, interleave_dual_stack, parse_target_list,
};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};

/// Deterministic xorshift64* PRNG for reproducible loss simulation (zero locks).
struct DeterministicRng(u64);

impl DeterministicRng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }

    fn next_f64(&mut self) -> f64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        let bits = x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11;
        (bits as f64) / ((1u64 << 53) as f64)
    }
}

/// Configuration for a simulated full-duplex network path with pipelined propagation delay,
/// independent packet loss, and an instant live kill switch.
#[derive(Clone, Copy)]
struct SimLinkConfig {
    one_way_delay: Duration,
    loss_rate: f64,
    seed: u64,
}

struct SimLinkKillHandle {
    kill_tx: watch::Sender<bool>,
}

impl SimLinkKillHandle {
    /// Immediately sever the simulated physical link, destroying all frames currently in
    /// flight inside its propagation pipeline and closing both channel endpoints.
    fn kill(&self) {
        let _ = self.kill_tx.send(true);
    }
}

/// Wire a simulated full-duplex physical path between `sender_bond` and `receiver_bond`.
async fn attach_simulated_duplex_link(
    path_id: PathId,
    sender_bond: &oxssh_multipath::MultipathBondHandle,
    receiver_bond: &oxssh_multipath::MultipathBondHandle,
    sender_metrics: PathMetrics,
    receiver_metrics: PathMetrics,
    cfg: SimLinkConfig,
) -> SimLinkKillHandle {
    let (s_out_tx, s_out_rx) = mpsc::channel::<StripeFrame>(1024);
    let (s_in_tx, s_in_rx) = mpsc::channel::<StripeFrame>(1024);
    let (r_out_tx, r_out_rx) = mpsc::channel::<StripeFrame>(1024);
    let (r_in_tx, r_in_rx) = mpsc::channel::<StripeFrame>(1024);

    let (kill_tx, kill_rx_fwd) = watch::channel(false);
    let kill_rx_rev = kill_tx.subscribe();

    spawn_delay_loss_pipe(s_out_rx, r_in_tx, cfg, kill_rx_fwd);
    spawn_delay_loss_pipe(
        r_out_rx,
        s_in_tx,
        SimLinkConfig {
            seed: cfg.seed ^ 0xA5A5_5A5A_1234_5678,
            ..cfg
        },
        kill_rx_rev,
    );

    sender_bond
        .attach_duplex_path(path_id, sender_metrics, s_out_tx, s_in_rx)
        .await
        .unwrap();
    receiver_bond
        .attach_duplex_path(path_id, receiver_metrics, r_out_tx, r_in_rx)
        .await
        .unwrap();

    SimLinkKillHandle { kill_tx }
}

/// Pipelined propagation delay + deterministic packet loss + instant kill task (zero locks).
fn spawn_delay_loss_pipe(
    mut rx: mpsc::Receiver<StripeFrame>,
    tx: mpsc::Sender<StripeFrame>,
    cfg: SimLinkConfig,
    mut kill_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut rng = DeterministicRng::new(cfg.seed);
        let mut pipeline: VecDeque<(Instant, StripeFrame)> = VecDeque::new();
        let mut rx_open = true;

        loop {
            if *kill_rx.borrow() {
                // Link killed: drop all in-flight frames immediately and close endpoints!
                pipeline.clear();
                drop(rx);
                drop(tx);
                return;
            }

            if !rx_open && pipeline.is_empty() {
                return;
            }

            if let Some(&(deadline, _)) = pipeline.front() {
                tokio::select! {
                    biased;

                    _ = kill_rx.changed() => {
                        if *kill_rx.borrow() {
                            pipeline.clear();
                            drop(rx);
                            drop(tx);
                            return;
                        }
                    }

                    _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                        if let Some((_, frame)) = pipeline.pop_front()
                            && tx.send(frame).await.is_err()
                        {
                            return;
                        }
                    }

                    maybe_frame = rx.recv(), if rx_open => {
                        match maybe_frame {
                            Some(frame) => {
                                if cfg.loss_rate > 0.0 && rng.next_f64() < cfg.loss_rate {
                                    continue;
                                }
                                if cfg.one_way_delay.is_zero() {
                                    if tx.send(frame).await.is_err() {
                                        return;
                                    }
                                } else {
                                    pipeline.push_back((Instant::now() + cfg.one_way_delay, frame));
                                }
                            }
                            None => {
                                rx_open = false;
                            }
                        }
                    }
                }
            } else {
                tokio::select! {
                    biased;

                    _ = kill_rx.changed() => {
                        if *kill_rx.borrow() {
                            drop(rx);
                            drop(tx);
                            return;
                        }
                    }

                    maybe_frame = rx.recv(), if rx_open => {
                        match maybe_frame {
                            Some(frame) => {
                                if cfg.loss_rate > 0.0 && rng.next_f64() < cfg.loss_rate {
                                    continue;
                                }
                                if cfg.one_way_delay.is_zero() {
                                    if tx.send(frame).await.is_err() {
                                        return;
                                    }
                                } else {
                                    pipeline.push_back((Instant::now() + cfg.one_way_delay, frame));
                                }
                            }
                            None => {
                                rx_open = false;
                            }
                        }
                    }
                }
            }
        }
    });
}

fn generate_deterministic_payload(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state: u64 = 0x517C_C1B7_2722_0A95;
    for i in 0..len {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add((i as u64) | 1);
        out.push((state >> 56) as u8);
    }
    out
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

// ============================================================================
// E2E Test 1: Dual-Stack IPv4+IPv6 Interleaving & Multi-Target Alias Parsing
// ============================================================================

#[tokio::test]
async fn e2e_dual_stack_interleaving_and_multi_target_alias_parsing() {
    let specs = parse_target_list("100.110.132.92, [fd7a::1]:2323, tsneo.local:2222", 22).unwrap();
    assert_eq!(specs.len(), 3);
    assert_eq!(specs[0].host, "100.110.132.92");
    assert_eq!(specs[0].port, Some(22));
    assert_eq!(specs[1].host, "fd7a::1");
    assert_eq!(specs[1].port, Some(2323));
    assert_eq!(specs[2].host, "tsneo.local");
    assert_eq!(specs[2].port, Some(2222));

    // Simulate resolved multi-target dual-stack results (including a duplicate address).
    let v4_0 = SocketAddr::from((Ipv4Addr::new(100, 110, 132, 92), 22));
    let v6_1 = SocketAddr::from((Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 1), 2323));
    let v6_2 = SocketAddr::from((Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 22), 2222));
    let v4_2 = SocketAddr::from((Ipv4Addr::new(192, 168, 50, 22), 2222));

    let raw = vec![
        ResolvedTarget::new(0, "100.110.132.92", v4_0),
        ResolvedTarget::new(1, "fd7a::1", v6_1),
        ResolvedTarget::new(2, "tsneo.local", v6_2),
        ResolvedTarget::new(2, "tsneo.local", v4_2),
        ResolvedTarget::new(2, "tsneo.local", v4_0), // duplicate must be deduped
    ];

    let interleaved = interleave_dual_stack(raw);
    assert_eq!(interleaved.len(), 4);
    assert_eq!(
        interleaved.iter().map(|t| t.family).collect::<Vec<_>>(),
        vec![AddrFamily::V6, AddrFamily::V4, AddrFamily::V6, AddrFamily::V4]
    );
    assert_eq!(
        interleaved.iter().map(|t| t.addr).collect::<Vec<_>>(),
        vec![v6_1, v4_0, v6_2, v4_2]
    );

    // Parallel resolution of IP literals works cleanly with dual-stack interleaving.
    let literal_specs = parse_target_list("100.110.132.92, [fd7a::1]:2323", 22).unwrap();
    let resolved = DialPlan::resolve_all_targets(&literal_specs, 22, AddressFamilyFilter::Any)
        .await
        .unwrap();
    let plan = DialPlan::from_resolved(resolved, AddressFamilyFilter::Any);
    assert!(plan.is_dual_stack());

    // Simultaneous parallel dialing answers both IPv4 and IPv6 without serial fallback!
    let start = Instant::now();
    let results = plan
        .dial_parallel_all(8, Duration::from_millis(200), |target| async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            Ok(target.family)
        })
        .await;
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|(_, r)| r.is_ok()));
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "dual-stack targets should dial concurrently"
    );
}

// ============================================================================
// E2E Test 2: Shared handshake_id Bonding & Anti-Replay Enforcement
// ============================================================================

#[tokio::test]
async fn e2e_shared_handshake_id_bonding_rejects_replays_and_tampered_macs() {
    let registry = MultipathGroupRegistry::spawn_default();
    let handshake_id = HandshakeId([0x55; 16]);
    let group_id = MultipathGroupId::from_handshake(handshake_id);
    let group_secret = derive_group_secret(handshake_id, b"oxssh-tls-exporter-key");
    let now_ms = 1_750_000_000_000;

    // Primary IPv6 QUIC path creates the bonded group.
    let primary_pkt =
        MultipathJoinPacket::sign_for_handshake(&group_secret, handshake_id, PathId(1), 0, now_ms);
    let wire_primary = primary_pkt.to_bytes();
    let decoded_primary = MultipathJoinPacket::from_bytes(&wire_primary).unwrap();
    let id_v6 = PathIdentity::new(
        PathId(1),
        SocketAddr::from((Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 1), 2323)),
        "quic",
    );

    assert_eq!(
        registry
            .admit_path(decoded_primary.clone(), group_secret, id_v6.clone(), now_ms)
            .await
            .unwrap(),
        JoinOutcome::Primary {
            group_id,
            path_id: PathId(1),
        }
    );

    // Sibling IPv4 QUIC path arrives with the SAME handshake_id -> bonds into SAME group!
    let sibling_v4_pkt = MultipathJoinPacket::sign_for_handshake(
        &group_secret,
        handshake_id,
        PathId(2),
        0,
        now_ms + 4,
    );
    let decoded_v4 = MultipathJoinPacket::from_bytes(&sibling_v4_pkt.to_bytes()).unwrap();
    let id_v4 = PathIdentity::new(
        PathId(2),
        SocketAddr::from((Ipv4Addr::new(100, 110, 132, 92), 2323)),
        "quic",
    );
    assert_eq!(
        registry
            .admit_sibling(decoded_v4.clone(), id_v4.clone(), now_ms + 5)
            .await
            .unwrap(),
        JoinOutcome::JoinedSibling {
            group_id,
            path_id: PathId(2),
            active_paths: 2,
        }
    );

    // Third sibling over secondary IPv4 alias joins the SAME group!
    let sibling_backup = MultipathJoinPacket::sign_for_handshake(
        &group_secret,
        handshake_id,
        PathId(3),
        0,
        now_ms + 8,
    );
    let id_backup = PathIdentity::new(
        PathId(3),
        SocketAddr::from((Ipv4Addr::new(192, 168, 1, 10), 2222)),
        "ssh2",
    );
    assert_eq!(
        registry
            .admit_sibling(sibling_backup, id_backup, now_ms + 10)
            .await
            .unwrap(),
        JoinOutcome::JoinedSibling {
            group_id,
            path_id: PathId(3),
            active_paths: 3,
        }
    );

    // Replaying either primary or sibling packet MUST be rejected!
    assert_eq!(
        registry
            .admit_path(decoded_primary, group_secret, id_v6, now_ms + 12)
            .await
            .unwrap(),
        JoinOutcome::ReplayRejected
    );
    assert_eq!(
        registry
            .admit_sibling(decoded_v4, id_v4, now_ms + 12)
            .await
            .unwrap(),
        JoinOutcome::ReplayRejected
    );

    // Tampered MAC MUST be rejected as AuthFailed!
    let mut tampered = MultipathJoinPacket::sign_for_handshake(
        &group_secret,
        handshake_id,
        PathId(4),
        0,
        now_ms + 15,
    );
    tampered.join_mac[15] ^= 0x80;
    let id4 = PathIdentity::new(
        PathId(4),
        SocketAddr::from((Ipv4Addr::new(10, 0, 0, 4), 22)),
        "quic",
    );
    assert_eq!(
        registry
            .admit_sibling(tampered, id4.clone(), now_ms + 16)
            .await
            .unwrap(),
        JoinOutcome::AuthFailed
    );

    // Expired timestamp MUST be rejected as AuthFailed!
    let expired =
        MultipathJoinPacket::sign_for_handshake(&group_secret, handshake_id, PathId(4), 1, now_ms);
    assert_eq!(
        registry
            .admit_sibling(expired, id4, now_ms + DEFAULT_JOIN_MAX_SKEW_MS + 50)
            .await
            .unwrap(),
        JoinOutcome::AuthFailed
    );

    let snap = registry
        .lookup_by_handshake(handshake_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snap.group_id, group_id);
    assert_eq!(snap.active_count, 3);
}

// ============================================================================
// E2E Test 3: 50/50 Balanced Split-Tunneling (512 KiB + SHA-256 Reassembly)
// ============================================================================

#[tokio::test]
async fn e2e_balanced_50_50_split_tunneling_512kib_sha256_exact() {
    let payload = generate_deterministic_payload(512 * 1024);
    let expected_sha = sha256_bytes(&payload);

    let (sender, _sender_rx) = MultipathBond::spawn(MultipathBondConfig::default());
    let (receiver, mut receiver_rx) = MultipathBond::spawn(MultipathBondConfig::default());

    let balanced_metrics = PathMetrics::new_healthy(10_000, 20_000_000);
    let _link_a = attach_simulated_duplex_link(
        PathId(1),
        &sender,
        &receiver,
        balanced_metrics,
        balanced_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(10),
            loss_rate: 0.0,
            seed: 101,
        },
    )
    .await;
    let _link_b = attach_simulated_duplex_link(
        PathId(2),
        &sender,
        &receiver,
        balanced_metrics,
        balanced_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(10),
            loss_rate: 0.0,
            seed: 202,
        },
    )
    .await;

    let expected_len = payload.len();
    let recv_task = tokio::spawn(async move {
        let mut assembled = Vec::with_capacity(expected_len);
        let mut expected_seq = 0u64;
        while assembled.len() < expected_len {
            let frame = tokio::time::timeout(Duration::from_secs(5), receiver_rx.recv())
                .await
                .expect("receiver timed out waiting for 50/50 split frames")
                .expect("receiver channel closed prematurely");
            assert_eq!(
                frame.stripe_seq, expected_seq,
                "frames MUST be delivered in strictly monotonic order"
            );
            expected_seq += 1;
            assembled.extend_from_slice(&frame.payload);
        }
        assembled
    });

    sender
        .send_chunked(1, TrafficClass::Bulk, Bytes::from(payload.clone()), 2048)
        .await
        .unwrap();

    let assembled = recv_task.await.unwrap();
    assert_eq!(assembled.len(), payload.len());
    assert_eq!(
        sha256_bytes(&assembled),
        expected_sha,
        "SHA-256 of reassembled 512 KiB stream must match byte-for-byte"
    );

    let snap = sender.snapshot().await.unwrap();
    let bytes_p1 = snap
        .paths
        .iter()
        .find(|p| p.path_id == PathId(1))
        .unwrap()
        .bytes_sent;
    let bytes_p2 = snap
        .paths
        .iter()
        .find(|p| p.path_id == PathId(2))
        .unwrap()
        .bytes_sent;
    let total = (bytes_p1 + bytes_p2) as f64;
    let share_p1 = (bytes_p1 as f64) / total;
    let share_p2 = (bytes_p2 as f64) / total;

    assert!(
        (0.40..=0.60).contains(&share_p1) && (0.40..=0.60).contains(&share_p2),
        "expected ~50/50 split (40%..60% each), got path1={:.1}% ({bytes_p1}B), path2={:.1}% ({bytes_p2}B)",
        share_p1 * 100.0,
        share_p2 * 100.0
    );

    sender.shutdown().await.unwrap();
    receiver.shutdown().await.unwrap();
}

// ============================================================================
// E2E Test 4: Fastest-Path Preference (5ms 100MB/s vs 180ms 1MB/s -> >90% A)
// ============================================================================

#[tokio::test]
async fn e2e_dominant_fastest_path_receives_over_90_percent() {
    let payload = generate_deterministic_payload(256 * 1024);
    let expected_sha = sha256_bytes(&payload);

    let (sender, _sender_rx) = MultipathBond::spawn(MultipathBondConfig::default());
    let (receiver, mut receiver_rx) = MultipathBond::spawn(MultipathBondConfig::default());

    let fast_metrics = PathMetrics::new_healthy(5_000, 100_000_000);
    let slow_metrics = PathMetrics::new_healthy(180_000, 1_000_000);

    let _link_fast = attach_simulated_duplex_link(
        PathId(1),
        &sender,
        &receiver,
        fast_metrics,
        fast_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(5),
            loss_rate: 0.0,
            seed: 301,
        },
    )
    .await;
    let _link_slow = attach_simulated_duplex_link(
        PathId(2),
        &sender,
        &receiver,
        slow_metrics,
        slow_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(180),
            loss_rate: 0.0,
            seed: 302,
        },
    )
    .await;

    let expected_len = payload.len();
    let recv_task = tokio::spawn(async move {
        let mut assembled = Vec::with_capacity(expected_len);
        while assembled.len() < expected_len {
            let frame = tokio::time::timeout(Duration::from_secs(5), receiver_rx.recv())
                .await
                .expect("receiver timed out")
                .expect("receiver closed");
            assembled.extend_from_slice(&frame.payload);
        }
        assembled
    });

    sender
        .send_chunked(1, TrafficClass::Bulk, Bytes::from(payload.clone()), 2048)
        .await
        .unwrap();

    let assembled = recv_task.await.unwrap();
    assert_eq!(sha256_bytes(&assembled), expected_sha);

    let snap = sender.snapshot().await.unwrap();
    let bytes_fast = snap
        .paths
        .iter()
        .find(|p| p.path_id == PathId(1))
        .unwrap()
        .bytes_sent;
    let bytes_slow = snap
        .paths
        .iter()
        .find(|p| p.path_id == PathId(2))
        .unwrap()
        .bytes_sent;
    let fast_share = (bytes_fast as f64) / ((bytes_fast + bytes_slow) as f64);

    assert!(
        fast_share > 0.90,
        "expected dominant fast path to carry >90%, got {:.2}% (fast={bytes_fast}B, slow={bytes_slow}B)",
        fast_share * 100.0
    );

    sender.shutdown().await.unwrap();
    receiver.shutdown().await.unwrap();
}

// ============================================================================
// E2E Test 5: Mid-Transfer Live Path Kill & Instant 0-RTT Failover (512 KiB)
// ============================================================================

#[tokio::test]
async fn e2e_mid_transfer_live_path_kill_0rtt_failover_512kib_lossless() {
    let payload = generate_deterministic_payload(512 * 1024);
    let expected_sha = sha256_bytes(&payload);

    let (sender, _sender_rx) = MultipathBond::spawn(MultipathBondConfig::default());
    let (receiver, mut receiver_rx) = MultipathBond::spawn(MultipathBondConfig::default());

    let metrics = PathMetrics::new_healthy(12_000, 20_000_000);
    let link_a = attach_simulated_duplex_link(
        PathId(1),
        &sender,
        &receiver,
        metrics,
        metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(12),
            loss_rate: 0.0,
            seed: 501,
        },
    )
    .await;
    let _link_b = attach_simulated_duplex_link(
        PathId(2),
        &sender,
        &receiver,
        metrics,
        metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(12),
            loss_rate: 0.0,
            seed: 502,
        },
    )
    .await;

    let expected_len = payload.len();
    let recv_task = tokio::spawn(async move {
        let mut assembled = Vec::with_capacity(expected_len);
        let mut expected_seq = 0u64;
        while assembled.len() < expected_len {
            let frame = tokio::time::timeout(Duration::from_secs(5), receiver_rx.recv())
                .await
                .expect("failover transfer timed out")
                .expect("receiver channel closed");
            assert_eq!(frame.stripe_seq, expected_seq);
            expected_seq += 1;
            assembled.extend_from_slice(&frame.payload);
        }
        assembled
    });

    // Send first half (256 KiB) split across Path A + Path B.
    let bytes = Bytes::from(payload.clone());
    let midpoint = bytes.len() / 2;
    sender
        .send_chunked(1, TrafficClass::Bulk, bytes.slice(0..midpoint), 2048)
        .await
        .unwrap();

    // VIOLENTLY KILL Path A while frames are STILL in flight inside its 12ms propagation pipeline!
    link_a.kill();

    // Immediately keep streaming the second half (256 KiB) with zero pause!
    sender
        .send_chunked(1, TrafficClass::Bulk, bytes.slice(midpoint..), 2048)
        .await
        .unwrap();

    let assembled = recv_task.await.unwrap();
    assert_eq!(assembled.len(), payload.len());
    assert_eq!(
        sha256_bytes(&assembled),
        expected_sha,
        "0-RTT mid-transfer failover MUST deliver 100% byte-exact SHA-256 payload"
    );

    let snap = sender.snapshot().await.unwrap();
    assert!(
        snap.failover_count >= 1,
        "expected failover_count >= 1 after killing Path A, got {}",
        snap.failover_count
    );
    assert!(
        snap.retransmits_sent > 0,
        "expected in-flight frames destroyed on Path A to be retransmitted on Path B"
    );
    assert_eq!(snap.active_paths, vec![PathId(2)]);

    sender.shutdown().await.unwrap();
    receiver.shutdown().await.unwrap();
}

// ============================================================================
// E2E Test 6: Path-Diverse Interactive Redundancy Under 20% Loss on BOTH Paths
// ============================================================================

#[tokio::test]
async fn e2e_path_diverse_interactive_redundancy_under_20_percent_loss_on_both_paths() {
    let cfg = MultipathBondConfig {
        policy: SplitPolicy::Auto,
        tick_interval: Duration::from_millis(5),
        min_rto_ms: 30,
        ..MultipathBondConfig::default()
    };

    let (sender, _sender_rx) = MultipathBond::spawn(cfg.clone());
    let (receiver, mut receiver_rx) = MultipathBond::spawn(cfg);

    // Both paths suffer 20% independent packet loss (loss_ppm = 200_000).
    let mut lossy_metrics = PathMetrics::new_healthy(10_000, 10_000_000);
    lossy_metrics.loss_ppm = 200_000;

    let _link_v4 = attach_simulated_duplex_link(
        PathId(1),
        &sender,
        &receiver,
        lossy_metrics,
        lossy_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(10),
            loss_rate: 0.20,
            seed: 9001,
        },
    )
    .await;
    let _link_v6 = attach_simulated_duplex_link(
        PathId(2),
        &sender,
        &receiver,
        lossy_metrics,
        lossy_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(10),
            loss_rate: 0.20,
            seed: 9002,
        },
    )
    .await;

    const NUM_FRAMES: usize = 80;
    let recv_task = tokio::spawn(async move {
        let mut received = Vec::with_capacity(NUM_FRAMES);
        while received.len() < NUM_FRAMES {
            let frame = tokio::time::timeout(Duration::from_secs(5), receiver_rx.recv())
                .await
                .expect("interactive redundancy receiver timed out")
                .expect("receiver closed");
            received.push((frame.stripe_seq, frame.payload, Instant::now()));
        }
        received
    });

    let mut sent_times = Vec::with_capacity(NUM_FRAMES);
    for i in 0..NUM_FRAMES {
        let msg = format!("keystroke-{i:04}");
        let sent_at = Instant::now();
        let seq = sender
            .send(1, TrafficClass::Interactive, Bytes::from(msg))
            .await
            .unwrap();
        assert_eq!(seq, i as u64);
        sent_times.push(sent_at);
        tokio::time::sleep(Duration::from_millis(3)).await;
    }

    let received = recv_task.await.unwrap();
    assert_eq!(received.len(), NUM_FRAMES);

    let mut latencies_ms = Vec::with_capacity(NUM_FRAMES);
    for (i, (seq, payload, arrived_at)) in received.into_iter().enumerate() {
        assert_eq!(seq, i as u64, "strictly monotonic delivery with zero duplicates");
        assert_eq!(payload, Bytes::from(format!("keystroke-{i:04}")));
        latencies_ms.push(arrived_at.saturating_duration_since(sent_times[i]).as_millis());
    }

    latencies_ms.sort_unstable();
    let median_ms = latencies_ms[NUM_FRAMES / 2];

    let sender_snap = sender.snapshot().await.unwrap();
    let receiver_snap = receiver.snapshot().await.unwrap();

    // Every interactive frame should have been duplicated across BOTH distinct paths!
    assert_eq!(
        sender_snap.redundant_copies_sent, NUM_FRAMES as u64,
        "expected every interactive frame duplicated across distinct paths under 20% loss"
    );
    // Both paths deliver ~80% independently -> ~64% of frames arrive on BOTH paths and are cleanly deduplicated!
    assert!(
        receiver_snap.duplicates_dropped_rx >= (NUM_FRAMES as u64) / 3,
        "expected receiver to cleanly drop path-diverse duplicate copies, got {}",
        receiver_snap.duplicates_dropped_rx
    );
    // Median latency stays near the 10ms one-way propagation delay (far below RTO stall territory)!
    assert!(
        median_ms < 80,
        "expected low median interactive latency with path-diverse redundancy, got {median_ms}ms (latencies={latencies_ms:?})"
    );

    sender.shutdown().await.unwrap();
    receiver.shutdown().await.unwrap();
}
