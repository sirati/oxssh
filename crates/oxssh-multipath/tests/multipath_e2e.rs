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

#[path = "multipath_e2e/delay_loss_pipe.rs"]
mod delay_loss_pipe;
#[path = "multipath_e2e/deterministic_rng.rs"]
mod deterministic_rng;
#[path = "multipath_e2e/sim_link_kill_handle.rs"]
mod sim_link_kill_handle;
use delay_loss_pipe::*;
#[path = "multipath_e2e/e2e_path_diverse_interactive_redundancy_tests.rs"]
mod e2e_path_diverse_interactive_redundancy_tests;
#[path = "multipath_e2e/e2e_shared_handshake_id_bonding_tests.rs"]
mod e2e_shared_handshake_id_bonding_tests;
#[path = "multipath_e2e/e2e_tests.rs"]
mod e2e_tests;
