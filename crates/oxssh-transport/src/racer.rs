//! Unified dual-protocol handshake racer (`HandshakeRacer`) and 4-topology
//! `ProxyJump` engine (including 20-link in-process `oxssh-udpmux` over plain SSH2).
//!
//! Supported transport modes:
//! - [`TransportMode::Auto`]: Simultaneously races 2 redundant UDP QUIC sockets
//!   (`attempt_idx = 0` & `1`, ALPN `["oxssh/1", "h3"]`, sharing one 128-bit `HandshakeId`)
//!   against 1 TCP SSHv2 connection (`Ssh2Client`).
//! - [`TransportMode::Quic`]: Races only the 2 redundant UDP sockets with ALPN `["oxssh/1"]`.
//! - [`TransportMode::Ssh3`]: Dials ALPN `["h3"]` -> [`Ssh3Client`].
//! - [`TransportMode::Ssh2Tcp`]: Dials [`Ssh2Client`] directly over TCP.
//! - [`TransportMode::QuicOverUdpMux`]: Dials `N` (default 20) parallel TCP `"QMUX"` links
//!   via [`oxssh_udpmux::MuxPool`] + [`oxssh_udpmux::VirtualUdpSocket`] and runs [`OxQuicClient`]
//!   end-to-end over them.
//!
//! All 4 `ProxyJump` topologies are supported seamlessly:
//! 1. QUIC bastion -> QUIC target (end-to-end QUIC over `ProxyJumpUdpOpen` datagram relay)
//! 2. QUIC bastion -> plain SSH2 target (end-to-end SSH2 over `DirectTcpOpen` stream)
//! 3. Plain SSH2 bastion -> QUIC target (`N` independent TCP SSH2 connections via
//!    [`Ssh2ParallelTcpConnector`] + `"QMUX"` + [`VirtualUdpSocket`], with automatic fallback
//!    to Topology 4 if the target speaks only SSH2)
//! 4. Plain SSH2 bastion -> plain SSH2 target (`direct-tcpip` -> `Ssh2Client::connect_stream`)

use std::any::Any;
use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use oxssh_config::{
    AddressFamily, DEFAULT_SSH3_URL_PATH, MultipathMode, RedundancyMode, ResolvedHostConfig,
    TcpCompanionMode,
};
use oxssh_core::{
    ALPN_HTTP3, ALPN_OXSSH_V1, DEFAULT_UDPMUX_LINKS, HandshakeId, OxError, Result, ResumeSecret,
    SessionId, TCP_MAGIC_SSH2, TransportMode,
};
use oxssh_crypto::{
    ClientTlsOptions, HostKeyPolicy, HostKeyPromptCallback, HostVerifyResult, KnownHostsStore,
    SealedSpearheadBatch, VerifiedServerHost, append_known_host, build_client_tls_config_with_pq,
    build_pinned_client_tls_config_with_pq, load_private_key,
};
use oxssh_multipath::{
    AddressFamilyFilter, PathId, SplitPolicy, parse_target_spec, resolve_all_targets,
};
use oxssh_proto::{Capabilities, ZeroRttEnvelope};
use oxssh_ssh2::{
    AgentConnectSpec, HostKeyPromptFn, InMemoryIdentity, KbdInteractiveCallback,
    PassphraseCallback, PasswordCallback, Ssh2AuthConfig, Ssh2Client, Ssh2ClientConfig,
    Ssh2ParallelTcpConnector, host_key_policy_from_config, split_channel_boxed,
};
use oxssh_ssh3::{Ssh3Client, Ssh3ClientAuth, Ssh3ClientConfig, Ssh3TcpStream};
use oxssh_udpmux::{
    BoxRead, BoxWrite, Hello, LinkConnector, MuxPool, MuxPoolConfig, MuxPoolHandle,
    SESSION_TOKEN_LEN, SupervisorConfig, SupervisorGroup, TcpLinkConnector, VirtualUdpSocket,
    random_session_token, spawn_link_supervisors_with_config, write_hello,
};
use quinn_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_client_config, flaky_endpoint_config,
};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, watch};
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::oxssh_quic::{
    ForwardSecretZeroRttBuilder, OxAuthConfig, OxHandshakeOptions, OxQuicClient,
    SessionHandoffInfo, ZeroRttClientIntent, ZeroRttClientSpec, negotiated_alpn,
};

/// Default short preference grace period given to in-flight UDP QUIC handshakes when TCP
/// finishes slightly earlier on a dual-stack server (cut short immediately if UDP errors).
pub const DEFAULT_UDP_PREFERENCE_GRACE: Duration = Duration::from_millis(60);

/// Default number of lightweight parallel TCP links used once TCP `QMUX` failover activates
/// (warm standby opens only 1 TCP link until failover triggers).
pub const DEFAULT_TCP_COMPANION_LINKS: usize = 4;

/// Sustained UDP path stall duration (~2s) before TCP `QMUX` failover activates or scales up.
pub const FAILOVER_STALL: Duration = Duration::from_secs(2);

/// Short initial head-start given to UDP QUIC before starting on-demand TCP `QMUX` / SSHv2
/// fallback during `TransportMode::Auto` + `TcpCompanionMode::Auto` connection setup.
const INITIAL_AUTO_TCP_FALLBACK_DELAY: Duration = Duration::from_millis(300);

/// Head-start given to UDP QUIC before opening a raw TCP socket for SSHv2 fallback in `Auto`
/// mode when TCP companion is disabled (prevents spurious TCP connects against fast `oxsshd` peers).
const AUTO_SSH2_HEADSTART: Duration = Duration::from_millis(15);

/// Upper bound for RTT-scaled grace waiting on in-flight UDP QUIC auth after TCP `QMUX` TLS
/// finishes first on high-RTT links (prevents premature TCP `QMUX` promotion / duplicate auth
/// prompts on 300-500 ms RTT links while keeping UDP-blocked failover prompt on LANs).
const MAX_QMUX_UDP_GRACE: Duration = Duration::from_secs(4);

/// Maximum distinct resolved IPv4/IPv6/alternate-target endpoints dialed concurrently per attempt.
pub const MAX_CONCURRENT_DIAL_ENDPOINTS: usize = 8;

/// Maximum window given to background sibling multipath bonding after the primary path authenticates.
const DEFAULT_SIBLING_BOND_WINDOW: Duration = Duration::from_secs(5);

// ============================================================================
// HandshakeRacer
// ============================================================================

/// Unified dual-UDP + TCP handshake racer and 4-topology ProxyJump engine.
pub struct HandshakeRacer;

// ============================================================================
// Single QUIC Attempt & Raw TLS Handshake Helpers
// ============================================================================

struct RawQuicHandshake {
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
    sock: Arc<AdaptiveRedundancySocket>,
    host_key_status: Option<String>,
}

// ============================================================================
// Internal Stream Guards, Sniffers, and Link Connectors (100% Lock-Free)
// ============================================================================

/// Async stream wrapper keeping an upstream bastion handle alive until the stream drops.
struct GuardedStream<S, G> {
    inner: S,
    _guard: G,
}

/// Lifetime guard keeping an `oxssh-udpmux` pool, its link supervisors, and optional upstream
/// bastion alive until the owning QUIC connection closes.
struct UdpMuxGuard {
    pool: MuxPoolHandle,
    supervisors: SupervisorGroup,
    _upstream: Option<Arc<dyn Any + Send + Sync>>,
}

/// Wraps a `BoxRead` to inspect the first 4 bytes from the remote server: if the peer emits
/// `b"SSH-"` (vanilla SSH2 banner instead of `oxssh-udpmux` frames), signals `ssh2_banner_tx`
/// immediately so Topology 3 falls back to Topology 4 in 1 RTT.
struct BannerSniffingRead {
    inner: BoxRead,
    checked: bool,
    buf: [u8; 4],
    filled: usize,
    replay_pos: usize,
    ssh2_banner_tx: watch::Sender<bool>,
}

struct QmuxBannerSniffingConnector {
    inner: Ssh2ParallelTcpConnector,
    ssh2_banner_tx: watch::Sender<bool>,
}

struct NestedSsh2MuxConnector {
    bastion: Ssh2Client,
    target_host: String,
    target_port: u16,
    session_token: [u8; SESSION_TOKEN_LEN],
    total_slots: u16,
    ssh2_banner_tx: watch::Sender<bool>,
}

struct OxQuicDirectTcpMuxConnector {
    bastion: OxQuicClient,
    target_host: String,
    target_port: u16,
    session_token: [u8; SESSION_TOKEN_LEN],
    total_slots: u16,
}

// ============================================================================
// TCP QMUX Auto-Probe, Warm TCP Companion Bonding & Direct Holder Dialers
// ============================================================================

struct RawMuxQuicHandshake {
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
    pool: MuxPoolHandle,
    expand_links_tx: Arc<watch::Sender<bool>>,
    guard: Arc<UdpMuxGuard>,
    host_key_status: Option<String>,
    qmux_links: usize,
}

enum InFlightQmux {
    Ready(Box<RawMuxQuicHandshake>),
    Pending(tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>),
    DialFresh,
    OnDemandOnly,
}

/// Probe-gated `AsyncRead` wrapper for direct TCP `"QMUX"` links: detects EITHER an `"SSH-"`
/// banner (plain OpenSSH) OR an immediate clean EOF (e.g. `oxsshd --tcp-only`) before any valid
/// `QMUX` frame arrives, signaling `probe_state` in 1 RTT.
struct QmuxProbeRead {
    inner: BoxRead,
    checked: bool,
    buf: [u8; 4],
    filled: usize,
    replay_pos: usize,
    probe_state: Arc<QmuxProbeState>,
}

/// Slot-0-first TCP `"QMUX"` connector: only opens slot 0 until `expand_links_rx` flips to
/// `true` (on promotion or failover), preventing connection storms against plain OpenSSH or
/// `--tcp-only` servers while keeping `probe_state` separate so mid-session slot-0 reconnects
/// never re-arm `QmuxProbeRead` or reject a confirmed pool.
struct ProbeGatedTcpMuxConnector {
    addr: SocketAddr,
    session_token: [u8; SESSION_TOKEN_LEN],
    total_slots: u16,
    connect_timeout: Duration,
    connect_sem: Arc<Semaphore>,
    probe_state: Arc<QmuxProbeState>,
    expand_links_rx: watch::Receiver<bool>,
}

mod raced_connection;
pub use raced_connection::*;
mod connect_params;
mod unified_auth_config;
pub use connect_params::*;
mod connect_params_methods;
use connect_params_methods::*;
mod direct_holder_connect_params;
pub use direct_holder_connect_params::*;
mod dial_quic_tls_only;
mod handshake_racer_connect;
mod handshake_racer_connect_direct_holder;
mod handshake_racer_dial_ssh3_only;
mod handshake_racer_race_auto;
mod handshake_racer_race_dual_quic;
mod handshake_racer_race_multi_target;
use dial_quic_tls_only::*;
mod dial;
use dial::*;
mod hop_through_ox_quic;
use hop_through_ox_quic::*;
mod hop_through_ssh2;
use hop_through_ssh2::*;
mod guarded_stream;
mod sniffing;
mod udp_mux_guard;
use sniffing::*;

impl LinkConnector for NestedSsh2MuxConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let ch = self
            .bastion
            .open_direct_tcpip_channel(&self.target_host, self.target_port, "127.0.0.1", 0)
            .await?;
        let (rd, mut wr) = split_channel_boxed(ch, self.bastion.clone());
        let hello = Hello::new(self.session_token, slot_idx as u16, self.total_slots)?;
        write_hello(&mut wr, &hello).await?;
        Ok((
            Box::new(BannerSniffingRead::new(rd, self.ssh2_banner_tx.clone())),
            wr,
        ))
    }
}

mod resolve_all_connect_addrs;
pub use resolve_all_connect_addrs::*;
mod tcp_companion_bonding_task;
use tcp_companion_bonding_task::*;
mod tcp_companion_failover;
use tcp_companion_failover::*;
mod udp_stall_detector;
use udp_stall_detector::*;
mod holder;
mod probe_gated_tcp_mux_connector;
use holder::*;
use probe_gated_tcp_mux_connector::*;
mod dial_pinned_tcp_qmux_holder;
use dial_pinned_tcp_qmux_holder::*;
#[cfg(test)]
mod probe_and_priority_tests;
#[cfg(test)]
mod redundancy_mode_tests;
#[cfg(test)]
mod tcp_companion_failover_tests;
