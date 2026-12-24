//! Dual-protocol UDP + TCP demultiplexing server listener ([`DualServer`]).
//!
//! Serves ALL protocols simultaneously on a single configured `SocketAddr` (same UDP + TCP port)
//! with zero locks (`#![forbid(unsafe_code)]`):
//! - **UDP** ([`AdaptiveRedundancySocket`] + [`quinn::Endpoint`] with persistent stateless reset
//!   key and DDoS stateless Retry toggle under flood):
//!   - ALPN `"oxssh/1"` -> [`OxQuicServer`]
//!   - ALPN `"h3"` -> [`Ssh3ServerHandler`]
//! - **TCP** (`tokio::net::TcpListener` with 4-byte strict-timeout magic demux):
//!   - `b"SSH-"` -> [`Ssh2Server::serve_prefixed_stream`]
//!   - `b"QMUX"` -> [`MuxServerBridgeHandle::accept_after_magic`] feeding the local UDP QUIC listener
//!   - Unknown prefix -> records `noauth` penalty in [`DdosHandle`] and closes immediately.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use aws_lc_rs::hmac;
use bytes::Bytes;
use oxssh_core::{
    ALPN_HTTP3, ALPN_OXSSH_BULK_V1, ALPN_OXSSH_V1, OxError, Result, TCP_MAGIC_QMUX, TCP_MAGIC_SSH2,
};
use oxssh_crypto::{
    HostKeyPair, ServerTlsOptions, build_server_tls_config_with_pq,
    load_or_create_stateless_reset_key,
};
use oxssh_ssh2::{ConnectionId, Ssh2Server, Ssh2ServerConfig, Ssh2ServerEvent};
use oxssh_ssh3::{Ssh3ServerConfig, Ssh3ServerEvent, Ssh3ServerHandler};
use oxssh_udpmux::{MuxServerBridge, MuxServerBridgeHandle, MuxServerConfig};
use quinn_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_server_config, flaky_endpoint_config,
};
use rand::RngCore;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::ddos::{DdosConfig, DdosHandle, PenaltyKind, StartupPermit};
use crate::oxssh_quic::{
    OXSSH_APP_ERR_PROTOCOL, OxQuicServer, OxQuicServerConfig, OxServerEvent, negotiated_alpn,
};

/// Default timeout waiting for the first 4 magic bytes (`"SSH-"` or `"QMUX"`) on a TCP socket.
pub const DEFAULT_TCP_PEEK_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for [`DualServer`].
#[derive(Clone)]
pub struct DualServerConfig {
    /// Address & port to bind for both UDP and TCP (`port == 0` picks one shared ephemeral port).
    pub listen_addr: SocketAddr,
    /// Enable the UDP QUIC listener (`oxssh/1` + `h3`) and `"QMUX"` TCP->UDP bridge.
    pub udp_enabled: bool,
    /// Enable the TCP listener (`"SSH-"` + `"QMUX"`).
    pub tcp_enabled: bool,
    /// Server host key pair (used for host-key-bound TLS cert + 0-RTT X25519 unsealing).
    pub host_key: Arc<HostKeyPair>,
    /// Optional directory to persist the 64-byte QUIC stateless reset key (`quic_stateless_reset.key`).
    /// When `None`, generates an ephemeral in-memory 64-byte key.
    pub stateless_reset_key_dir: Option<PathBuf>,
    /// Advertised QUIC ALPN protocols (defaults to `["oxssh/1", "h3"]`).
    pub alpn_protocols: Vec<Vec<u8>>,
    /// SAN hostnames embedded in the server's host-key-bound TLS certificate.
    pub tls_server_names: Vec<String>,
    /// DDoS, `MaxStartups`, penalty, and anti-replay configuration.
    pub ddos: DdosConfig,
    /// Optional native `"oxssh/1"` server handler configuration (enabled when `Some`).
    pub ox_quic: Option<OxQuicServerConfig>,
    /// Optional SSH3 (`"h3"`) server handler configuration (enabled when `Some`).
    pub ssh3: Option<Ssh3ServerConfig>,
    /// Optional SSHv2 (`"SSH-"`) server configuration (enabled when `Some`).
    pub ssh2: Option<Ssh2ServerConfig>,
    /// Strict timeout for reading the leading 4-byte protocol magic on accepted TCP connections.
    pub tcp_peek_timeout: Duration,
    /// QUIC handshake grace timeout before penalizing peer with `grace_timeout`.
    pub quic_handshake_timeout: Duration,
    /// Use BBR congestion control for QUIC (default `true`).
    pub enable_bbr: bool,
    /// QUIC idle timeout in seconds (`0` disables).
    pub quic_idle_timeout_secs: u64,
    /// QUIC keepalive interval in seconds (`0` disables).
    pub quic_keepalive_secs: u64,
    /// Bounded event channel depth for `OxServerEvent` / `Ssh3ServerEvent` / `Ssh2ServerEvent`.
    pub event_queue_depth: usize,
    /// Require post-quantum hybrid key exchange on QUIC TLS 1.3 (`X25519MLKEM768` / ML-KEM).
    pub require_post_quantum: bool,
}

/// Event receivers paired with a running [`DualServer`].
pub struct DualServerBackends {
    pub ox_quic_rx: mpsc::Receiver<OxServerEvent>,
    pub ssh3_rx: mpsc::Receiver<Ssh3ServerEvent>,
    pub ssh2_rx: mpsc::Receiver<Ssh2ServerEvent>,
}

/// Custom caller-supplied event senders for [`DualServer::start_with_senders`].
#[derive(Clone)]
pub struct DualServerSenders {
    pub ox_quic_tx: mpsc::Sender<OxServerEvent>,
    pub ssh3_tx: mpsc::Sender<Ssh3ServerEvent>,
    pub ssh2_tx: mpsc::Sender<Ssh2ServerEvent>,
}

/// Running dual UDP + TCP OxSSH server handle.
pub struct DualServer {
    local_addr: SocketAddr,
    udp_addr: Option<SocketAddr>,
    tcp_addr: Option<SocketAddr>,
    ddos: DdosHandle,
    adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
    quic_endpoint: Option<quinn::Endpoint>,
    ox_quic_server: Option<OxQuicServer>,
    mux_bridge: Option<MuxServerBridgeHandle>,
    stop_accept_tx: watch::Sender<bool>,
    force_disconnect_tx: watch::Sender<bool>,
    active_ssh2_count: Arc<AtomicUsize>,
    active_ssh2_rx: watch::Receiver<usize>,
    accept_tasks: Vec<JoinHandle<()>>,
    aux_tasks: Vec<JoinHandle<()>>,
}

// ============================================================================
// TCP Demultiplexing Accept Loop ("SSH-" -> Ssh2Server, "QMUX" -> MuxServerBridge)
// ============================================================================

struct ActiveSsh2Guard {
    count: Arc<AtomicUsize>,
    tx: watch::Sender<usize>,
}

mod bind_shared_tcp_udp;
mod dual_server_config;
mod dual_server_shutdown;
mod dual_server_start;
mod prebound_start;
pub use bind_shared_tcp_udp::{
    PreboundDualSockets, adopt_server_tcp, adopt_server_udp, bind_server_tcp_std, bind_server_udp,
    bind_server_udp_std, bind_shared_tcp_udp_std,
};
use bind_shared_tcp_udp::*;
mod udp_accept_loop;
pub use udp_accept_loop::drive_ssh3_connection_with_permit;
use udp_accept_loop::*;

impl ActiveSsh2Guard {
    fn enter(count: Arc<AtomicUsize>, tx: watch::Sender<usize>) -> Self {
        let next = count.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        tx.send_replace(next);
        Self { count, tx }
    }
}

impl Drop for ActiveSsh2Guard {
    fn drop(&mut self) {
        let prev = self.count.fetch_sub(1, Ordering::AcqRel);
        self.tx.send_replace(prev.saturating_sub(1));
    }
}

mod tcp_accept_loop;
use tcp_accept_loop::*;
