//! Lock-free asynchronous forwarding engine for OxSSH client.
//!
//! Supports all forwarding modes across [`RacedConnection`] (`OxQuic`, `Ssh3`, `Ssh2`):
//! - Local TCP (`-L [bind:]port:host:port`) & Local Unix (`-L /local.sock:...`)
//! - Remote TCP (`-R [bind:]port:host:port`) & Remote Unix (`-R /remote.sock:...`)
//! - Dynamic SOCKS4 / SOCKS4a / SOCKS5 (RFC 1928) (`-D [bind:]port`)
//! - Reverse Dynamic SOCKS (`-R [bind:]port`)
//! - Local UDP (`-L udp:...`) & Remote UDP (`-R udp:...`) over QUIC datagrams with
//!   lock-free per-peer NAT table actors and idle timeout GC
//! - Stdio forwarding (`-W host:port`)
//! - SSH Agent forwarding (`-A`) via `oxssh_platform::agent::connect_local_agent`
//! - X11 forwarding (`-X` / `-Y`) via `oxssh_platform::x11`
//! - TUN/TAP Layer 3/2 VPN forwarding (`-w local:remote`) via `oxssh_platform::tunnel::AsyncTunnel`
//! - [`ForwardRegistryActor`] managing live `~C` / `-O forward` / `-O cancel` / `~#` updates
//!   and seamless transport swap on `OxQuic` auto-reconnect.
//!
//! Zero locks (`Mutex` / `RwLock` never used), zero `unsafe` code.

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use oxssh_config::format_forward_spec;
use oxssh_core::actor::ask;
use oxssh_core::{ForwardEndpoint, ForwardSpec, OxError, Result, TunnelMode};
use oxssh_mux::ForwardId;
use oxssh_platform::agent::connect_local_agent;
use oxssh_platform::tunnel::open_tunnel;
use oxssh_platform::x11::{
    X11_AUTH_PROTOCOL, X11Display, connect_local_x11, generate_mit_magic_cookie, parse_env_display,
};
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_ssh2::{ChannelStream, Ssh2Client};
use oxssh_ssh3::{Ssh3Client, Ssh3ForwardedChannel, Ssh3TcpStream, Ssh3UdpChannel};
use oxssh_transport::{OxByteStream, OxQuicClient, OxUdpChannel, RacedConnection};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tracing::{debug, info, warn};

use crate::escape::CancelTarget;

/// Default idle timeout for per-peer UDP NAT table entries.
pub const DEFAULT_UDP_NAT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Default periodic GC sweep interval for UDP NAT table actors.
pub const DEFAULT_UDP_NAT_GC_INTERVAL: Duration = Duration::from_secs(15);
/// Maximum concurrent UDP NAT peers tracked per forwarding listener.
pub const MAX_UDP_NAT_PEERS: usize = 1024;
/// Maximum NUL-terminated string length accepted in SOCKS4/4a requests.
const MAX_SOCKS4_FIELD_LEN: usize = 512;

// ============================================================================
// Lock-Free Cloneable Transport Wrapper
// ============================================================================

/// Cheaply cloneable, lock-free handle to an authenticated [`RacedConnection`].
#[derive(Clone)]
#[allow(
    clippy::large_enum_variant,
    reason = "transport handles are passed by value"
)]
pub enum ClientTransport {
    OxQuic(OxQuicClient),
    Ssh3(Arc<Ssh3Client>),
    Ssh2(Ssh2Client),
}

/// Connector consumed by [`ForwardRegistryActor`] (real SSH transport or direct local loopback
/// connector for standalone unit/integration testing).
#[derive(Clone, Debug)]
pub enum ForwardConnector {
    /// Authenticated `OxQuic`, `Ssh3`, or `Ssh2` transport.
    Transport(Box<ClientTransport>),
    /// Direct local TCP/UDP/Unix dialer (used for deterministic SOCKS5/registry tests).
    DirectLocal,
}

/// Unified bidirectional remote stream for TCP, Stdio, Unix, Agent, and X11 forwarding.
pub enum ForwardedStream {
    Resumable(tokio::io::DuplexStream),
    OxQuic(OxByteStream),
    Ssh3(Ssh3TcpStream),
    Ssh2(ChannelStream<oxssh_ssh2::russh::client::Msg>),
    DirectTcp(TcpStream),
    #[cfg(unix)]
    DirectUnix(tokio::net::UnixStream),
}

/// Unified remote UDP channel for `-L udp:...` per-peer NAT pumping.
pub enum RemoteUdpChannel {
    OxQuic(OxUdpChannel),
    Ssh3(Ssh3UdpChannel),
    DirectLocal(UdpSocket),
}

/// Prepared local X11 forwarding state (`DISPLAY`, cookie, screen).
#[derive(Debug, Clone)]
pub struct X11ForwardConfig {
    pub display: X11Display,
    pub auth_protocol: String,
    pub auth_cookie: String,
    pub screen_number: u32,
    pub single_connection: bool,
}

// ============================================================================
// ForwardRegistryActor (Single-Owner Lock-Free Actor)
// ============================================================================

/// Options governing local socket binding and UDP NAT GC in [`ForwardRegistryActor`].
#[derive(Debug, Clone)]
pub struct ForwardOptions {
    /// Unix socket bind mask (default `0o0177`, yielding `0o600` sockets).
    pub stream_local_bind_mask: u32,
    /// Unlink existing Unix socket file before binding (`StreamLocalBindUnlink`).
    pub stream_local_bind_unlink: bool,
    /// Idle timeout for per-peer UDP NAT entries.
    pub udp_nat_idle_timeout: Duration,
    /// GC interval for per-peer UDP NAT entries.
    pub udp_nat_gc_interval: Duration,
}

/// Snapshot metadata for an active forwarding listener (used by `~#` and `ControlMaster`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveForwardEntry {
    pub id: ForwardId,
    pub spec: ForwardSpec,
    pub bound_addr: String,
    pub active_connections: usize,
}

enum RemoteCancelHook {
    Lease(oxssh_proto::ForwardLease),
    None,
    OxQuicTcp { bind_host: String, bind_port: u16 },
    OxQuicUdp { channel_id: u32 },
    OxQuicStreamLocal { socket_path: String },
    Ssh2Tcp { bind_host: String, bind_port: u16 },
    Ssh2StreamLocal { socket_path: String },
}

struct ManagedForward {
    id: ForwardId,
    spec: ForwardSpec,
    bound_addr: String,
    stop_tx: watch::Sender<bool>,
    active_conns: Arc<AtomicUsize>,
    remote_cancel: RemoteCancelHook,
    local_unix_cleanup: Option<(PathBuf, u64, u64)>,
}

#[allow(
    clippy::large_enum_variant,
    reason = "transport handles are passed by value"
)]
enum RegistryCmd {
    AddForward {
        spec: ForwardSpec,
        reply: oneshot::Sender<Result<ActiveForwardEntry>>,
    },
    CancelForward {
        spec: ForwardSpec,
        reply: oneshot::Sender<Result<()>>,
    },
    CancelByTarget {
        target: CancelTarget,
        reply: oneshot::Sender<Result<ForwardSpec>>,
    },
    ListForwards {
        reply: oneshot::Sender<Vec<ActiveForwardEntry>>,
    },
    ReplaceTransport {
        transport: ClientTransport,
        reply: oneshot::Sender<Result<()>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// Cheaply cloneable, lock-free handle to [`ForwardRegistryActor`].
#[derive(Clone, Debug)]
pub struct ForwardRegistryHandle {
    cmd_tx: mpsc::Sender<RegistryCmd>,
    snapshot: watch::Receiver<Vec<LiveForward>>,
    link: watch::Receiver<ForwardConnector>,
    demand: Arc<tokio::sync::Notify>,
    pub(crate) master: Option<String>,
    pub(crate) tunnel: Option<String>,
    pub(crate) reconnecting: Arc<std::sync::atomic::AtomicBool>,
}

/// Single-owner Tokio actor owning all active forwarding listeners without locks.
pub struct ForwardRegistryActor {
    connector_tx: watch::Sender<ForwardConnector>,
    options: ForwardOptions,
    cmd_rx: mpsc::Receiver<RegistryCmd>,
    next_id: ForwardId,
    forwards: HashMap<ForwardId, ManagedForward>,
    inventory: HashMap<ForwardId, oxssh_platform::inventory::Registration>,
    destination: Option<String>,
    lease_stop: watch::Sender<bool>,
    resumable: bool,
    probed: bool,
    retry: HashMap<ForwardId, Instant>,
    snapshot_tx: watch::Sender<Vec<LiveForward>>,

    /// Shared receiver for server-initiated SSH3 reverse channels (created lazily).
    ssh3_reverse_tx: Option<mpsc::Sender<Ssh3ReverseReg>>,
}

struct Ssh3ReverseReg {
    bind_host: String,
    bind_port: u16,
    target: Ssh3ReverseTarget,
}

enum Ssh3ReverseTarget {
    Tcp {
        target_host: String,
        target_port: u16,
    },
    ReverseSocks,
}

// ============================================================================
// Lock-Free Per-Peer UDP NAT Table Actors (Local `-L udp:` & Remote `-R udp:`)
// ============================================================================

struct LocalUdpNatEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_seen: Instant,
}

struct RemoteUdpNatEntry {
    tx: mpsc::Sender<Vec<u8>>,
    last_seen: Instant,
}

struct ActiveConnGuard {
    counter: Arc<AtomicUsize>,
}

mod client_transport;
mod forward_connector;
pub use forward_connector::*;
mod pump_stdio;
pub use pump_stdio::*;
mod serve_socks4;
use serve_socks4::*;
mod start_agent_forwarding;
pub use start_agent_forwarding::*;
mod start_tunnel_forwarding;
pub use start_tunnel_forwarding::*;

impl Default for ForwardOptions {
    fn default() -> Self {
        Self {
            stream_local_bind_mask: 0o0177,
            stream_local_bind_unlink: false,
            udp_nat_idle_timeout: DEFAULT_UDP_NAT_IDLE_TIMEOUT,
            udp_nat_gc_interval: DEFAULT_UDP_NAT_GC_INTERVAL,
        }
    }
}

impl ManagedForward {
    fn snapshot(&self) -> ActiveForwardEntry {
        ActiveForwardEntry {
            id: self.id,
            spec: self.spec.clone(),
            bound_addr: self.bound_addr.clone(),
            active_connections: self.active_conns.load(Ordering::Relaxed),
        }
    }
}

mod forward_registry_actor_spawn;
mod forward_registry_actor_start_dynamic_socks;
mod forward_registry_actor_start_local_forward;
mod forward_registry_actor_start_remote_forward;
mod forward_registry_actor_start_reverse_dynamic_socks;
mod forward_registry_actor_stop_managed;
mod forward_registry_handle;
mod local_udp_nat_actor;
use local_udp_nat_actor::*;
mod remote_udp_nat_actor;
pub use remote_udp_nat_actor::*;
mod leases;
mod live;
use live::LiveForward;
mod matches;
use matches::*;
