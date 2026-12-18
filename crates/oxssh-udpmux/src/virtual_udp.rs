//! Virtual UDP socket implementing [`quinn::AsyncUdpSocket`] over [`MuxPool`]
//! and server-side [`MuxServerBridge`] demultiplexing `"QMUX"` TCP bundles into
//! a local QUIC UDP listener.
//!
//! ## Lock-free `VirtualUdpSocket` design
//!
//! `quinn::AsyncUdpSocket::poll_recv(&self, ...)` takes `&self` and must register
//! a `Waker` cleanly across tasks. Rather than wrapping a receiver in a lock,
//! `VirtualUdpSocket` binds a private loopback UDP socket pair
//! `(local_bridge_a, local_bridge_b)`:
//! - Outbound (`try_send`): dispatches datagrams directly into `MuxPoolHandle`
//!   (lock-free bounded `mpsc::Sender::try_send`, dropping on congestion).
//! - Inbound (`poll_recv`): a lightweight Tokio pump task forwards `KIND_DATA`
//!   frames from `MuxPool`'s `mpsc::Receiver<Frame>` onto `local_bridge_b` ->
//!   `local_bridge_a`. `poll_recv(&self)` delegates directly to
//!   `tokio::net::UdpSocket` + `quinn_udp::UdpSocketState` on `local_bridge_a`
//!   with native OS readiness notifications, zero locks, zero `unsafe`, and full
//!   Linux/macOS/Windows portability.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use oxssh_core::{OxError, Result};
use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{debug, warn};

use crate::frame::{
    Frame, Hello, KIND_DATA, KIND_KEEPALIVE, KIND_SHUTDOWN, KIND_TELEMETRY, MAX_PAYLOAD,
    MuxTelemetry, SESSION_TOKEN_LEN, kind_of, read_hello, read_hello_after_magic,
};
use crate::pool::{BoxRead, BoxWrite, MuxPool, MuxPoolConfig, MuxPoolHandle, MuxStats};

/// Target loopback UDP socket buffer size (4 MiB) to absorb post-HOL TCP bursts.
pub const LOOPBACK_UDP_BUF_BYTES: usize = 4 * 1024 * 1024;

/// Default idle timeout before `MuxServerBridge` reaps an inactive client session.
pub const DEFAULT_SERVER_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Default timeout for reading the 24-byte `"QMUX"` handshake on accepted TCP links.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Default DoS ceiling on concurrent client sessions held by a single `MuxServerBridge`.
pub const DEFAULT_MAX_SESSIONS: usize = 1024;

/// Lock-free virtual UDP socket implementing [`quinn::AsyncUdpSocket`] over an
/// N-link [`MuxPool`].
pub struct VirtualUdpSocket {
    pool: MuxPoolHandle,
    io: UdpSocket,
    inner: UdpSocketState,
    local_addr: SocketAddr,
    bridge_peer_addr: SocketAddr,
    remote_peer: SocketAddr,
    port_idx: u8,
    allow_bulk: bool,
    pump_stop: watch::Sender<bool>,
}

/// Lock-free [`quinn::UdpPoller`] for [`VirtualUdpSocket`].
///
/// Because [`VirtualUdpSocket::try_send`] uses non-blocking UDP drop semantics on
/// channel saturation or teardown (never returning `WouldBlock` or fatal socket errors),
/// the socket is always writable.
#[derive(Debug)]
struct PoolWritablePoller;

/// Configuration for the server-side [`MuxServerBridge`].
#[derive(Debug, Clone)]
pub struct MuxServerConfig {
    /// Local UDP address of `oxsshd`'s QUIC endpoint listener.
    pub quic_udp_target: SocketAddr,
    /// Template configuration used when instantiating each client's `MuxPool`
    /// (`num_links` is set from the client's `Hello.total_slots`).
    pub pool_config: MuxPoolConfig,
    /// Idle duration after which an inactive client session is reaped.
    pub idle_timeout: Duration,
    /// Handshake timeout applied when reading `"QMUX"` `Hello` on accepted TCP connections.
    pub handshake_timeout: Duration,
    /// Hard DoS limit on concurrent active client sessions.
    pub max_sessions: usize,
}

enum BridgeCmd {
    AttachLink {
        hello: Hello,
        reader: BoxRead,
        writer: BoxWrite,
        reply: oneshot::Sender<Result<()>>,
    },
    ActiveSessions(oneshot::Sender<usize>),
    SessionStats {
        token: [u8; SESSION_TOKEN_LEN],
        reply: oneshot::Sender<Option<MuxStats>>,
    },
    SessionUdpAddr {
        token: [u8; SESSION_TOKEN_LEN],
        reply: oneshot::Sender<Option<SocketAddr>>,
    },
    RemoveSession {
        token: [u8; SESSION_TOKEN_LEN],
        reply: oneshot::Sender<bool>,
    },
    Shutdown,
}

enum BridgeInternalEvent {
    ClientRequestedShutdown {
        token: [u8; SESSION_TOKEN_LEN],
        stopped: watch::Receiver<bool>,
    },
}

struct ServerClientSession {
    pool: MuxPoolHandle,
    total_slots: usize,
    udp_local_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    last_rx_any: u64,
    last_activity: Instant,
}

/// Cloneable lock-free handle to a running server-side [`MuxServerBridge`] actor.
#[derive(Clone, Debug)]
pub struct MuxServerBridgeHandle {
    tx: mpsc::Sender<BridgeCmd>,
    handshake_timeout: Duration,
}

/// Server-side lock-free bridge accepting `"QMUX"` TCP link bundles, grouping
/// them by `session_token`, and forwarding datagrams bidirectionally to/from a
/// local QUIC UDP endpoint using a dedicated ephemeral loopback UDP socket per
/// client session.
pub struct MuxServerBridge;

struct MuxServerBridgeActor {
    config: MuxServerConfig,
    sessions: HashMap<[u8; SESSION_TOKEN_LEN], ServerClientSession>,
    ev_tx: mpsc::Sender<BridgeInternalEvent>,
}

#[cfg(test)]
mod tests;

mod virtual_udp_socket;
use virtual_udp_socket::*;

impl UdpPoller for PoolWritablePoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

mod virtual_udp_socket_methods;

impl MuxServerConfig {
    pub fn new(quic_udp_target: SocketAddr) -> Self {
        Self {
            quic_udp_target,
            pool_config: MuxPoolConfig {
                enable_keepalives: false,
                ..MuxPoolConfig::default()
            },
            idle_timeout: DEFAULT_SERVER_IDLE_TIMEOUT,
            handshake_timeout: DEFAULT_HANDSHAKE_TIMEOUT,
            max_sessions: DEFAULT_MAX_SESSIONS,
        }
    }
}

impl ServerClientSession {
    async fn close(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.pool.shutdown().await;
    }
}

mod mux_server_bridge;
mod mux_server_bridge_actor;
mod mux_server_bridge_handle;

pub(crate) fn normalize_local_target(addr: SocketAddr) -> SocketAddr {
    if addr.ip().is_unspecified() {
        if addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), addr.port())
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port())
        }
    } else {
        addr
    }
}
