//! Lock-free raw UDP port forwarding bridge (`MuxRawUdpBridge`) over an N-link
//! [`crate::pool::MuxPool`].
//!
//! Enables forwarding arbitrary non-QUIC UDP services (WireGuard, DNS, WebRTC,
//! game/streaming protocols, etc.) across a plain SSH bastion without single-TCP
//! head-of-line blocking or subprocess spawning.
//!
//! All per-port peer return-route state on the client side is owned exclusively
//! by a single Tokio router actor task (zero locks).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use bytes::Bytes;
use oxssh_core::{OxError, Result};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::frame::{
    Frame, KIND_DATA, KIND_KEEPALIVE, KIND_SHUTDOWN, KIND_TELEMETRY, MAX_PAYLOAD, is_v6, kind_of,
};
use crate::pool::MuxPoolHandle;

/// Configuration for the client side of [`MuxRawUdpBridge`].
#[derive(Debug, Clone)]
pub struct RawUdpClientConfig {
    /// Local UDP bind addresses; index `i` maps to wire `port_idx = i as u8`.
    /// Passing port `0` requests an OS-assigned ephemeral port.
    /// Each port has one return route shared by all senders. Use separate ports
    /// for independent clients and restrict access to trusted senders.
    pub bind_addrs: Vec<SocketAddr>,
    /// If true and a `bind_addr` is `127.0.0.1:<non-zero>`, also attempt to bind
    /// `[::1]:<port>` for the same `port_idx` so clients resolving `localhost` to
    /// IPv6 loopback work seamlessly.
    pub dual_stack_loopback: bool,
}

/// Configuration for the server side of [`MuxRawUdpBridge`].
#[derive(Debug, Clone)]
pub struct RawUdpServerConfig {
    /// Target UDP endpoints; index `i` corresponds to wire `port_idx = i as u8`.
    pub targets: Vec<SocketAddr>,
    /// If true and a target is loopback (`127.0.0.1` or `::1`), attempt to bind
    /// ephemeral relay sockets on both loopback families so deliveries mirror
    /// the client's `FLAG_SRC_V6`.
    pub dual_stack_loopback: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeerRoute {
    peer: SocketAddr,
    sock_slot: usize,
}

/// Running raw UDP <-> [`crate::pool::MuxPool`] forwarding bridge (client or server side).
///
/// Dropping this handle cancels all spawned reader/router tasks automatically.
pub struct MuxRawUdpBridge {
    pool: MuxPoolHandle,
    local_addrs: Vec<SocketAddr>,
    stop_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

#[cfg(test)]
mod tests;

impl RawUdpClientConfig {
    pub fn new(bind_addrs: Vec<SocketAddr>) -> Self {
        Self {
            bind_addrs,
            dual_stack_loopback: false,
        }
    }
}

impl RawUdpServerConfig {
    pub fn new(targets: Vec<SocketAddr>) -> Self {
        Self {
            targets,
            dual_stack_loopback: false,
        }
    }
}

mod mux_raw_udp_bridge_client;
mod mux_raw_udp_bridge_server;

fn validate_port_count(count: usize) -> Result<()> {
    if count == 0 {
        return Err(OxError::Config(
            "MuxRawUdpBridge requires at least one UDP port".into(),
        ));
    }
    if count > u8::MAX as usize + 1 {
        return Err(OxError::Config(format!(
            "MuxRawUdpBridge supports at most {} UDP ports, got {count}",
            u8::MAX as usize + 1
        )));
    }
    Ok(())
}
