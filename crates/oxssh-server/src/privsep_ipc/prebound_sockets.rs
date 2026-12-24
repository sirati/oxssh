use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use oxssh_config::ServerConfig;
use oxssh_core::{OxError, Result};
use oxssh_transport::dual_listener::{PreboundDualSockets, bind_shared_tcp_udp_std};
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

/// Transport kind for a pre-bound listener transferred across privsep boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PreboundSocketKind {
    Udp,
    Tcp,
}

/// One configured listen address paired with its pre-bound OS listener socket(s).
#[derive(Debug)]
pub struct PreboundAddress {
    /// Original configured listen address (e.g. `[::]:22` or `127.0.0.1:0`).
    pub configured_addr: SocketAddr,
    /// Actual bound socket address reported by `local_addr()` (resolves port `0`).
    pub bound_addr: SocketAddr,
    /// Pre-bound TCP listener when `tcp_enabled` is true.
    pub tcp_listener: Option<std::net::TcpListener>,
    /// Pre-bound UDP socket when `udp_enabled` is true.
    pub udp_socket: Option<std::net::UdpSocket>,
}

/// Ordered collection of pre-bound listener sockets created by the privileged parent
/// before spawning / dropping privileges in the unprivileged network child.
#[derive(Debug, Default)]
pub struct PreboundListeners {
    pub addresses: Vec<PreboundAddress>,
}

impl PreboundListeners {
    pub fn is_empty(&self) -> bool {
        self.addresses.is_empty()
    }

    pub fn len(&self) -> usize {
        self.addresses.len()
    }

    /// Return the actual bound socket address of every pre-bound listener in order.
    pub fn bound_addrs(&self) -> Vec<SocketAddr> {
        self.addresses.iter().map(|a| a.bound_addr).collect()
    }

    /// Decompose into ordered `(configured_addr, bound_addr, PreboundDualSockets)` tuples.
    pub fn into_dual_sockets(self) -> Vec<(SocketAddr, SocketAddr, PreboundDualSockets)> {
        self.addresses
            .into_iter()
            .map(|a| {
                (
                    a.configured_addr,
                    a.bound_addr,
                    PreboundDualSockets::new(a.tcp_listener, a.udp_socket),
                )
            })
            .collect()
    }

    /// Extract all pre-bound UDP sockets with their `(configured_addr, bound_addr)` mapping.
    pub fn into_udp_sockets(self) -> Vec<(SocketAddr, SocketAddr, std::net::UdpSocket)> {
        self.addresses
            .into_iter()
            .filter_map(|a| {
                a.udp_socket
                    .map(|udp| (a.configured_addr, a.bound_addr, udp))
            })
            .collect()
    }
}

/// Order listen addresses with IPv6 wildcard `[::]` before IPv4 wildcard `0.0.0.0`,
/// deduplicating exact duplicates while preserving relative order.
pub fn order_privsep_listen_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(addrs.len());
    for &a in addrs {
        if a.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED) && !out.contains(&a) {
            out.push(a);
        }
    }
    for &a in addrs {
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// Pre-bind all configured TCP and/or UDP listener sockets while still holding privileges
/// (e.g. root before spawning `--privsep-net-child` on macOS or Linux).
///
/// Uses the exact same dual-stack `IPV6_V6ONLY` and shared TCP+UDP port binding logic
/// as [`oxssh_transport::DualServer`], preserving the exact mapping from each configured
/// `ListenAddress` to its bound OS socket(s).
pub fn prebind_configured_listeners(cfg: &ServerConfig) -> Result<PreboundListeners> {
    cfg.validate()?;
    if !cfg.udp_enabled && !cfg.tcp_enabled {
        return Err(OxError::Config(
            "server requires at least one of udp_enabled or tcp_enabled".into(),
        ));
    }

    let listen_order = order_privsep_listen_addrs(&cfg.listen_addrs);
    let mut addresses: Vec<PreboundAddress> = Vec::new();
    let mut last_bind_err: Option<OxError> = None;

    for addr in listen_order {
        match bind_shared_tcp_udp_std(addr, cfg.tcp_enabled, cfg.udp_enabled, cfg.ipv6_only) {
            Ok((pair, bound_addr)) => {
                addresses.push(PreboundAddress {
                    configured_addr: addr,
                    bound_addr,
                    tcp_listener: pair.tcp_listener,
                    udp_socket: pair.udp_socket,
                });
            }
            Err(err) => {
                let is_dual_stack_overlap = !cfg.ipv6_only
                    && addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED)
                    && addr.port() != 0
                    && addresses.iter().any(|existing| {
                        existing.bound_addr.ip() == IpAddr::V6(Ipv6Addr::UNSPECIFIED)
                            && existing.bound_addr.port() == addr.port()
                    })
                    && matches!(&err, OxError::Io(io_e) if io_e.kind() == std::io::ErrorKind::AddrInUse);
                if is_dual_stack_overlap {
                    debug!(%addr, error = %err, "skipping overlapping dual-stack listen address");
                    continue;
                }
                warn!(%addr, error = %err, "failed to pre-bind listen address");
                last_bind_err = Some(err);
            }
        }
    }

    if addresses.is_empty() {
        return Err(last_bind_err.unwrap_or_else(|| {
            OxError::Transport("failed to pre-bind any configured listen_addrs".into())
        }));
    }

    Ok(PreboundListeners { addresses })
}

#[cfg(unix)]
mod unix_cmsg;
#[cfg(unix)]
mod unix_transfer;
#[cfg(unix)]
pub use unix_transfer::*;
