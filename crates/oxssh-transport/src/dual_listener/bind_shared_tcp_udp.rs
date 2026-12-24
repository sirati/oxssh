use super::*;

// ============================================================================
// Shared TCP + UDP Binding & Pre-bound Socket Adoption (same port, dual-stack safe)
// ============================================================================

/// Pre-bound OS listener sockets adopted by [`DualServer::start_with_prebound_sockets`]
/// without invoking `bind(2)` inside an unprivileged process.
#[derive(Debug, Default)]
pub struct PreboundDualSockets {
    pub tcp_listener: Option<std::net::TcpListener>,
    pub udp_socket: Option<std::net::UdpSocket>,
}

impl PreboundDualSockets {
    /// Construct a bundle from optional pre-bound TCP and UDP OS sockets.
    pub fn new(
        tcp_listener: Option<std::net::TcpListener>,
        udp_socket: Option<std::net::UdpSocket>,
    ) -> Self {
        Self {
            tcp_listener,
            udp_socket,
        }
    }

    /// Construct a UDP-only pre-bound socket bundle.
    pub fn udp_only(udp_socket: std::net::UdpSocket) -> Self {
        Self {
            tcp_listener: None,
            udp_socket: Some(udp_socket),
        }
    }

    /// Construct a TCP-only pre-bound socket bundle.
    pub fn tcp_only(tcp_listener: std::net::TcpListener) -> Self {
        Self {
            tcp_listener: Some(tcp_listener),
            udp_socket: None,
        }
    }

    /// Primary bound local address across the contained sockets, if any.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.tcp_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .or_else(|| self.udp_socket.as_ref().and_then(|u| u.local_addr().ok()))
    }
}

/// Bind a non-blocking OS TCP listener with the exact same reuse-address and
/// `IPV6_V6ONLY` dual-stack semantics used by [`DualServer`].
pub fn bind_server_tcp_std(
    addr: SocketAddr,
    ipv6_only: bool,
) -> std::io::Result<std::net::TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    if ipv6_only {
        sock.set_only_v6(true)?;
    } else if addr.is_ipv6()
        && let Err(e) = sock.set_only_v6(false)
    {
        debug!(%addr, error = %e, "unable to enable dual-stack on IPv6 TCP listener");
    }
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

/// Adopt a pre-bound `std::net::TcpListener` into Tokio without calling `bind(2)`.
pub fn adopt_server_tcp(std_listener: std::net::TcpListener) -> std::io::Result<TcpListener> {
    std_listener.set_nonblocking(true)?;
    TcpListener::from_std(std_listener)
}

/// Bind a non-blocking OS UDP socket with the exact same `IPV6_V6ONLY` dual-stack
/// and 2 MiB socket buffer settings used by [`bind_server_udp`].
///
/// Suitable for privileged parent pre-binding before handing the descriptor to an
/// unprivileged child process via `SCM_RIGHTS`.
pub fn bind_server_udp_std(
    addr: SocketAddr,
    ipv6_only: bool,
) -> std::io::Result<std::net::UdpSocket> {
    let sock = if ipv6_only {
        let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        sock.set_only_v6(true)?;
        sock
    } else {
        let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
        if addr.is_ipv6()
            && let Err(e) = sock.set_only_v6(false)
        {
            debug!(%addr, error = %e, "unable to enable dual-stack on IPv6 UDP listener");
        }
        sock
    };
    sock.bind(&addr.into())?;
    let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

/// Adopt a pre-bound `std::net::UdpSocket` into an [`AdaptiveRedundancySocket`]
/// without calling `bind(2)`.
pub fn adopt_server_udp(
    std_socket: std::net::UdpSocket,
) -> std::io::Result<Arc<AdaptiveRedundancySocket>> {
    std_socket.set_nonblocking(true)?;
    AdaptiveRedundancySocket::new(std_socket, RedundancyConfig::server())
}

/// Keep IPv6-only binding strict on UDP just as on TCP, including the
/// privilege-separated UDP listener. Never silently enable mapped IPv4.
pub fn bind_server_udp(
    addr: SocketAddr,
    ipv6_only: bool,
) -> std::io::Result<Arc<AdaptiveRedundancySocket>> {
    adopt_server_udp(bind_server_udp_std(addr, ipv6_only)?)
}

/// Pre-bind shared OS TCP and/or UDP sockets onto the exact same port (including
/// matching ephemeral port `0` retries) without registering them in a Tokio reactor.
pub fn bind_shared_tcp_udp_std(
    requested: SocketAddr,
    tcp_enabled: bool,
    udp_enabled: bool,
    ipv6_only: bool,
) -> Result<(PreboundDualSockets, SocketAddr)> {
    if !tcp_enabled && !udp_enabled {
        return Err(OxError::Config(
            "bind_shared_tcp_udp_std requires at least one of tcp_enabled or udp_enabled".into(),
        ));
    }

    if tcp_enabled && udp_enabled && requested.port() == 0 {
        let mut last_err = None;
        for _ in 0..16 {
            let tcp = bind_server_tcp_std(requested, ipv6_only)?;
            let bound_addr = tcp.local_addr()?;
            match bind_server_udp_std(bound_addr, ipv6_only) {
                Ok(udp) => {
                    return Ok((PreboundDualSockets::new(Some(tcp), Some(udp)), bound_addr));
                }
                Err(e) => {
                    last_err = Some(OxError::Io(e));
                }
            }
        }
        return Err(last_err.unwrap_or_else(|| {
            OxError::Transport("failed to bind matching ephemeral TCP and UDP port".into())
        }));
    }

    let tcp = if tcp_enabled {
        Some(bind_server_tcp_std(requested, ipv6_only)?)
    } else {
        None
    };
    let udp = if udp_enabled {
        let udp_bind = tcp
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .unwrap_or(requested);
        Some(bind_server_udp_std(udp_bind, ipv6_only)?)
    } else {
        None
    };

    let pair = PreboundDualSockets::new(tcp, udp);
    let local_addr = pair.local_addr().unwrap_or(requested);
    Ok((pair, local_addr))
}

pub(super) fn bind_shared_tcp_udp(
    requested: SocketAddr,
    tcp_enabled: bool,
    udp_enabled: bool,
    ipv6_only: bool,
) -> Result<(
    Option<TcpListener>,
    Option<Arc<AdaptiveRedundancySocket>>,
    SocketAddr,
)> {
    let (pair, local_addr) =
        bind_shared_tcp_udp_std(requested, tcp_enabled, udp_enabled, ipv6_only)?;
    let tcp = match pair.tcp_listener {
        Some(std_tcp) => Some(adopt_server_tcp(std_tcp)?),
        None => None,
    };
    let udp = match pair.udp_socket {
        Some(std_udp) => Some(adopt_server_udp(std_udp)?),
        None => None,
    };
    Ok((tcp, udp, local_addr))
}

pub(super) fn normalize_loopback_target(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ipv6_only_wildcard_keeps_ipv4_tcp_and_udp_port_free() {
        let any_v6 = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0);
        if std::net::TcpListener::bind(any_v6).is_err() {
            return; // Host has no IPv6 stack.
        }
        let (_tcp, _udp, addr) = bind_shared_tcp_udp(any_v6, true, true, true).unwrap();
        let v4 = (Ipv4Addr::LOCALHOST, addr.port());
        let _v4_tcp = std::net::TcpListener::bind(v4).unwrap();
        let _v4_udp = std::net::UdpSocket::bind(v4).unwrap();
    }
}
