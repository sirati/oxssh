use super::*;

// ============================================================================
// Shared TCP + UDP Binding (same port, dual-stack safe)
// ============================================================================

pub(super) fn bind_tcp_socket(addr: SocketAddr, ipv6_only: bool) -> Result<TcpListener> {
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
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

/// Keep IPv6-only binding strict on UDP just as on TCP, including the
/// privilege-separated UDP listener. Never silently enable mapped IPv4.
pub fn bind_server_udp(
    addr: SocketAddr,
    ipv6_only: bool,
) -> std::io::Result<Arc<AdaptiveRedundancySocket>> {
    if !ipv6_only {
        return AdaptiveRedundancySocket::bind(addr, RedundancyConfig::server());
    }
    let sock = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_only_v6(true)?;
    sock.bind(&addr.into())?;
    let _ = sock.set_recv_buffer_size(2 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(2 * 1024 * 1024);
    AdaptiveRedundancySocket::new(sock.into(), RedundancyConfig::server())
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
    if tcp_enabled && udp_enabled && requested.port() == 0 {
        let mut last_err = None;
        for _ in 0..16 {
            let tcp = bind_tcp_socket(requested, ipv6_only)?;
            let bound_addr = tcp.local_addr()?;
            match bind_server_udp(bound_addr, ipv6_only) {
                Ok(udp) => return Ok((Some(tcp), Some(udp), bound_addr)),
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
        Some(bind_tcp_socket(requested, ipv6_only)?)
    } else {
        None
    };
    let udp = if udp_enabled {
        let udp_bind = tcp
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .unwrap_or(requested);
        Some(bind_server_udp(udp_bind, ipv6_only)?)
    } else {
        None
    };

    let local_addr = tcp
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .or_else(|| udp.as_ref().and_then(|u| u.local_addr().ok()))
        .unwrap_or(requested);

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
