use super::*;

// ============================================================================
// Shared TCP + UDP Binding (same port, dual-stack safe)
// ============================================================================

pub(super) fn bind_tcp_socket(addr: SocketAddr) -> Result<TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    if addr.is_ipv6()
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

pub(super) fn bind_shared_tcp_udp(
    requested: SocketAddr,
    tcp_enabled: bool,
    udp_enabled: bool,
) -> Result<(
    Option<TcpListener>,
    Option<Arc<AdaptiveRedundancySocket>>,
    SocketAddr,
)> {
    if tcp_enabled && udp_enabled && requested.port() == 0 {
        let mut last_err = None;
        for _ in 0..16 {
            let tcp = bind_tcp_socket(requested)?;
            let bound_addr = tcp.local_addr()?;
            match AdaptiveRedundancySocket::bind(bound_addr, RedundancyConfig::server()) {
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
        Some(bind_tcp_socket(requested)?)
    } else {
        None
    };
    let udp = if udp_enabled {
        let udp_bind = tcp
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .unwrap_or(requested);
        Some(AdaptiveRedundancySocket::bind(
            udp_bind,
            RedundancyConfig::server(),
        )?)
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
