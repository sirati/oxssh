use super::*;

/// Bind a non-blocking loopback UDP socket requesting `SO_RCVBUF`/`SO_SNDBUF >= 4 MiB`
/// (best-effort so kernel `rmem_max`/`wmem_max` caps never fail socket creation).
pub(super) fn bind_loopback_udp_std(addr: SocketAddr) -> io::Result<std::net::UdpSocket> {
    let sock = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    let _ = sock.set_recv_buffer_size(LOOPBACK_UDP_BUF_BYTES);
    let _ = sock.set_send_buffer_size(LOOPBACK_UDP_BUF_BYTES);
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

impl fmt::Debug for VirtualUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VirtualUdpSocket")
            .field("local_addr", &self.local_addr)
            .field("remote_peer", &self.remote_peer)
            .field("port_idx", &self.port_idx)
            .field("pool", &self.pool)
            .finish()
    }
}

impl VirtualUdpSocket {
    /// Create a new [`VirtualUdpSocket`] on `port_idx = 0` communicating with
    /// logical QUIC peer `remote_peer`.
    ///
    /// Pass the same `remote_peer` to `quinn::Endpoint::connect(remote_peer, server_name)`.
    pub async fn new(
        pool: MuxPoolHandle,
        inbound_rx: mpsc::Receiver<Frame>,
        remote_peer: SocketAddr,
    ) -> Result<Self> {
        Self::new_inner(pool, inbound_rx, remote_peer, 0, true).await
    }

    /// Create a new [`VirtualUdpSocket`] pinned to a specific mux `port_idx`.
    pub async fn new_with_port_idx(
        pool: MuxPoolHandle,
        inbound_rx: mpsc::Receiver<Frame>,
        remote_peer: SocketAddr,
        port_idx: u8,
    ) -> Result<Self> {
        Self::new_inner(pool, inbound_rx, remote_peer, port_idx, false).await
    }

    pub(super) async fn new_inner(
        pool: MuxPoolHandle,
        inbound_rx: mpsc::Receiver<Frame>,
        remote_peer: SocketAddr,
        port_idx: u8,
        allow_bulk: bool,
    ) -> Result<Self> {
        let loopback_bind = if remote_peer.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        };

        let std_a = bind_loopback_udp_std(loopback_bind)?;
        let inner = UdpSocketState::new((&std_a).into())?;
        let local_bridge_a = UdpSocket::from_std(std_a)?;
        let local_addr = local_bridge_a.local_addr()?;

        let std_b = bind_loopback_udp_std(loopback_bind)?;
        let local_bridge_b = UdpSocket::from_std(std_b)?;
        let bridge_peer_addr = local_bridge_b.local_addr()?;

        let (pump_stop, mut stop_rx) = watch::channel(false);
        let mut inbound_rx = crate::reorder::Reorder::new(inbound_rx);
        let sequence = pool.sequence();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx.changed() => {
                        if res.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    maybe_frame = inbound_rx.recv(&sequence, false) => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        if kind_of(frame.kind) != KIND_DATA || (frame.port_idx != port_idx && !(allow_bulk && frame.port_idx == 1)) {
                            continue;
                        }
                        if let Err(e) = local_bridge_b.send_to(&frame.payload, local_addr).await {
                            debug!(error = %e, "virtual udp loopback pump send_to failed");
                        }
                    }
                }
            }
        });

        Ok(Self {
            pool,
            io: local_bridge_a,
            inner,
            local_addr,
            bridge_peer_addr,
            remote_peer,
            port_idx,
            allow_bulk,
            pump_stop,
        })
    }

    /// Logical remote peer address stamped onto received datagrams for Quinn.
    #[inline]
    pub fn remote_peer(&self) -> SocketAddr {
        self.remote_peer
    }

    /// Access the underlying [`MuxPoolHandle`].
    #[inline]
    pub fn pool(&self) -> &MuxPoolHandle {
        &self.pool
    }

    /// Subscribe to live peer [`MuxTelemetry`] frames received on the underlying [`MuxPool`].
    #[inline]
    pub fn telemetry_rx(&self) -> watch::Receiver<MuxTelemetry> {
        self.pool.telemetry_rx()
    }

    /// Wrap this socket directly into a [`quinn::Endpoint`] using the Tokio runtime.
    pub fn into_quinn_endpoint(
        self: Arc<Self>,
        endpoint_config: quinn::EndpointConfig,
        server_config: Option<quinn::ServerConfig>,
    ) -> Result<quinn::Endpoint> {
        let runtime = Arc::new(quinn::TokioRuntime);
        quinn::Endpoint::new_with_abstract_socket(endpoint_config, server_config, self, runtime)
            .map_err(OxError::Io)
    }

    pub(super) fn send_single_datagram(&self, payload: &[u8]) -> io::Result<()> {
        let frame = Frame::data(
            if self.allow_bulk {
                crate::bulk_dcid::queue_port(payload)
            } else {
                self.port_idx
            },
            Bytes::copy_from_slice(payload),
            self.remote_peer.is_ipv6(),
        );
        // Best-effort UDP semantics: if the underlying mux pool has already shut down
        // during teardown, drop the trailing datagram silently rather than returning an
        // I/O error that causes quinn's endpoint driver to log spurious ERROR lines to stderr.
        let _ = self.pool.try_send_frame(frame);
        Ok(())
    }
}

impl Drop for VirtualUdpSocket {
    fn drop(&mut self) {
        let _ = self.pump_stop.send(true);
    }
}
