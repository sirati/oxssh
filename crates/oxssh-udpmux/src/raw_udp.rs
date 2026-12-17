//! Lock-free raw UDP port forwarding bridge (`MuxRawUdpBridge`) over an N-link
//! [`MuxPool`].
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

impl RawUdpClientConfig {
    pub fn new(bind_addrs: Vec<SocketAddr>) -> Self {
        Self {
            bind_addrs,
            dual_stack_loopback: false,
        }
    }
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

impl RawUdpServerConfig {
    pub fn new(targets: Vec<SocketAddr>) -> Self {
        Self {
            targets,
            dual_stack_loopback: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PeerRoute {
    peer: SocketAddr,
    sock_slot: usize,
}

/// Running raw UDP <-> [`MuxPool`] forwarding bridge (client or server side).
///
/// Dropping this handle cancels all spawned reader/router tasks automatically.
pub struct MuxRawUdpBridge {
    pool: MuxPoolHandle,
    local_addrs: Vec<SocketAddr>,
    stop_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl MuxRawUdpBridge {
    /// Spawn a client-side raw UDP bridge binding local UDP listener(s) and
    /// relaying datagrams bidirectionally over `pool`.
    pub async fn spawn_client(
        pool: MuxPoolHandle,
        mut inbound_rx: mpsc::Receiver<Frame>,
        config: RawUdpClientConfig,
    ) -> Result<Self> {
        validate_port_count(config.bind_addrs.len())?;

        let mut sockets: Vec<Arc<UdpSocket>> = Vec::new();
        let mut local_addrs: Vec<SocketAddr> = Vec::with_capacity(config.bind_addrs.len());
        let mut sock_specs: Vec<(usize, u8, bool)> = Vec::new();

        for (idx, &bind) in config.bind_addrs.iter().enumerate() {
            let port_idx = idx as u8;
            let sock = Arc::new(UdpSocket::bind(bind).await?);
            let actual = sock.local_addr()?;
            local_addrs.push(actual);
            let slot = sockets.len();
            sockets.push(sock);
            sock_specs.push((slot, port_idx, actual.is_ipv6()));

            if config.dual_stack_loopback
                && bind.ip() == IpAddr::V4(Ipv4Addr::LOCALHOST)
                && actual.port() != 0
            {
                let v6_bind = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), actual.port());
                match UdpSocket::bind(v6_bind).await {
                    Ok(v6_sock) => {
                        let v6_slot = sockets.len();
                        sockets.push(Arc::new(v6_sock));
                        sock_specs.push((v6_slot, port_idx, true));
                    }
                    Err(e) => {
                        debug!(%v6_bind, error = %e, "optional IPv6 loopback sibling bind skipped");
                    }
                }
            }
        }

        let (stop_tx, _) = watch::channel(false);
        let (route_tx, mut route_rx) = mpsc::channel::<(u8, PeerRoute)>(1024);
        let mut tasks = Vec::with_capacity(sockets.len() + 1);

        // Outbound tasks: local UDP -> MuxPool.
        for (sock_slot, port_idx, from_v6) in sock_specs {
            let sock = sockets[sock_slot].clone();
            let pool_out = pool.clone();
            let r_tx = route_tx.clone();
            let mut stop_rx = stop_tx.subscribe();

            tasks.push(tokio::spawn(async move {
                let mut buf = vec![0u8; MAX_PAYLOAD];
                let mut last_peer: Option<SocketAddr> = None;
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        recv_res = sock.recv_from(&mut buf) => {
                            match recv_res {
                                Ok((n, from)) => {
                                    if last_peer != Some(from) {
                                        // Never forward a request if its return route was dropped.
                                        if r_tx.try_send((
                                            port_idx,
                                            PeerRoute { peer: from, sock_slot },
                                        )).is_err() {
                                            continue;
                                        }
                                        last_peer = Some(from);
                                    }
                                    let frame = Frame::data(
                                        port_idx,
                                        Bytes::copy_from_slice(&buf[..n]),
                                        from_v6,
                                    );
                                    if pool_out.try_send_frame(frame).is_err() {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    warn!(port_idx, error = %e, "raw UDP client recv_from failed");
                                    break;
                                }
                            }
                        }
                    }
                }
            }));
        }
        drop(route_tx);

        // Single-owner inbound router actor: owns per-port return routes with zero locks.
        let num_ports = config.bind_addrs.len();
        let mut stop_rx_in = stop_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            let mut routes: Vec<Option<PeerRoute>> = vec![None; num_ports];
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_in.changed() => {
                        if res.is_err() || *stop_rx_in.borrow() {
                            break;
                        }
                    }
                    Some((port_idx, route)) = route_rx.recv() => {
                        if let Some(entry) = routes.get_mut(port_idx as usize) {
                            *entry = Some(route);
                        }
                    }
                    maybe_frame = inbound_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        match kind_of(frame.kind) {
                            KIND_DATA => {
                                // Drain any pending peer-route updates first so the very first
                                // reply never races a freshly seen peer address.
                                while let Ok((p_idx, route)) = route_rx.try_recv() {
                                    if let Some(entry) = routes.get_mut(p_idx as usize) {
                                        *entry = Some(route);
                                    }
                                }
                                let Some(Some(route)) = routes.get(frame.port_idx as usize) else {
                                    continue;
                                };
                                let sock = &sockets[route.sock_slot];
                                if let Err(e) = sock.send_to(&frame.payload, route.peer).await {
                                    debug!(
                                        port_idx = frame.port_idx,
                                        peer = %route.peer,
                                        error = %e,
                                        "raw UDP client send_to failed"
                                    );
                                }
                            }
                            KIND_SHUTDOWN => break,
                            KIND_KEEPALIVE | KIND_TELEMETRY => {}
                            _ => {}
                        }
                    }
                }
            }
        }));

        Ok(Self {
            pool,
            local_addrs,
            stop_tx,
            tasks,
        })
    }

    /// Spawn a server-side raw UDP bridge forwarding muxed frames to configured
    /// target UDP endpoints and relaying replies back into `pool`.
    pub async fn spawn_server(
        pool: MuxPoolHandle,
        mut inbound_rx: mpsc::Receiver<Frame>,
        config: RawUdpServerConfig,
    ) -> Result<Self> {
        validate_port_count(config.targets.len())?;

        struct TargetSlot {
            v4: Option<(Arc<UdpSocket>, SocketAddr)>,
            v6: Option<(Arc<UdpSocket>, SocketAddr)>,
        }

        let mut target_slots: Vec<TargetSlot> = Vec::with_capacity(config.targets.len());
        let mut local_addrs: Vec<SocketAddr> = Vec::with_capacity(config.targets.len());

        for &target in &config.targets {
            let target = crate::virtual_udp::normalize_local_target(target);
            let mut v4 = None;
            let mut v6 = None;

            if target.is_ipv4() {
                let bind = if target.ip().is_loopback() {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
                } else {
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                };
                let sock = Arc::new(UdpSocket::bind(bind).await?);
                local_addrs.push(sock.local_addr()?);
                v4 = Some((sock, target));

                if config.dual_stack_loopback
                    && target.ip().is_loopback()
                    && let Ok(sock6) =
                        UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)).await
                {
                    v6 = Some((
                        Arc::new(sock6),
                        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), target.port()),
                    ));
                }
            } else {
                let bind = if target.ip().is_loopback() {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)
                } else {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                };
                let sock = Arc::new(UdpSocket::bind(bind).await?);
                local_addrs.push(sock.local_addr()?);
                v6 = Some((sock, target));

                if config.dual_stack_loopback
                    && target.ip().is_loopback()
                    && let Ok(sock4) =
                        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await
                {
                    v4 = Some((
                        Arc::new(sock4),
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target.port()),
                    ));
                }
            }

            target_slots.push(TargetSlot { v4, v6 });
        }

        let target_slots = Arc::new(target_slots);
        let (stop_tx, _) = watch::channel(false);
        let mut tasks = Vec::new();

        // Outbound reply tasks: target UDP socket -> MuxPool.
        for (idx, slot) in target_slots.iter().enumerate() {
            let port_idx = idx as u8;
            for (maybe_pair, from_v6) in [(&slot.v4, false), (&slot.v6, true)] {
                let Some((sock, target)) = maybe_pair else {
                    continue;
                };
                let target = *target;
                let sock = sock.clone();
                let pool_out = pool.clone();
                let mut stop_rx = stop_tx.subscribe();
                tasks.push(tokio::spawn(async move {
                    let mut buf = vec![0u8; MAX_PAYLOAD];
                    loop {
                        tokio::select! {
                            biased;
                            res = stop_rx.changed() => {
                                if res.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            recv_res = sock.recv_from(&mut buf) => {
                                match recv_res {
                                    Ok((n, from)) => {
                                        if from != target {
                                            continue;
                                        }
                                        let frame = Frame::data(
                                            port_idx,
                                            Bytes::copy_from_slice(&buf[..n]),
                                            from_v6,
                                        );
                                        if pool_out.try_send_frame(frame).is_err() {
                                            break;
                                        }
                                    }
                                    Err(e) => {
                                        warn!(port_idx, error = %e, "raw UDP server recv_from failed");
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }));
            }
        }

        // Inbound task: MuxPool -> target UDP service.
        let targets_in = target_slots.clone();
        let mut stop_rx_in = stop_tx.subscribe();
        tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_in.changed() => {
                        if res.is_err() || *stop_rx_in.borrow() {
                            break;
                        }
                    }
                    maybe_frame = inbound_rx.recv() => {
                        let Some(frame) = maybe_frame else {
                            break;
                        };
                        match kind_of(frame.kind) {
                            KIND_DATA => {
                                let Some(slot) = targets_in.get(frame.port_idx as usize) else {
                                    warn!(port_idx = frame.port_idx, "raw UDP frame for unknown port_idx");
                                    continue;
                                };
                                let chosen = match (is_v6(frame.kind), &slot.v6, &slot.v4) {
                                    (true, Some(p), _) => Some(p),
                                    (false, _, Some(p)) => Some(p),
                                    (true, None, Some(p)) => Some(p),
                                    (false, Some(p), None) => Some(p),
                                    (_, None, None) => None,
                                };
                                if let Some((sock, dest)) = chosen
                                    && let Err(e) = sock.send_to(&frame.payload, *dest).await
                                {
                                    debug!(port_idx = frame.port_idx, %dest, error = %e, "raw UDP server send_to failed");
                                }
                            }
                            KIND_SHUTDOWN => break,
                            KIND_KEEPALIVE | KIND_TELEMETRY => {}
                            _ => {}
                        }
                    }
                }
            }
        }));

        Ok(Self {
            pool,
            local_addrs,
            stop_tx,
            tasks,
        })
    }

    /// Primary bound local UDP addresses (one per configured port index).
    #[inline]
    pub fn local_addrs(&self) -> &[SocketAddr] {
        &self.local_addrs
    }

    /// Underlying [`MuxPoolHandle`].
    #[inline]
    pub fn pool(&self) -> &MuxPoolHandle {
        &self.pool
    }

    /// Signal all bridge tasks to stop and wait for clean completion.
    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
    }
}

impl Drop for MuxRawUdpBridge {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{random_session_token, read_hello};
    use crate::pool::{MuxPool, MuxPoolConfig, TcpLinkConnector, spawn_link_supervisors};
    use std::time::Duration;
    use tokio::net::TcpListener;

    #[test]
    fn session_tokens_are_omitted_from_debug_output() {
        let token = [171; 16];
        let hello = crate::frame::Hello::new(token, 0, 1).unwrap();
        let connector = TcpLinkConnector::new("127.0.0.1:22".parse().unwrap(), token, 1);
        assert!(!format!("{hello:?} {connector:?}").contains("171"));
    }

    #[tokio::test]
    async fn only_configured_udp_service_can_reply() {
        let service = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (pool, inbound) = MuxPool::spawn(MuxPoolConfig {
            num_links: 1,
            enable_keepalives: false,
            telemetry_interval: Duration::ZERO,
            ..Default::default()
        })
        .unwrap();
        let (local, mut remote) = tokio::io::duplex(1024);
        let (rd, wr) = tokio::io::split(local);
        let _down = pool
            .install_link(0, Box::new(rd), Box::new(wr))
            .await
            .unwrap();
        let bridge = MuxRawUdpBridge::spawn_server(
            pool,
            inbound,
            RawUdpServerConfig::new(vec![service.local_addr().unwrap()]),
        )
        .await
        .unwrap();
        let addr = bridge.local_addrs()[0];
        other.send_to(b"unrelated", addr).await.unwrap();
        service.send_to(b"reply", addr).await.unwrap();
        let frame = tokio::time::timeout(
            Duration::from_secs(2),
            crate::frame::read_frame(&mut remote),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&frame.payload[..], b"reply");
        bridge.shutdown().await;
    }

    #[tokio::test]
    async fn raw_udp_multi_port_forwarding_over_20_tcp_links() {
        const LINKS: usize = 20;

        // Spawn two dummy UDP echo services representing remote services behind a bastion.
        let svc0 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let svc1 = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let svc0_addr = svc0.local_addr().unwrap();
        let svc1_addr = svc1.local_addr().unwrap();

        let (svc_stop_tx, _) = watch::channel(false);
        let mut svc_tasks = Vec::new();
        for (tag, sock) in [(b"svc0:", svc0), (b"svc1:", svc1)] {
            let mut stop_rx = svc_stop_tx.subscribe();
            svc_tasks.push(tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    tokio::select! {
                        biased;
                        _ = stop_rx.changed() => break,
                        res = sock.recv_from(&mut buf) => {
                            let Ok((n, from)) = res else { break; };
                            let mut reply = Vec::with_capacity(tag.len() + n);
                            reply.extend_from_slice(tag);
                            reply.extend_from_slice(&buf[..n]);
                            let _ = sock.send_to(&reply, from).await;
                        }
                    }
                }
            }));
        }

        // Stand up 20-link client & server MuxPools connected over loopback TCP.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = listener.local_addr().unwrap();
        let token = random_session_token();

        let (srv_pool, srv_in) = MuxPool::spawn(MuxPoolConfig {
            num_links: LINKS,
            enable_keepalives: false,
            ..Default::default()
        })
        .unwrap();
        let srv_accept_pool = srv_pool.clone();
        let accept_task = tokio::spawn(async move {
            for _ in 0..LINKS {
                let (mut stream, _) = listener.accept().await.unwrap();
                let hello = read_hello(&mut stream).await.unwrap();
                let _link = srv_accept_pool
                    .install_tcp_link(hello.slot_idx as usize, stream)
                    .await
                    .unwrap();
            }
        });

        let (cli_pool, cli_in) = MuxPool::spawn(MuxPoolConfig {
            num_links: LINKS,
            enable_keepalives: false,
            ..Default::default()
        })
        .unwrap();
        let connector = Arc::new(TcpLinkConnector::new(tcp_addr, token, LINKS as u16));
        let supervisors = spawn_link_supervisors(cli_pool.clone(), connector, LINKS);

        assert_eq!(cli_pool.wait_for_links(LINKS, Duration::from_secs(5)).await, LINKS);
        assert_eq!(srv_pool.wait_for_links(LINKS, Duration::from_secs(5)).await, LINKS);
        accept_task.await.unwrap();

        // Spawn raw UDP bridges on both ends covering both services.
        let server_bridge = MuxRawUdpBridge::spawn_server(
            srv_pool.clone(),
            srv_in,
            RawUdpServerConfig::new(vec![svc0_addr, svc1_addr]),
        )
        .await
        .unwrap();

        let client_bridge = MuxRawUdpBridge::spawn_client(
            cli_pool.clone(),
            cli_in,
            RawUdpClientConfig::new(vec![
                "127.0.0.1:0".parse().unwrap(),
                "127.0.0.1:0".parse().unwrap(),
            ]),
        )
        .await
        .unwrap();

        let local_port0 = client_bridge.local_addrs()[0];
        let local_port1 = client_bridge.local_addrs()[1];

        // Send 50 datagrams to each local forwarded port and verify distinct echoed replies.
        let app0 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let app1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut rbuf = [0u8; 2048];

        for i in 0..50u32 {
            let msg0 = format!("ping0-{i}");
            app0.send_to(msg0.as_bytes(), local_port0).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(3), app0.recv_from(&mut rbuf))
                .await
                .expect("port 0 reply timeout")
                .unwrap();
            assert_eq!(&rbuf[..n], format!("svc0:{msg0}").as_bytes());

            let msg1 = format!("ping1-{i}");
            app1.send_to(msg1.as_bytes(), local_port1).await.unwrap();
            let (n, _) = tokio::time::timeout(Duration::from_secs(3), app1.recv_from(&mut rbuf))
                .await
                .expect("port 1 reply timeout")
                .unwrap();
            assert_eq!(&rbuf[..n], format!("svc1:{msg1}").as_bytes());
        }

        let _ = svc_stop_tx.send(true);
        for t in svc_tasks {
            let _ = t.await;
        }
        client_bridge.shutdown().await;
        server_bridge.shutdown().await;
        supervisors.shutdown().await;
        cli_pool.shutdown().await.unwrap();
        srv_pool.shutdown().await.unwrap();
    }
}
