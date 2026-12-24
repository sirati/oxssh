//! Multi-target QUIC candidates before and after primary authentication.
use super::*;

type Candidate = (SocketAddr, Result<RawQuicHandshake>);

pub(super) fn start_tls(
    quic_addrs: Vec<SocketAddr>,
    params: &ConnectParams,
    alpn_protocols: &[Vec<u8>],
    enable_early_redundancy: bool,
    quic_tx: &mpsc::Sender<Candidate>,
    cancel_tls_rx: &watch::Receiver<bool>,
) {
    // Phase 1: Dial QUIC TLS handshakes concurrently across ALL resolved IPv4/IPv6/alt targets.
    // No ClientHello or SSH auth runs here -> ZERO duplicate 1Password / FIDO2 prompts!
    for addr in quic_addrs {
        let tx = quic_tx.clone();
        let p = params.clone();
        let alpns = alpn_protocols.to_vec();
        let mut cancel_rx = cancel_tls_rx.clone();
        tokio::spawn(async move {
            let res = tokio::select! {
                biased;
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        return;
                    }
                    Err(OxError::Transport("QUIC TLS dial cancelled".into()))
                }
                r = dial_quic_tls_only(addr, p, alpns, enable_early_redundancy) => r,
            };
            let _ = tx.send((addr, res)).await;
        });
    }
}

/// The authenticated primary either hands the remaining TLS attempts to the
/// bonding task or cancels them. The race loop no longer consumes this queue.
pub(super) async fn bond_siblings(
    client: &OxQuicClient,
    primary_addr: SocketAddr,
    total_quic: usize,
    params: &ConnectParams,
    quic_rx: mpsc::Receiver<Candidate>,
    cancel_tls_tx: watch::Sender<bool>,
) {
    // If multipath is enabled and negotiated, request a group on
    // the authenticated primary and bond any sibling QUIC endpoints
    // in a non-blocking background task!
    if total_quic >= 2
        && params.multipath_mode != MultipathMode::Off
        && client.capabilities().multipath
    {
        match client.request_multipath_group().await {
            Ok((group_id, group_secret, primary_path_id)) => {
                spawn_sibling_bonding_task(
                    client.clone(),
                    primary_addr,
                    group_id,
                    group_secret,
                    primary_path_id,
                    params.redundancy_mode,
                    params.connect_timeout.min(DEFAULT_SIBLING_BOND_WINDOW),
                    quic_rx,
                    cancel_tls_tx,
                );
            }
            Err(e) => {
                debug!(
                    error = %e,
                    "multipath group grant skipped; continuing single-path"
                );
                let _ = cancel_tls_tx.send(true);
            }
        }
    } else {
        let _ = cancel_tls_tx.send(true);
    }
}

pub(super) fn select_companion_tcp_addr(
    primary_addr: SocketAddr,
    tcp_addrs: Option<&[SocketAddr]>,
    default_port: u16,
) -> SocketAddr {
    if let Some(addrs) = tcp_addrs {
        if let Some(&exact) = addrs.iter().find(|a| a.ip() == primary_addr.ip()) {
            return exact;
        }
        if let Some(&same_family) = addrs
            .iter()
            .find(|a| a.is_ipv4() == primary_addr.is_ipv4())
        {
            return same_family;
        }
    }
    SocketAddr::new(primary_addr.ip(), default_port)
}

pub(super) fn start_auto_qmux_multi(
    addrs: Vec<SocketAddr>,
    params: &ConnectParams,
) -> tokio::task::JoinHandle<Result<RawMuxQuicHandshake>> {
    let params = params.clone();
    let links = params.tcp_companion_links.max(1);
    let alpns = vec![ALPN_OXSSH_V1.to_vec()];
    tokio::spawn(async move {
        let mut best_err = None;
        for addr in addrs {
            match dial_quic_over_mux_tls_only(addr, params.clone(), alpns.clone(), links).await {
                Ok(raw) => return Ok(raw),
                Err(e @ OxError::HostKeyMismatch(_)) => return Err(e),
                Err(e) => best_err = merge_race_error(best_err, e),
            }
        }
        Err(best_err.unwrap_or_else(|| OxError::Transport("all TCP QMUX targets failed".into())))
    })
}

pub(super) fn attach_companion_for_primary(
    client: &OxQuicClient,
    primary_addr: SocketAddr,
    tcp_addrs: Option<&[SocketAddr]>,
    first_tcp_addr: Option<SocketAddr>,
    params: &ConnectParams,
    qmux_raw_winner: &mut Option<RawMuxQuicHandshake>,
    qmux_task: &mut Option<tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>>,
) {
    let companion_addr = select_companion_tcp_addr(primary_addr, tcp_addrs, params.port);
    let (reuse_raw, reuse_task) = if first_tcp_addr == Some(companion_addr) {
        (qmux_raw_winner.take(), qmux_task.take())
    } else {
        if let Some(raw) = qmux_raw_winner.take() {
            raw.conn.close(0u32.into(), b"tcp companion addr mismatch");
        }
        if let Some(h) = qmux_task.take() {
            h.abort();
        }
        (None, None)
    };
    attach_auto_tcp_companion(
        &RacedConnection::OxQuic(client.clone()),
        companion_addr,
        params,
        reuse_raw,
        reuse_task,
    );
}

struct CancelOnDrop(watch::Sender<bool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        let _ = self.0.send(true);
    }
}

pub(super) fn start_raw_tcp_multi_connect(
    addrs: Vec<SocketAddr>,
    connect_timeout: Duration,
) -> tokio::task::JoinHandle<Result<(SocketAddr, TcpStream)>> {
    tokio::spawn(async move {
        let (tx, mut rx) =
            mpsc::channel::<Result<(SocketAddr, TcpStream)>>(addrs.len().max(4));
        let (stop_tx, stop_rx) = watch::channel(false);
        let _cancel_guard = CancelOnDrop(stop_tx);
        for addr in addrs {
            let tx_c = tx.clone();
            let mut stop = stop_rx.clone();
            tokio::spawn(async move {
                let res = tokio::select! {
                    biased;
                    _ = stop.changed() => return,
                    r = tokio::time::timeout(connect_timeout, TcpStream::connect(addr)) => {
                        match r {
                            Ok(Ok(stream)) => Ok((addr, stream)),
                            Ok(Err(e)) => Err(OxError::Io(e)),
                            Err(_) => Err(OxError::Timeout(format!(
                                "TCP connect to {addr} timed out"
                            ))),
                        }
                    }
                };
                let _ = tx_c.send(res).await;
            });
        }
        drop(tx);
        let mut best_err = None;
        while let Some(res) = rx.recv().await {
            match res {
                Ok(winner) => return Ok(winner),
                Err(e) => best_err = merge_race_error(best_err, e),
            }
        }
        Err(best_err.unwrap_or_else(|| {
            OxError::Transport("all multi-target TCP connects failed".into())
        }))
    })
}

pub(super) fn cleanup_losers(
    cancel_tls_tx: &watch::Sender<bool>,
    qmux_raw_winner: &mut Option<RawMuxQuicHandshake>,
    qmux_task: &mut Option<tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>>,
    tcp_task: &mut Option<tokio::task::JoinHandle<Result<(SocketAddr, TcpStream)>>>,
    tcp_raw_winner: &mut Option<(SocketAddr, TcpStream)>,
) {
    let _ = cancel_tls_tx.send(true);
    if let Some(raw) = qmux_raw_winner.take() {
        raw.conn.close(0u32.into(), b"handshake finished");
    }
    if let Some(h) = qmux_task.take() {
        h.abort();
    }
    if let Some(h) = tcp_task.take() {
        h.abort();
    }
    drop(tcp_raw_winner.take());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_companion_tcp_addr_matches_primary_ip_then_address_family() {
        let v6: SocketAddr = "[2001:db8::1]:2222".parse().unwrap();
        let v4: SocketAddr = "127.0.0.1:2222".parse().unwrap();
        let v4_alt: SocketAddr = "10.0.0.2:2222".parse().unwrap();

        // Exact IP match wins over tcp_addrs[0] IPv6 on dual-stack hosts.
        assert_eq!(
            select_companion_tcp_addr("127.0.0.1:4433".parse().unwrap(), Some(&[v6, v4]), 22),
            v4
        );
        // Same address family matches when exact IP is absent.
        assert_eq!(
            select_companion_tcp_addr("10.0.0.99:4433".parse().unwrap(), Some(&[v6, v4_alt]), 22),
            v4_alt
        );
        // Falls back to primary IP + default port when no same-family TCP candidate exists.
        assert_eq!(
            select_companion_tcp_addr("127.0.0.1:4433".parse().unwrap(), Some(&[v6]), 2222),
            v4
        );
    }
}
