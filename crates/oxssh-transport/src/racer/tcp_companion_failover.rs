//! Mid-session `FAILOVER_STALL` (~2s) UDP stall monitoring, warm standby link scaling
//! (`TcpCompanionMode::Yes`), and on-demand TCP `QMUX` failover (`TcpCompanionMode::Auto`).
//!
//! Zero locks, `#![forbid(unsafe_code)]`.

use super::*;
use oxssh_multipath::{MultipathBondHandle, MultipathGroupId};
use oxssh_udpmux::MuxStats;

struct ActiveOnDemandQmux {
    conn: quinn::Connection,
    path_id: PathId,
    pool: MuxPoolHandle,
    stats_rx: watch::Receiver<MuxStats>,
    last_reported_up: usize,
}

/// Monitor an explicitly enabled 1-link warm standby TCP `QMUX` companion (`TcpCompanionMode::Yes`):
/// keeps extra parallel links (`slots 1..N`) strictly closed while direct UDP is healthy, and
/// unleashes them ONLY when `bond.standby_failover_rx()` or ~2s (`FAILOVER_STALL`) UDP stall fires.
pub(super) fn spawn_standby_scale_monitor(
    client: OxQuicClient,
    primary_pid: PathId,
    companion_pid: PathId,
    pool: MuxPoolHandle,
    expand_links_tx: Arc<watch::Sender<bool>>,
) {
    tokio::spawn(async move {
        let mut shutdown_rx = client.shutdown_rx();
        if *shutdown_rx.borrow() {
            return;
        }
        let Ok(Some(bond)) = client.multipath_bond().await else {
            return;
        };
        let mut standby_rx = bond.standby_failover_rx();
        let mut pool_stats_rx = pool.stats_rx();
        let mut pool_stats_open = true;
        let mut last_reported_up = pool.up_count().max(1);
        let mut detector = UdpStallDetector::default();
        let mut prober = UdpProbeSession::default();
        prober.warmup(&client, &mut shutdown_rx).await;
        if *shutdown_rx.borrow() { return; }
        let mut udp_stalled = false;
        let mut next_probe_at = tokio::time::Instant::now() + HEALTHY_PROBE_INTERVAL;

        loop {
            if *standby_rx.borrow() && !*expand_links_tx.borrow() {
                expand_links_tx.send_replace(true);
            }
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() { break; }
                }
                res = standby_rx.changed() => {
                    if res.is_err() { break; }
                    if *standby_rx.borrow() && !*expand_links_tx.borrow() {
                        debug!(target: "oxssh_diag::d1", "Standby TCP QMUX failover activated; scaling up parallel TCP links.");
                        expand_links_tx.send_replace(true);
                    }
                }
                _ = tokio::time::sleep_until(next_probe_at) => {
                    if client.connection().close_reason().is_some() {
                        let _ = bond.set_path_stalled(primary_pid, true).await;
                        let _ = bond.emit_ack().await;
                        expand_links_tx.send_replace(true);
                        break;
                    }
                    let probe_started = Instant::now();
                    match prober.probe_or_shutdown(&client, udp_stalled, &mut shutdown_rx).await {
                        ProbeOutcome::Shutdown => break,
                        ProbeOutcome::Pong => {
                            detector.on_pong();
                            if udp_stalled {
                                udp_stalled = false;
                                let _ = bond.set_path_stalled(primary_pid, false).await;
                                let _ = bond.emit_ack().await;
                                debug!(target: "oxssh_diag::d1", "Direct UDP recovered; routing traffic back off standby TCP QMUX.");
                            }
                            next_probe_at = tokio::time::Instant::now() + HEALTHY_PROBE_INTERVAL;
                        }
                        ProbeOutcome::Closed => {
                            if *shutdown_rx.borrow() { break; }
                            let _ = bond.set_path_stalled(primary_pid, true).await;
                            let _ = bond.emit_ack().await;
                            expand_links_tx.send_replace(true);
                            break;
                        }
                        ProbeOutcome::Timeout => {
                            if !udp_stalled && detector.on_timeout(probe_started, Instant::now()) {
                                udp_stalled = true;
                                let _ = bond.set_path_stalled(primary_pid, true).await;
                                let _ = bond.emit_ack().await;
                                expand_links_tx.send_replace(true);
                                debug!(target: "oxssh_diag::d1", "Direct UDP stalled for ~2s; failing over and scaling standby TCP QMUX links.");
                                next_probe_at = tokio::time::Instant::now() + RECOVERY_PROBE_INTERVAL;
                            } else if udp_stalled {
                                next_probe_at = tokio::time::Instant::now() + RECOVERY_PROBE_INTERVAL;
                            } else {
                                next_probe_at = tokio::time::Instant::now() + STALL_RETRY_DELAY;
                            }
                        }
                    }
                }
                res = pool_stats_rx.changed(), if pool_stats_open => {
                    match res {
                        Ok(()) => {
                            let up = pool.up_count().max(1);
                            if up != last_reported_up {
                                last_reported_up = up;
                                client.update_sibling_qmux_links(companion_pid, up).await;
                            }
                        }
                        Err(_) => {
                            pool_stats_open = false;
                            if !client.has_tcp_companion() { break; }
                        }
                    }
                }
            }
        }
    });
}

async fn dial_and_attach_ondemand_qmux(
    client: &OxQuicClient,
    bond: &MultipathBondHandle,
    tcp_addr: SocketAddr,
    params: &ConnectParams,
    group: (MultipathGroupId, [u8; 32], PathId),
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Option<ActiveOnDemandQmux> {
    let (group_id, group_secret, primary_pid) = group;
    let links = params.tcp_companion_links.max(1);
    let dial = dial_quic_over_mux_tls_only(
        tcp_addr,
        params.clone(),
        vec![ALPN_OXSSH_V1.to_vec()],
        links,
    );
    let dialed = tokio::select! {
        biased;
        _ = shutdown_rx.changed() => return None,
        r = dial => r,
    };
    let raw = dialed.ok()?;
    if *shutdown_rx.borrow() || client.connection().close_reason().is_some() {
        raw.conn.close(0u32.into(), b"primary closed");
        return None;
    }
    raw.expand_links_tx.send_replace(true);
    let pid = client.allocate_sibling_path_id();
    let sib_conn = raw.conn.clone();
    let stats_rx = raw.pool.stats_rx();
    let initial_up = raw.pool.up_count().max(1);
    let guard_any: Arc<dyn Any + Send + Sync> = raw.guard;
    client
        .attach_sibling_path_with_meta(
            raw.conn, Some(raw.endpoint), None, pid, group_id, group_secret,
            crate::oxssh_quic::TCP_COMPANION_ACTIVE_FAILOVER_ATTEMPT_IDX,
            Some(guard_any), true, Some(initial_up),
        )
        .await
        .ok()?;
    let _ = bond.set_path_stalled(primary_pid, true).await;
    let _ = bond.emit_ack().await;
    debug!(target: "oxssh_diag::d1", "Direct UDP stalled for ~2s; opened on-demand TCP QMUX failover ({tcp_addr}, target_links={links}).");
    Some(ActiveOnDemandQmux {
        conn: sib_conn,
        path_id: pid,
        pool: raw.pool,
        stats_rx,
        last_reported_up: initial_up,
    })
}

/// Zero-socket on-demand TCP `QMUX` failover monitor for default `TcpCompanionMode::Auto`.
///
/// Opens ZERO TCP connections while direct UDP is healthy. Only when direct UDP stalls for
/// `FAILOVER_STALL` (~2s) does it open TCP `QMUX` on demand and scale up parallel TCP links;
/// once direct UDP recovers, it routes traffic back to UDP and tears down the TCP `QMUX` links.
pub(super) fn spawn_auto_ondemand_tcp_failover(
    client: OxQuicClient,
    tcp_addr: SocketAddr,
    params: ConnectParams,
) {
    tokio::spawn(async move {
        let mut shutdown_rx = client.shutdown_rx();
        if *shutdown_rx.borrow() {
            return;
        }
        let group = tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() { return; }
                client.request_multipath_group().await
            }
            res = client.request_multipath_group() => res,
        };
        let Ok((group_id, group_secret, primary_pid)) = group else {
            return;
        };
        let Ok(Some(bond)) = client.multipath_bond().await else {
            return;
        };

        let mut detector = UdpStallDetector::default();
        let mut prober = UdpProbeSession::default();
        prober.warmup(&client, &mut shutdown_rx).await;
        if *shutdown_rx.borrow() { return; }
        let mut active: Option<ActiveOnDemandQmux> = None;
        let mut primary_stalled = false;
        let mut next_probe_at = tokio::time::Instant::now() + HEALTHY_PROBE_INTERVAL;

        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() { break; }
                }
                _ = tokio::time::sleep_until(next_probe_at) => {
                    if *shutdown_rx.borrow() || client.connection().close_reason().is_some() {
                        break;
                    }
                    if active.as_ref().is_some_and(|a| a.conn.close_reason().is_some()) {
                        active = None;
                    }
                    let probe_started = Instant::now();
                    let stalled = primary_stalled || active.is_some();
                    match prober.probe_or_shutdown(&client, stalled, &mut shutdown_rx).await {
                        ProbeOutcome::Shutdown | ProbeOutcome::Closed => break,
                        ProbeOutcome::Pong => {
                            detector.on_pong();
                            if primary_stalled || active.is_some() {
                                primary_stalled = false;
                                let _ = bond.set_path_stalled(primary_pid, false).await;
                                let _ = bond.emit_ack().await;
                            }
                            if let Some(a) = active.take() {
                                a.conn.close(0u32.into(), b"udp recovered");
                                debug!(target: "oxssh_diag::d1", "Direct UDP recovered; closed on-demand TCP QMUX failover links.");
                            }
                            next_probe_at = tokio::time::Instant::now() + HEALTHY_PROBE_INTERVAL;
                        }
                        ProbeOutcome::Timeout => {
                            if active.is_some() {
                                next_probe_at = tokio::time::Instant::now() + RECOVERY_PROBE_INTERVAL;
                                continue;
                            }
                            if !detector.on_timeout(probe_started, Instant::now()) {
                                next_probe_at = tokio::time::Instant::now() + STALL_RETRY_DELAY;
                                continue;
                            }
                            if *shutdown_rx.borrow() || client.connection().close_reason().is_some() {
                                break;
                            }
                            active = dial_and_attach_ondemand_qmux(
                                &client, &bond, tcp_addr, &params,
                                (group_id, group_secret, primary_pid), &mut shutdown_rx,
                            )
                            .await;
                            if active.is_some() { primary_stalled = true; }
                            next_probe_at = tokio::time::Instant::now() + RECOVERY_PROBE_INTERVAL;
                        }
                    }
                }
                res = async {
                    match active.as_mut() {
                        Some(a) => a.stats_rx.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match res {
                        Ok(()) => {
                            if active.as_ref().is_some_and(|a| a.conn.close_reason().is_some()) {
                                active = None;
                            } else if let Some(ref mut a) = active {
                                let up = a.pool.up_count().max(1);
                                if up != a.last_reported_up {
                                    a.last_reported_up = up;
                                    client.update_sibling_qmux_links(a.path_id, up).await;
                                }
                            }
                        }
                        Err(_) => {
                            if let Some(a) = active.take() {
                                a.conn.close(0u32.into(), b"qmux pool closed");
                            }
                        }
                    }
                }
            }
        }
    });
}
