use super::*;

pub(super) fn spawn_udp_stall_watcher(
    client: OxQuicClient,
    mut stop_rx: watch::Receiver<bool>,
) -> watch::Receiver<bool> {
    let (stalled_tx, stalled_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut shutdown_rx = client.shutdown_rx();
        let mut ticker = tokio::time::interval(UDP_HEALTH_PROBE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip immediate initial tick so freshly connected sessions settle first.
        ticker.tick().await;
        let mut consecutive_misses: u32 = 0;

        loop {
            tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if client.connection().close_reason().is_some() {
                        stalled_tx.send_replace(true);
                        break;
                    }
                    let rx_before = client.connection().stats().udp_rx.datagrams;
                    let srtt_ms = client.flaky_metrics().borrow().srtt_ms;
                    let adaptive_ms = ((srtt_ms * 6.0) as u64)
                        .clamp(
                            UDP_HEALTH_STALL_MIN_TIMEOUT.as_millis() as u64,
                            UDP_HEALTH_STALL_MAX_TIMEOUT.as_millis() as u64,
                        );
                    let probe_timeout = Duration::from_millis(adaptive_ms);
                    match tokio::time::timeout(probe_timeout, client.ping()).await {
                        Ok(Ok(_)) => {
                            consecutive_misses = 0;
                        }
                        Ok(Err(_)) => {
                            stalled_tx.send_replace(true);
                            break;
                        }
                        Err(_) => {
                            // If UDP datagrams/ACKs are actively arriving (e.g. a saturated
                            // high-RTT bulk upload where the control Ping simply queued),
                            // the path is NOT blackholed — reset and avoid failover.
                            let rx_after = client.connection().stats().udp_rx.datagrams;
                            if rx_after > rx_before {
                                consecutive_misses = 0;
                                debug!(
                                    rx_delta = rx_after - rx_before,
                                    timeout_ms = adaptive_ms,
                                    "UDP control ping timed out while UDP RX is actively progressing; skipping failover"
                                );
                                continue;
                            }
                            consecutive_misses = consecutive_misses.saturating_add(1);
                            debug!(
                                consecutive_misses,
                                threshold = UDP_HEALTH_STALL_CONSECUTIVE_MISSES,
                                timeout_ms = adaptive_ms,
                                "UDP health probe missed with no UDP RX progress"
                            );
                            if consecutive_misses >= UDP_HEALTH_STALL_CONSECUTIVE_MISSES {
                                stalled_tx.send_replace(true);
                                break;
                            }
                        }
                    }
                }
            }
        }
    });
    stalled_rx
}
