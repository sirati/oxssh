//! Deterministic ~2s (`FAILOVER_STALL`) UDP stall tracker for symmetric and asymmetric blackholes.
//!
//! Zero locks, `#![forbid(unsafe_code)]`.

use super::*;
use std::future::Future;

/// Minimum consecutive unanswered UDP probes required before `FAILOVER_STALL` trips failover
/// (prevents a single random dropped probe on a high-RTT link from causing a false positive).
const MIN_STALL_TIMEOUTS: u32 = 2;

/// Maximum consecutive unanswered UDP probes before declaring a stall even on low-RTT links.
const MAX_STALL_TIMEOUTS: u32 = 3;

pub(super) const HEALTHY_PROBE_INTERVAL: Duration = Duration::from_millis(500);
pub(super) const STALL_RETRY_DELAY: Duration = Duration::from_millis(50);
pub(super) const RECOVERY_PROBE_INTERVAL: Duration = Duration::from_millis(50);
const MIN_PROBE_TIMEOUT_MS: u64 = 700;
const MAX_PROBE_TIMEOUT_MS: u64 = 1_000;
const STALLED_PROBE_TIMEOUT: Duration = Duration::from_millis(300);
const WARMUP_PROBE_TIMEOUT: Duration = Duration::from_millis(250);

/// Tracks consecutive unanswered UDP probes and trips once sustained loss reaches `FAILOVER_STALL`.
#[derive(Debug, Default)]
pub(super) struct UdpStallDetector {
    stall_started: Option<Instant>,
    consecutive_timeouts: u32,
}

impl UdpStallDetector {
    pub(super) fn on_pong(&mut self) {
        self.stall_started = None;
        self.consecutive_timeouts = 0;
    }

    pub(super) fn on_timeout(&mut self, probe_started: Instant, now: Instant) -> bool {
        let since = *self.stall_started.get_or_insert(probe_started);
        self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
        let elapsed = now.saturating_duration_since(since);
        (elapsed >= FAILOVER_STALL && self.consecutive_timeouts >= MIN_STALL_TIMEOUTS)
            || self.consecutive_timeouts >= MAX_STALL_TIMEOUTS
    }
}

pub(super) fn probe_timeout_for(client: &OxQuicClient) -> Duration {
    let srtt_ms = client.flaky_metrics().borrow().srtt_ms;
    let ms = ((srtt_ms * 4.0) as u64).clamp(MIN_PROBE_TIMEOUT_MS, MAX_PROBE_TIMEOUT_MS);
    Duration::from_millis(ms)
}

pub(super) enum ProbeOutcome {
    Shutdown,
    Pong,
    Closed,
    Timeout,
}

/// Probes direct UDP liveness via unreliable QUIC datagram echoes so a UDP blackhole never piles
/// overlapping reliable `OxMessage::Ping` frames onto `ctrl_send` (preventing QUIC PTO head-of-line
/// backoff on recovery). Falls back cleanly to at most ONE in-flight `client.ping()` against
/// older peers that do not echo datagram pings.
#[derive(Default)]
pub(super) struct UdpProbeSession {
    dgram_confirmed: bool,
    legacy_ctrl_only: bool,
    in_flight_ctrl_ping: Option<Pin<Box<dyn Future<Output = Result<Duration>> + Send>>>,
}

impl UdpProbeSession {
    /// Non-fatal startup check confirming datagram ping echo while the link is freshly healthy.
    pub(super) async fn warmup(
        &mut self,
        client: &OxQuicClient,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) {
        if client.connection().max_datagram_size().is_none() {
            self.legacy_ctrl_only = true;
            return;
        }
        let fut = client.ping_datagram();
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {}
            res = tokio::time::timeout(WARMUP_PROBE_TIMEOUT, fut) => {
                match res {
                    Ok(Ok(_)) => self.dgram_confirmed = true,
                    Ok(Err(OxError::Unsupported(_))) => self.legacy_ctrl_only = true,
                    _ => {}
                }
            }
        }
    }

    pub(super) async fn probe_or_shutdown(
        &mut self,
        client: &OxQuicClient,
        stalled: bool,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> ProbeOutcome {
        let base_timeout = probe_timeout_for(client);
        let timeout = if stalled && !self.legacy_ctrl_only {
            base_timeout.min(STALLED_PROBE_TIMEOUT)
        } else {
            base_timeout
        };
        if !self.legacy_ctrl_only && client.connection().max_datagram_size().is_some() {
            let dgram_fut = client.ping_datagram();
            tokio::pin!(dgram_fut);
            let sleep = tokio::time::sleep(timeout);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            return ProbeOutcome::Shutdown;
                        }
                    }
                    res = &mut dgram_fut => {
                        match res {
                            Ok(_) => {
                                self.dgram_confirmed = true;
                                self.in_flight_ctrl_ping = None;
                                return ProbeOutcome::Pong;
                            }
                            Err(OxError::Unsupported(_)) => {
                                self.legacy_ctrl_only = true;
                                break;
                            }
                            Err(_) => return ProbeOutcome::Closed,
                        }
                    }
                    res = async {
                        match self.in_flight_ctrl_ping.as_mut() {
                            Some(fut) => fut.await,
                            None => std::future::pending().await,
                        }
                    } => {
                        self.in_flight_ctrl_ping = None;
                        return match res {
                            Ok(_) => {
                                if !self.dgram_confirmed {
                                    self.legacy_ctrl_only = true;
                                }
                                ProbeOutcome::Pong
                            }
                            Err(_) => ProbeOutcome::Closed,
                        };
                    }
                    _ = &mut sleep => {
                        if !self.dgram_confirmed && !stalled && self.in_flight_ctrl_ping.is_none() {
                            let c = client.clone();
                            self.in_flight_ctrl_ping = Some(Box::pin(async move { c.ping().await }));
                        }
                        return ProbeOutcome::Timeout;
                    }
                }
            }
        }

        // Legacy server or QUIC datagrams unavailable: keep AT MOST ONE in-flight reliable ping!
        if self.in_flight_ctrl_ping.is_none() {
            let c = client.clone();
            self.in_flight_ctrl_ping = Some(Box::pin(async move { c.ping().await }));
        }
        let sleep = tokio::time::sleep(timeout);
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        return ProbeOutcome::Shutdown;
                    }
                }
                res = self.in_flight_ctrl_ping.as_mut().expect("in_flight_ctrl_ping armed") => {
                    self.in_flight_ctrl_ping = None;
                    return if res.is_ok() { ProbeOutcome::Pong } else { ProbeOutcome::Closed };
                }
                _ = &mut sleep => return ProbeOutcome::Timeout,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_stall_detector_trips_at_failover_stall_and_resets_on_pong() {
        let mut d = UdpStallDetector::default();
        let t0 = Instant::now();
        assert!(!d.on_timeout(t0, t0 + Duration::from_millis(700)));
        assert!(!d.on_timeout(
            t0 + Duration::from_millis(750),
            t0 + Duration::from_millis(1450)
        ));
        d.on_pong();
        let t1 = t0 + Duration::from_secs(5);
        assert!(!d.on_timeout(t1, t1 + Duration::from_millis(1000)));
        assert!(d.on_timeout(
            t1 + Duration::from_millis(1050),
            t1 + Duration::from_millis(2050)
        ));
    }
}
