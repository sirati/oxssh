use super::*;

/// Sustained UDP path stall duration (~2s) before tripping failover (symmetric OR asymmetric).
pub(super) const FAILOVER_STALL: Duration = Duration::from_secs(2);

/// Hard wall-clock ceiling for consecutive timed-out UDP health probes without any `Pong`,
/// even while inbound `udp_rx.datagrams` keeps increasing (asymmetric / receive-only blackhole).
pub(super) const UDP_ASYMMETRIC_STALL_CEILING: Duration = FAILOVER_STALL;

/// Minimum consecutive timed-out probes required before `FAILOVER_STALL` trips failover
/// (prevents a single random dropped probe on a high-RTT link from causing a false positive).
pub(super) const UDP_STALL_MIN_TIMEOUTS: u32 = 2;

/// Maximum consecutive timed-out UDP health probes without any `Pong` before tripping stall
/// detection even when inbound UDP datagrams keep arriving.
pub(super) const UDP_ASYMMETRIC_STALL_MAX_TIMEOUTS: u32 = 3;

const UDP_STALL_PROBE_INTERVAL: Duration = Duration::from_millis(500);
const UDP_STALL_PROBE_MIN_TIMEOUT: Duration = Duration::from_millis(700);
const UDP_STALL_PROBE_MAX_TIMEOUT: Duration = Duration::from_millis(1000);
const UDP_STALL_RETRY_DELAY: Duration = Duration::from_millis(50);

/// Return `true` only when TCP `QMUX` failover is permitted by both `--transport` and
/// `TcpCompanion`. Strict `--transport quic` (`TransportMode::Quic`) NEVER fails over to TCP.
pub(super) fn should_failover_to_tcp_qmux(
    transport_mode: TransportMode,
    tcp_companion: TcpCompanionMode,
) -> bool {
    transport_mode == TransportMode::Auto && tcp_companion != TcpCompanionMode::No
}

/// Return `true` when background UDP path stall detection should run for an active session.
/// Enabled for both `TransportMode::Auto` (triggers TCP `QMUX` failover when allowed) and
/// `TransportMode::Quic` (triggers prompt UDP QUIC reconnect on blackholes).
#[allow(
    dead_code,
    reason = "wiring hook exposed for drive_ox_session_once.rs"
)]
pub(super) fn should_watch_udp_stall(
    client: &OxQuicClient,
    persist_session: bool,
    transport_mode: TransportMode,
) -> bool {
    !client.is_tcp_qmux() && persist_session && transport_mode != TransportMode::QuicOverUdpMux
}

/// Deterministic tracker for both symmetric and asymmetric (receive-only) UDP path stalls.
#[derive(Debug, Default)]
pub(super) struct UdpStallTracker {
    consecutive_misses: u32,
    consecutive_timeouts: u32,
    unanswered_ping_since: Option<Instant>,
}

impl UdpStallTracker {
    pub(super) fn on_pong(&mut self) {
        self.consecutive_misses = 0;
        self.consecutive_timeouts = 0;
        self.unanswered_ping_since = None;
    }

    /// Record a timed-out `Ping` probe that started at `probe_started` and timed out at `now`.
    /// Returns `true` when the UDP path must be declared stalled.
    pub(super) fn on_timeout(&mut self, probe_started: Instant, now: Instant, rx_progressed: bool) -> bool {
        let since = *self.unanswered_ping_since.get_or_insert(probe_started);
        self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
        let unanswered_elapsed = now.saturating_duration_since(since);
        let ceiling_hit = (unanswered_elapsed >= UDP_ASYMMETRIC_STALL_CEILING
            && self.consecutive_timeouts >= UDP_STALL_MIN_TIMEOUTS)
            || self.consecutive_timeouts >= UDP_ASYMMETRIC_STALL_MAX_TIMEOUTS;

        if rx_progressed {
            self.consecutive_misses = 0;
            return ceiling_hit;
        }
        self.consecutive_misses = self.consecutive_misses.saturating_add(1);
        self.consecutive_misses >= UDP_HEALTH_STALL_CONSECUTIVE_MISSES || ceiling_hit
    }
}

pub(super) fn spawn_udp_stall_watcher(
    client: OxQuicClient,
    mut stop_rx: watch::Receiver<bool>,
) -> watch::Receiver<bool> {
    let (stalled_tx, stalled_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut shutdown_rx = client.shutdown_rx();
        let healthy_interval = UDP_HEALTH_PROBE_INTERVAL.min(UDP_STALL_PROBE_INTERVAL);
        let min_timeout = UDP_HEALTH_STALL_MIN_TIMEOUT.min(UDP_STALL_PROBE_MIN_TIMEOUT);
        let max_timeout = UDP_HEALTH_STALL_MAX_TIMEOUT.min(UDP_STALL_PROBE_MAX_TIMEOUT);
        let mut tracker = UdpStallTracker::default();
        let mut next_delay = healthy_interval;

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
                _ = tokio::time::sleep(next_delay) => {
                    if client.connection().close_reason().is_some() {
                        stalled_tx.send_replace(true);
                        break;
                    }
                    let rx_before = client.connection().stats().udp_rx.datagrams;
                    let srtt_ms = client.flaky_metrics().borrow().srtt_ms;
                    let adaptive_ms = ((srtt_ms * 4.0) as u64).clamp(
                        min_timeout.as_millis() as u64,
                        max_timeout.as_millis() as u64,
                    );
                    let probe_timeout = Duration::from_millis(adaptive_ms);
                    let probe_started = Instant::now();
                    match tokio::time::timeout(probe_timeout, client.ping()).await {
                        Ok(Ok(_)) => {
                            tracker.on_pong();
                            next_delay = healthy_interval;
                        }
                        Ok(Err(_)) => {
                            stalled_tx.send_replace(true);
                            break;
                        }
                        Err(_) => {
                            let rx_after = client.connection().stats().udp_rx.datagrams;
                            let rx_progressed = rx_after > rx_before;
                            let now = Instant::now();
                            let stalled = tracker.on_timeout(probe_started, now, rx_progressed);
                            debug!(
                                rx_progressed,
                                rx_delta = rx_after.saturating_sub(rx_before),
                                consecutive_misses = tracker.consecutive_misses,
                                consecutive_timeouts = tracker.consecutive_timeouts,
                                timeout_ms = adaptive_ms,
                                stalled,
                                "UDP health probe timed out"
                            );
                            if stalled {
                                stalled_tx.send_replace(true);
                                break;
                            }
                            next_delay = UDP_STALL_RETRY_DELAY;
                        }
                    }
                }
            }
        }
    });
    stalled_rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transient_congestion_with_rx_progress_and_pong_does_not_trip() {
        let mut t = UdpStallTracker::default();
        let t0 = Instant::now();
        assert!(!t.on_timeout(t0, t0 + Duration::from_millis(700), true));
        assert!(!t.on_timeout(
            t0 + Duration::from_millis(750),
            t0 + Duration::from_millis(1450),
            true,
        ));
        t.on_pong();
        // Reset cleanly: two more brief misses under 2s later still do not trip.
        let t1 = t0 + Duration::from_secs(5);
        assert!(!t.on_timeout(t1, t1 + Duration::from_millis(700), true));
        assert!(!t.on_timeout(
            t1 + Duration::from_millis(750),
            t1 + Duration::from_millis(1450),
            true,
        ));
    }

    #[test]
    fn asymmetric_receive_only_blackhole_trips_at_failover_stall_ceiling() {
        let mut t = UdpStallTracker::default();
        let t0 = Instant::now();
        assert!(!t.on_timeout(t0, t0 + Duration::from_millis(1000), true));
        // Second timeout reaches the 2s FAILOVER_STALL ceiling even with active RX.
        assert!(t.on_timeout(
            t0 + Duration::from_millis(1050),
            t0 + Duration::from_millis(2050),
            true,
        ));
    }

    #[test]
    fn asymmetric_receive_only_blackhole_trips_at_max_timeouts_on_lan() {
        let mut t = UdpStallTracker::default();
        let t0 = Instant::now();
        assert!(!t.on_timeout(t0, t0 + Duration::from_millis(700), true));
        assert!(!t.on_timeout(
            t0 + Duration::from_millis(750),
            t0 + Duration::from_millis(1450),
            true,
        ));
        assert!(t.on_timeout(
            t0 + Duration::from_millis(1500),
            t0 + Duration::from_millis(2200),
            true,
        ));
    }

    #[test]
    fn symmetric_blackhole_trips_after_failover_stall() {
        let mut t = UdpStallTracker::default();
        let t0 = Instant::now();
        assert!(!t.on_timeout(t0, t0 + Duration::from_millis(700), false));
        assert!(!t.on_timeout(
            t0 + Duration::from_millis(750),
            t0 + Duration::from_millis(1450),
            false,
        ));
        assert!(t.on_timeout(
            t0 + Duration::from_millis(1500),
            t0 + Duration::from_millis(2200),
            false,
        ));
    }

    #[test]
    fn failover_gate_honors_quic_only_and_tcp_companion_no() {
        assert!(should_failover_to_tcp_qmux(TransportMode::Auto, TcpCompanionMode::Auto));
        assert!(should_failover_to_tcp_qmux(TransportMode::Auto, TcpCompanionMode::Yes));
        assert!(!should_failover_to_tcp_qmux(TransportMode::Auto, TcpCompanionMode::No));
        assert!(!should_failover_to_tcp_qmux(TransportMode::Quic, TcpCompanionMode::Auto));
        assert!(!should_failover_to_tcp_qmux(TransportMode::Quic, TcpCompanionMode::Yes));
        assert!(!should_failover_to_tcp_qmux(TransportMode::Quic, TcpCompanionMode::No));
        assert!(!should_failover_to_tcp_qmux(
            TransportMode::QuicOverUdpMux,
            TcpCompanionMode::Auto
        ));
    }
}
