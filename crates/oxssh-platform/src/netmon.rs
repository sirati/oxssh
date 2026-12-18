//! Lightweight cross-platform local network interface / route change monitor.
//!
//! Spawns a Tokio background task that periodically computes a deterministic
//! BLAKE3 fingerprint of:
//! - Outbound UDP route probes (IPv4 & IPv6, zero wire packets sent),
//! - Active non-loopback interface addresses (`getifaddrs` on Unix),
//! - Stable routing table entries (`/proc/net/route` & `/proc/net/ipv6_route`
//!   on Linux, skipping volatile `RefCnt`/`Use` counters).
//!
//! Whenever the fingerprint changes, the watcher bumps a `watch::Receiver<u64>`
//! generation counter so the OxSSH client can immediately trigger QUIC
//! connection migration.
//!
//! Zero locks are used anywhere in this module.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime};

use tokio::sync::watch;

/// Default polling interval for the network change watcher.
pub const DEFAULT_NETMON_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Default wall-clock vs monotonic drift threshold indicating OS suspend/hibernate wake.
pub const DEFAULT_WAKE_JUMP_THRESHOLD: Duration = Duration::from_secs(5);

/// Local network or host power-state transition detected by [`crate::netmon`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkChangeEvent {
    /// Initial baseline state before any change has been observed.
    Initial,
    /// Local network interface, IP address, or routing table changed.
    InterfaceChanged { generation: u64 },
    /// Host resumed from sleep/hibernate (wall clock jumped ahead of monotonic clock).
    WakeFromSleep {
        generation: u64,
        sleep_duration: Duration,
    },
}

impl NetworkChangeEvent {
    /// Monotonically increasing change generation (`0` for [`Self::Initial`]).
    pub fn generation(self) -> u64 {
        match self {
            Self::Initial => 0,
            Self::InterfaceChanged { generation } | Self::WakeFromSleep { generation, .. } => {
                generation
            }
        }
    }
}

/// Cross-platform OS suspend/wake detector comparing monotonic `Instant` against
/// wall-clock `SystemTime`.
///
/// On Linux and macOS, monotonic clocks pause during system sleep/hibernate while
/// wall-clock time keeps advancing. When `wall_delta - mono_delta >= threshold`,
/// the host has resumed from sleep. Normal CPU load delays advance both clocks
/// equally (`drift == 0`), and backward NTP steps are ignored.
#[derive(Debug, Clone)]
pub struct ClockJumpDetector {
    last_mono: Instant,
    last_wall: SystemTime,
    threshold: Duration,
}

impl ClockJumpDetector {
    /// Create a new detector firing when wall-clock time jumps ahead of monotonic
    /// time by at least `threshold`.
    pub fn new(threshold: Duration) -> Self {
        Self::with_baseline(Instant::now(), SystemTime::now(), threshold)
    }

    /// Create a detector anchored at explicit `(mono, wall)` timestamps (useful in tests).
    pub fn with_baseline(mono: Instant, wall: SystemTime, threshold: Duration) -> Self {
        Self {
            last_mono: mono,
            last_wall: wall,
            threshold,
        }
    }

    /// Sample current system clocks and return `Some(drift)` if a suspend/wake jump occurred.
    pub fn check(&mut self) -> Option<Duration> {
        self.check_at(Instant::now(), SystemTime::now())
    }

    /// Evaluate explicit `(now_mono, now_wall)` timestamps and advance the baseline.
    pub fn check_at(&mut self, now_mono: Instant, now_wall: SystemTime) -> Option<Duration> {
        let mono_delta = now_mono.saturating_duration_since(self.last_mono);
        let jump = match now_wall.duration_since(self.last_wall) {
            Ok(wall_delta) => {
                let drift = wall_delta.saturating_sub(mono_delta);
                if drift >= self.threshold {
                    Some(drift)
                } else {
                    None
                }
            }
            // Backward wall-clock adjustment (NTP step) is not a wake-from-sleep event.
            Err(_) => None,
        };
        self.last_mono = now_mono;
        self.last_wall = now_wall;
        jump
    }
}

/// Spawn the lightweight background network & wake event watcher with default
/// intervals ([`DEFAULT_NETMON_POLL_INTERVAL`] and [`DEFAULT_WAKE_JUMP_THRESHOLD`]).
pub fn spawn_network_event_watcher() -> watch::Receiver<NetworkChangeEvent> {
    spawn_network_event_watcher_with_config(
        DEFAULT_NETMON_POLL_INTERVAL,
        DEFAULT_WAKE_JUMP_THRESHOLD,
    )
}

/// Spawn the background network & wake event watcher with custom polling interval
/// and clock-jump wake threshold.
pub fn spawn_network_event_watcher_with_config(
    poll_interval: Duration,
    wake_threshold: Duration,
) -> watch::Receiver<NetworkChangeEvent> {
    let (tx, rx) = watch::channel(NetworkChangeEvent::Initial);
    let interval_dur = poll_interval.max(Duration::from_millis(100));

    tokio::spawn(async move {
        let mut last_fp = tokio::task::spawn_blocking(current_network_fingerprint)
            .await
            .unwrap_or([0u8; 32]);
        let mut generation: u64 = 0;
        let mut wake_detector = ClockJumpDetector::new(wake_threshold);

        let mut ticker = tokio::time::interval(interval_dur);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate initial tick so we wait one full interval.
        ticker.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = tx.closed() => {
                    tracing::debug!("network event watcher stopping (no receivers)");
                    break;
                }
                _ = ticker.tick() => {
                    let wake_jump = wake_detector.check();
                    let next_fp = match tokio::task::spawn_blocking(current_network_fingerprint).await {
                        Ok(fp) => fp,
                        Err(_) => last_fp,
                    };
                    if let Some(sleep_duration) = wake_jump {
                        last_fp = next_fp;
                        generation = generation.saturating_add(1);
                        tracing::info!(
                            generation,
                            sleep_secs = sleep_duration.as_secs(),
                            "host wake-from-sleep detected via clock jump"
                        );
                        if tx
                            .send(NetworkChangeEvent::WakeFromSleep {
                                generation,
                                sleep_duration,
                            })
                            .is_err()
                        {
                            break;
                        }
                    } else if next_fp != last_fp {
                        last_fp = next_fp;
                        generation = generation.saturating_add(1);
                        tracing::info!(
                            generation,
                            "local network interface/route fingerprint changed"
                        );
                        if tx
                            .send(NetworkChangeEvent::InterfaceChanged { generation })
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
        }
    });

    rx
}

/// Spawn the lightweight background network change watcher with the default
/// polling interval ([`DEFAULT_NETMON_POLL_INTERVAL`]).
///
/// The background task exits cleanly as soon as all clones of the returned
/// [`watch::Receiver<u64>`] are dropped.
pub fn spawn_network_change_watcher() -> watch::Receiver<u64> {
    spawn_network_change_watcher_with_interval(DEFAULT_NETMON_POLL_INTERVAL)
}

/// Spawn the background network change watcher with a custom polling interval.
pub fn spawn_network_change_watcher_with_interval(poll_interval: Duration) -> watch::Receiver<u64> {
    let mut ev_rx =
        spawn_network_event_watcher_with_config(poll_interval, DEFAULT_WAKE_JUMP_THRESHOLD);
    let (tx, rx) = watch::channel(0u64);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = tx.closed() => break,
                changed = ev_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let gen_val = ev_rx.borrow().generation();
                    if tx.send(gen_val).is_err() {
                        break;
                    }
                }
            }
        }
    });
    rx
}

/// Compute a deterministic 256-bit BLAKE3 fingerprint of the host's active
/// local network interfaces and default routes.
pub fn current_network_fingerprint() -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();

    // 1. Cross-platform UDP route probes (no packets leave the host; `connect`
    //    only queries the kernel routing table for the preferred source IP).
    for (bind_addr, remote_addr) in [
        ("0.0.0.0:0", "1.1.1.1:80"),
        ("0.0.0.0:0", "8.8.8.8:80"),
        ("0.0.0.0:0", "10.255.255.255:80"),
        ("[::]:0", "[2606:4700:4700::1111]:80"),
        ("[::]:0", "[fc00::1]:80"),
    ] {
        hasher.update(b"probe:");
        hasher.update(remote_addr.as_bytes());
        if let Some(ip) = probe_udp_local_ip(bind_addr, remote_addr) {
            hash_ip(&mut hasher, ip);
        } else {
            hasher.update(b":none");
        }
    }

    // 2. Unix active interface address inventory (`getifaddrs`).
    #[cfg(unix)]
    unix_ifaddrs::hash_interface_addresses(&mut hasher);

    // 3. Linux kernel IPv4/IPv6 routing table stable columns.
    #[cfg(target_os = "linux")]
    linux_routes::hash_proc_routes(&mut hasher);

    *hasher.finalize().as_bytes()
}

/// Query the kernel routing table for the preferred local source IP used to reach `remote`
/// via a non-transmitting UDP `connect()`. Zero packets leave the host.
pub fn probe_route_local_ip(remote: SocketAddr) -> Option<IpAddr> {
    let bind_addr = if remote.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    sock.connect(remote).ok()?;
    Some(sock.local_addr().ok()?.ip())
}

fn probe_udp_local_ip(bind_addr: &str, remote_addr: &str) -> Option<IpAddr> {
    let sock = UdpSocket::bind(bind_addr).ok()?;
    sock.connect(remote_addr).ok()?;
    Some(sock.local_addr().ok()?.ip())
}

fn hash_ip(hasher: &mut blake3::Hasher, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            hasher.update(&[4]);
            hasher.update(&v4.octets());
        }
        IpAddr::V6(v6) => {
            hasher.update(&[6]);
            hasher.update(&v6.octets());
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_routes;

#[cfg(unix)]
mod unix_ifaddrs;

#[cfg(test)]
mod tests;
