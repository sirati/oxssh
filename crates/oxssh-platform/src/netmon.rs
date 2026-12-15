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
use std::time::Duration;

use tokio::sync::watch;

/// Default polling interval for the network change watcher.
pub const DEFAULT_NETMON_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Spawn the lightweight background network change watcher with the default
/// polling interval ([`DEFAULT_NETMON_POLL_INTERVAL`]).
///
/// The background task exits cleanly as soon as all clones of the returned
/// [`watch::Receiver<u64>`] are dropped.
pub fn spawn_network_change_watcher() -> watch::Receiver<u64> {
    spawn_network_change_watcher_with_interval(DEFAULT_NETMON_POLL_INTERVAL)
}

/// Spawn the background network change watcher with a custom polling interval.
pub fn spawn_network_change_watcher_with_interval(
    poll_interval: Duration,
) -> watch::Receiver<u64> {
    let (tx, rx) = watch::channel(0u64);
    let interval_dur = poll_interval.max(Duration::from_millis(100));

    tokio::spawn(async move {
        let mut last_fp = tokio::task::spawn_blocking(current_network_fingerprint)
            .await
            .unwrap_or([0u8; 32]);
        let mut generation: u64 = 0;

        let mut ticker = tokio::time::interval(interval_dur);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume the immediate initial tick so we wait one full interval.
        ticker.tick().await;

        loop {
            tokio::select! {
                biased;
                _ = tx.closed() => {
                    tracing::debug!("network change watcher stopping (no receivers)");
                    break;
                }
                _ = ticker.tick() => {
                    let next_fp = match tokio::task::spawn_blocking(current_network_fingerprint).await {
                        Ok(fp) => fp,
                        Err(_) => continue,
                    };
                    if next_fp != last_fp {
                        last_fp = next_fp;
                        generation = generation.saturating_add(1);
                        tracing::info!(
                            generation,
                            "local network interface/route fingerprint changed"
                        );
                        if tx.send(generation).is_err() {
                            break;
                        }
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
mod linux_routes {
    pub(super) fn hash_proc_routes(hasher: &mut blake3::Hasher) {
        if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
            hash_ipv4_route_table(hasher, &content);
        }
        if let Ok(content) = std::fs::read_to_string("/proc/net/ipv6_route") {
            hash_ipv6_route_table(hasher, &content);
        }
    }

    pub(super) fn hash_ipv4_route_table(hasher: &mut blake3::Hasher, content: &str) {
        hasher.update(b"linux-route4:");
        // Columns: 0:Iface 1:Dest 2:Gateway 3:Flags 4:RefCnt 5:Use 6:Metric 7:Mask ...
        // Skip volatile columns 4 (RefCnt) and 5 (Use).
        let mut lines: Vec<String> = content
            .lines()
            .skip(1)
            .filter_map(|line| {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 8 {
                    Some(format!(
                        "{}:{}:{}:{}:{}:{}",
                        cols[0], cols[1], cols[2], cols[3], cols[6], cols[7]
                    ))
                } else {
                    None
                }
            })
            .collect();
        lines.sort();
        for entry in lines {
            hasher.update(entry.as_bytes());
            hasher.update(b"\n");
        }
    }

    pub(super) fn hash_ipv6_route_table(hasher: &mut blake3::Hasher, content: &str) {
        hasher.update(b"linux-route6:");
        // Columns: 0:dest 1:dest_pfx 2:src 3:src_pfx 4:next_hop 5:metric 6:refcnt 7:use 8:flags 9:iface
        // Skip volatile columns 6 (refcnt) and 7 (use).
        let mut lines: Vec<String> = content
            .lines()
            .filter_map(|line| {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() >= 10 {
                    Some(format!(
                        "{}:{}:{}:{}:{}:{}",
                        cols[9], cols[0], cols[1], cols[4], cols[5], cols[8]
                    ))
                } else {
                    None
                }
            })
            .collect();
        lines.sort();
        for entry in lines {
            hasher.update(entry.as_bytes());
            hasher.update(b"\n");
        }
    }
}

#[cfg(unix)]
mod unix_ifaddrs {
    use std::ffi::CStr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr;

    struct IfAddrsGuard(*mut libc::ifaddrs);

    impl Drop for IfAddrsGuard {
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `libc::getifaddrs` and is freed exactly once.
                unsafe {
                    libc::freeifaddrs(self.0);
                }
            }
        }
    }

    /// Returns `true` for volatile virtual, P2P, or link-management interfaces
    /// (such as macOS AirDrop `awdl0`, `llw0`, `ap1`, `anpi*`, `bridge*`) whose
    /// background state changes must NOT trigger QUIC socket migration.
    pub(super) fn is_volatile_interface_name(name: &str) -> bool {
        const IGNORED_PREFIXES: &[&str] = &[
            "awdl", "llw", "ap", "anpi", "bridge", "gif", "stf", "nan", "pktap", "XHC", "veth",
            "docker", "br-", "virbr",
        ];
        IGNORED_PREFIXES.iter().any(|p| name.starts_with(p))
    }

    /// Returns `true` for link-local IPv6 (`fe80::/10`) or IPv4 APIPA (`169.254.0.0/16`).
    pub(super) fn is_volatile_link_local(ip: IpAddr) -> bool {
        match ip {
            IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) == 0xfe80,
            IpAddr::V4(v4) => v4.is_link_local(),
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn hash_interface_addresses(hasher: &mut blake3::Hasher) {
        let mut head: *mut libc::ifaddrs = ptr::null_mut();
        // SAFETY: `getifaddrs` writes a newly allocated linked list pointer into `head`.
        if unsafe { libc::getifaddrs(&mut head) } != 0 || head.is_null() {
            return;
        }
        let _guard = IfAddrsGuard(head);

        let stable_flag_mask = (libc::IFF_UP | libc::IFF_RUNNING) as u32;
        let mut entries: Vec<(String, u32, IpAddr)> = Vec::new();
        let mut cursor = head;
        while !cursor.is_null() {
            // SAFETY: `cursor` walks a valid linked list returned by `getifaddrs`.
            let ifa = unsafe { &*cursor };
            cursor = ifa.ifa_next;

            let flags = ifa.ifa_flags;
            let is_up = (flags & (libc::IFF_UP as u32)) != 0;
            let is_loopback = (flags & (libc::IFF_LOOPBACK as u32)) != 0;
            if !is_up || is_loopback || ifa.ifa_addr.is_null() || ifa.ifa_name.is_null() {
                continue;
            }

            // SAFETY: `ifa_addr` was checked non-null; reading `sa_family` is valid for any sockaddr.
            let family = i32::from(unsafe { (*ifa.ifa_addr).sa_family });
            let ip = match family {
                libc::AF_INET => {
                    // SAFETY: `sa_family == AF_INET` guarantees `ifa_addr` points to a `sockaddr_in`.
                    let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
                }
                libc::AF_INET6 => {
                    // SAFETY: `sa_family == AF_INET6` guarantees `ifa_addr` points to a `sockaddr_in6`.
                    let sin6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                    IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr))
                }
                _ => continue,
            };

            if is_volatile_link_local(ip) {
                continue;
            }

            // SAFETY: `ifa_name` was checked non-null and is NUL-terminated by `getifaddrs`.
            let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy()
                .into_owned();
            if is_volatile_interface_name(&name) {
                continue;
            }
            entries.push((name, flags & stable_flag_mask, ip));
        }

        entries.sort_by(|a, b| {
            a.0.cmp(&b.0)
                .then_with(|| a.1.cmp(&b.1))
                .then_with(|| a.2.cmp(&b.2))
        });

        hasher.update(b"unix-ifaddrs:");
        for (name, flags, ip) in entries {
            hasher.update(name.as_bytes());
            hasher.update(&flags.to_be_bytes());
            super::hash_ip(hasher, ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_fingerprint_is_deterministic() {
        let fp1 = current_network_fingerprint();
        let fp2 = current_network_fingerprint();
        assert_eq!(fp1, fp2);
        assert_ne!(fp1, [0u8; 32]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_route_parser_ignores_volatile_refcnt_and_use() {
        let sample_a = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0100A8C0\t0003\t0\t12\t100\t00000000\t0\t0\t0
";
        let sample_b = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0100A8C0\t0003\t4\t999\t100\t00000000\t0\t0\t0
";
        let sample_changed_gw = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlan0\t00000000\t0200A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
";

        let mut ha = blake3::Hasher::new();
        linux_routes::hash_ipv4_route_table(&mut ha, sample_a);

        let mut hb = blake3::Hasher::new();
        linux_routes::hash_ipv4_route_table(&mut hb, sample_b);

        let mut hc = blake3::Hasher::new();
        linux_routes::hash_ipv4_route_table(&mut hc, sample_changed_gw);

        assert_eq!(ha.finalize(), hb.finalize());
        assert_ne!(ha.finalize(), hc.finalize());
    }

    #[tokio::test]
    async fn network_change_watcher_starts_and_stops_cleanly() {
        let rx = spawn_network_change_watcher_with_interval(Duration::from_millis(100));
        assert_eq!(*rx.borrow(), 0);
        tokio::time::sleep(Duration::from_millis(150)).await;
        // Generation counter remains valid and drops cleanly without panicking.
        let _gen = *rx.borrow();
        drop(rx);
    }

    #[cfg(unix)]
    #[test]
    fn volatile_macos_and_link_local_interfaces_are_ignored() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        assert!(unix_ifaddrs::is_volatile_interface_name("awdl0"));
        assert!(unix_ifaddrs::is_volatile_interface_name("llw0"));
        assert!(unix_ifaddrs::is_volatile_interface_name("ap1"));
        assert!(unix_ifaddrs::is_volatile_interface_name("bridge0"));
        assert!(!unix_ifaddrs::is_volatile_interface_name("en0"));
        assert!(!unix_ifaddrs::is_volatile_interface_name("utun6"));
        assert!(!unix_ifaddrs::is_volatile_interface_name("tailscale0"));

        assert!(unix_ifaddrs::is_volatile_link_local(IpAddr::V6(
            Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4)
        )));
        assert!(!unix_ifaddrs::is_volatile_link_local(IpAddr::V4(
            Ipv4Addr::new(100, 110, 132, 92)
        )));
    }
}
