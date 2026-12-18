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

#[test]
fn clock_jump_wake_detector_distinguishes_sleep_from_cpu_load_and_ntp() {
    let base_mono = Instant::now();
    let base_wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let mut det =
        ClockJumpDetector::with_baseline(base_mono, base_wall, DEFAULT_WAKE_JUMP_THRESHOLD);

    // Normal 2s tick -> no jump.
    assert_eq!(
        det.check_at(
            base_mono + Duration::from_secs(2),
            base_wall + Duration::from_secs(2),
        ),
        None
    );

    // Heavy CPU stall (12s elapsed on BOTH monotonic and wall clocks) -> no false positive!
    assert_eq!(
        det.check_at(
            base_mono + Duration::from_secs(14),
            base_wall + Duration::from_secs(14),
        ),
        None
    );

    // Backward NTP adjustment -> ignored.
    assert_eq!(
        det.check_at(
            base_mono + Duration::from_secs(16),
            base_wall + Duration::from_secs(4),
        ),
        None
    );

    // Small forward NTP slew (3s drift < 5s threshold) -> ignored.
    assert_eq!(
        det.check_at(
            base_mono + Duration::from_secs(18),
            base_wall + Duration::from_secs(9),
        ),
        None
    );

    // True sleep/wake: monotonic +2s while wall clock jumped +32s (drift = 30s >= 5s)!
    let jump = det.check_at(
        base_mono + Duration::from_secs(20),
        base_wall + Duration::from_secs(41),
    );
    assert_eq!(jump, Some(Duration::from_secs(30)));

    // Subsequent normal tick after wake -> baseline advanced, returns None.
    assert_eq!(
        det.check_at(
            base_mono + Duration::from_secs(22),
            base_wall + Duration::from_secs(43),
        ),
        None
    );
}

#[tokio::test]
async fn network_event_watcher_starts_and_stops_cleanly() {
    let rx =
        spawn_network_event_watcher_with_config(Duration::from_millis(100), Duration::from_secs(5));
    assert_eq!(*rx.borrow(), NetworkChangeEvent::Initial);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let _ev = *rx.borrow();
    drop(rx);
}
