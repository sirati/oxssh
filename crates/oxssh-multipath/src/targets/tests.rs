use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Instant;

#[test]
fn parses_all_target_spec_formats() {
    let plain = parse_target_spec("tsneo.tailnet.ts.net", 22).unwrap();
    assert_eq!(plain.host, "tsneo.tailnet.ts.net");
    assert_eq!(plain.port, Some(22));

    let host_port = parse_target_spec("tsneo.local:2323", 22).unwrap();
    assert_eq!(host_port.host, "tsneo.local");
    assert_eq!(host_port.port, Some(2323));

    let v4 = parse_target_spec("100.110.132.92", 22).unwrap();
    assert_eq!(v4.host, "100.110.132.92");
    assert_eq!(v4.port, Some(22));

    let v4_port = parse_target_spec("100.110.132.92:2323", 22).unwrap();
    assert_eq!(v4_port.host, "100.110.132.92");
    assert_eq!(v4_port.port, Some(2323));

    let v6_bare = parse_target_spec("fd7a:115c:a1e0::1", 22).unwrap();
    assert_eq!(v6_bare.host, "fd7a:115c:a1e0::1");
    assert_eq!(v6_bare.port, Some(22));

    let v6_bracket_port = parse_target_spec("[fd7a:115c:a1e0::1]:2323", 22).unwrap();
    assert_eq!(v6_bracket_port.host, "fd7a:115c:a1e0::1");
    assert_eq!(v6_bracket_port.port, Some(2323));

    let v6_bracket_no_port = parse_target_spec("[::1]", 2222).unwrap();
    assert_eq!(v6_bracket_no_port.host, "::1");
    assert_eq!(v6_bracket_no_port.port, Some(2222));
}

#[test]
fn rejects_invalid_target_specs() {
    assert!(parse_target_spec("", 22).is_err());
    assert!(parse_target_spec("   ", 22).is_err());
    assert!(parse_target_spec("host:0", 22).is_err());
    assert!(parse_target_spec("100.110.132.92:0", 22).is_err());
    assert!(parse_target_spec("host:notaport", 22).is_err());
    assert!(parse_target_spec("[fd7a::1", 22).is_err());
    assert!(parse_target_spec("[fd7a::1]junk", 22).is_err());
    assert!(parse_target_spec("not:valid:ipv6:22", 22).is_err());
    assert!(parse_target_spec("[not:an:ipv6]:22", 22).is_err());
}

#[test]
fn parses_comma_and_whitespace_separated_target_lists() {
    let specs = parse_target_list(
        "100.110.132.92, [fd7a::1]:2323, tsneo.local:2222\t::1\nhost.a",
        22,
    )
    .unwrap();
    assert_eq!(specs.len(), 5);
    assert_eq!(specs[0].host, "100.110.132.92");
    assert_eq!(specs[0].port, Some(22));
    assert_eq!(specs[1].host, "fd7a::1");
    assert_eq!(specs[1].port, Some(2323));
    assert_eq!(specs[2].host, "tsneo.local");
    assert_eq!(specs[2].port, Some(2222));
    assert_eq!(specs[3].host, "::1");
    assert_eq!(specs[3].port, Some(22));
    assert_eq!(specs[4].host, "host.a");
    assert_eq!(specs[4].port, Some(22));

    assert!(parse_target_list(" , \n \t ", 22).is_err());
}

#[test]
fn interleaves_dual_stack_and_deduplicates_across_targets() {
    let v6_a1 = SocketAddr::from((Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 1), 22));
    let v6_a2 = SocketAddr::from((Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 2), 22));
    let v4_a1 = SocketAddr::from((Ipv4Addr::new(100, 110, 132, 92), 22));
    let v6_b1 = SocketAddr::from((Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 3), 2323));
    let v4_b1 = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 2323));
    let v4_c1 = SocketAddr::from((Ipv4Addr::new(192, 168, 1, 5), 2222));

    let raw = vec![
        ResolvedTarget::new(0, "a", v6_a1),
        ResolvedTarget::new(0, "a", v6_a2),
        ResolvedTarget::new(0, "a", v4_a1),
        // Duplicate of v4_a1 on spec 1 must be deduplicated!
        ResolvedTarget::new(1, "b", v4_a1),
        ResolvedTarget::new(1, "b", v6_b1),
        ResolvedTarget::new(1, "b", v4_b1),
        ResolvedTarget::new(2, "c", v4_c1),
    ];

    let interleaved = interleave_dual_stack(raw);
    let addrs: Vec<SocketAddr> = interleaved.iter().map(|t| t.addr).collect();
    assert_eq!(addrs.len(), 6);
    // Must interleave V6/V4 AND rotate across specs:
    // V6 RR: [v6_a1, v6_b1, v6_a2]
    // V4 RR: [v4_a1, v4_b1, v4_c1]
    // Alternated: [v6_a1, v4_a1, v6_b1, v4_b1, v6_a2, v4_c1]
    assert_eq!(addrs, vec![v6_a1, v4_a1, v6_b1, v4_b1, v6_a2, v4_c1]);
}

#[tokio::test]
async fn resolves_ip_literals_dual_stack_and_filters_family() {
    let specs = parse_target_list("127.0.0.1:2222, [::1]:2222, 127.0.0.1:2222", 22).unwrap();

    let all = DialPlan::resolve_all_targets(&specs, 22, AddressFamilyFilter::Any)
        .await
        .unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].family, AddrFamily::V6);
    assert_eq!(all[1].family, AddrFamily::V4);

    let v4_only = DialPlan::resolve_all_targets(&specs, 22, AddressFamilyFilter::V4Only)
        .await
        .unwrap();
    assert_eq!(v4_only.len(), 1);
    assert_eq!(v4_only[0].family, AddrFamily::V4);

    let v6_only = DialPlan::resolve_all_targets(&specs, 22, AddressFamilyFilter::V6Only)
        .await
        .unwrap();
    assert_eq!(v6_only.len(), 1);
    assert_eq!(v6_only[0].family, AddrFamily::V6);
}

#[tokio::test]
async fn parallel_dial_dials_v6_and_v4_simultaneously_without_serial_fallback() {
    let specs = parse_target_list("[::1]:2222, 127.0.0.1:2222", 22).unwrap();
    let resolved = DialPlan::resolve_all_targets(&specs, 22, AddressFamilyFilter::Any)
        .await
        .unwrap();
    let plan = DialPlan::from_resolved(resolved, AddressFamilyFilter::Any);
    assert!(plan.is_dual_stack());

    let start = Instant::now();
    // Simulate IPv6 hanging (120ms timeout) while IPv4 answers in 10ms!
    let mut rx = plan.dial_parallel_stream(8, Duration::from_millis(120), |target| async move {
        match target.family {
            AddrFamily::V6 => {
                tokio::time::sleep(Duration::from_millis(250)).await;
                Ok("v6")
            }
            AddrFamily::V4 => {
                tokio::time::sleep(Duration::from_millis(10)).await;
                Ok("v4")
            }
        }
    });

    let (first_target, first_res) = rx.recv().await.unwrap();
    let elapsed_first = start.elapsed();
    assert_eq!(first_target.family, AddrFamily::V4);
    assert_eq!(first_res.unwrap(), "v4");
    // Must have arrived long before the 120ms IPv6 timeout (proving true simultaneous dialing)!
    assert!(
        elapsed_first < Duration::from_millis(80),
        "IPv4 took {elapsed_first:?} — should not wait serially for IPv6"
    );

    let (second_target, second_res) = rx.recv().await.unwrap();
    assert_eq!(second_target.family, AddrFamily::V6);
    assert!(matches!(second_res, Err(OxError::Timeout(_))));
}

#[tokio::test]
async fn broken_dns_target_does_not_block_sibling_ip_targets() {
    let specs = parse_target_list(
        "nonexistent.oxssh-test.invalid:22, 127.0.0.1:2222, [::1]:2222",
        22,
    )
    .unwrap();
    let plan = DialPlan::resolve_with_options(
        &specs,
        22,
        AddressFamilyFilter::Any,
        Duration::from_millis(400),
        4,
    )
    .await
    .unwrap();

    assert_eq!(plan.targets.len(), 2);
    assert!(plan.is_dual_stack());
    assert_eq!(plan.failed_targets.len(), 1);
    assert_eq!(
        plan.failed_targets[0].host,
        "nonexistent.oxssh-test.invalid"
    );
}
