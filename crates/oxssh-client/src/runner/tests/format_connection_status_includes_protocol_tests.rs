use super::*;

#[test]
fn format_connection_status_includes_protocol_paths_quic_support_and_drops() {
    let primary_addr: SocketAddr = "100.64.0.10:23".parse().unwrap();
    let sibling_udp_addr: SocketAddr = "192.168.1.10:23".parse().unwrap();
    let snap = OxConnectionStatusSnapshot {
        host: "server".into(),
        port: 23,
        remote_addr: primary_addr,
        alpn: "oxssh/1".into(),
        direct_holder: false,
        used_zero_rtt: true,
        persist_session: true,
        server_banner: Some("OxSSH-0.1.0".into()),
        jump_chain: Some("bastion:22 -> server:23".into()),
        primary_kind: OxTransportKind::DirectUdp,
        primary_qmux_links: None,
        primary_rtt_ms: 42,
        primary_tx_dgrams: 200,
        primary_rx_dgrams: 195,
        primary_lost_pkts: 6,
        flaky: FlakyMetrics {
            srtt_ms: 42.0,
            raw_loss_rate: 0.03,
            redundancy_factor: 2,
            ..FlakyMetrics::default()
        },
        siblings: vec![
            BondedPathInfo {
                path_id: oxssh_multipath::PathId(2),
                transport_kind: OxTransportKind::TcpQmux,
                remote_addr: primary_addr,
                is_tcp_companion: true,
                qmux_links: Some(2),
                rtt_ms: 48,
                lost_packets: 0,
                tx_datagrams: 20,
                rx_datagrams: 20,
            },
            BondedPathInfo {
                path_id: oxssh_multipath::PathId(3),
                transport_kind: OxTransportKind::DirectUdp,
                remote_addr: sibling_udp_addr,
                is_tcp_companion: false,
                qmux_links: None,
                rtt_ms: 19,
                lost_packets: 1,
                tx_datagrams: 50,
                rx_datagrams: 49,
            },
        ],
        multipath_policy: SplitPolicy::Auto,
        handoff: Some(SessionHandoffInfo {
            session_id: SessionId([1u8; 16]),
            direct_udp_port: 41234,
            direct_tcp_port: 41235,
            holder_cert_sha256: [0u8; 32],
        }),
    };

    let text = format_ox_quic_status_snapshot(&snap);
    assert!(text.contains("Protocol: QuicOxSSH (alpn=oxssh/1, 0-RTT=yes, persist=yes)"));
    assert!(text.contains("Server supports QuicOxSSH: yes (OxSSH-0.1.0)"));
    assert!(text.contains("ProxyJump route: bastion:22 -> server:23"));
    assert!(text.contains("Active paths (3, multipath policy=auto):"));
    assert!(text.contains("primary: direct UDP QUIC -> 100.64.0.10:23"));
    assert!(text.contains("drops=6 (3.0%)"));
    assert!(text.contains("loss_ewma=3.0%"));
    assert!(text.contains("redundancy=2x"));
    assert!(text.contains("sibling #2 (warm TCP companion): TCP QMUX (2 TCP links)"));
    assert!(text.contains("sibling #3 (multipath): direct UDP QUIC -> 192.168.1.10:23"));
    assert!(text.contains("Survival handoff ports: UDP :41234, TCP :41235"));

    // SSHv2 to an OxSSH server detects QuicOxSSH support from banner.
    let ssh2_ox = format_ssh2_status_details(
        "server",
        Some("100.64.0.10:22".parse().unwrap()),
        None,
        Some("SSH-2.0-OxSSH_0.1.0"),
        Some((
            "mlkem768x25519-sha256",
            "chacha20-poly1305@openssh.com",
            true,
        )),
        PredictiveEchoConfigMode::Auto,
        true,
        false,
    );
    assert!(ssh2_ox.contains("Protocol: SSHv2 over TCP"));
    assert!(ssh2_ox.contains("PQ=yes"));
    assert!(ssh2_ox.contains("Server supports QuicOxSSH: yes (banner: SSH-2.0-OxSSH_0.1.0"));

    // SSHv2 to a plain OpenSSH server reports QuicOxSSH unsupported.
    let ssh2_open = format_ssh2_status_details(
        "server01",
        Some("1.2.3.4:22".parse().unwrap()),
        None,
        Some("SSH-2.0-OpenSSH_9.9"),
        None,
        PredictiveEchoConfigMode::No,
        false,
        false,
    );
    assert!(ssh2_open.contains("Server supports QuicOxSSH: no (banner: SSH-2.0-OpenSSH_9.9)"));

    // ControlMaster mux slave reports socket path and master info.
    let mux = format_mux_slave_connection_status(
        "server",
        Path::new("/tmp/oxssh-ctl.sock"),
        Some(&MasterCheckInfo {
            master_pid: 4242,
            active_sessions: 3,
            forwards: 1,
            supports_subsystems: true,
        }),
    );
    assert!(mux.contains("master PID 4242, sessions=3, forwards=1"));
    assert!(mux.contains("local IPC -> /tmp/oxssh-ctl.sock"));
}
