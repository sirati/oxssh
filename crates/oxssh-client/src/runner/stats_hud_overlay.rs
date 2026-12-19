use super::*;

pub(super) fn format_ox_quic_status_snapshot(snap: &OxConnectionStatusSnapshot) -> String {
    let mut out = String::from("Connection status:\r\n");
    out.push_str(&format!(
        "  Endpoint: {} ({})\r\n",
        snap.host, snap.remote_addr
    ));
    if let Some(ref route) = snap.jump_chain {
        out.push_str(&format!("  ProxyJump route: {route}\r\n"));
    }
    let mode_tag = if snap.direct_holder {
        ", direct session-holder survival"
    } else {
        ""
    };
    out.push_str(&format!(
        "  Protocol: QuicOxSSH (alpn={}{}, 0-RTT={}, persist={})\r\n",
        snap.alpn,
        mode_tag,
        if snap.used_zero_rtt { "yes" } else { "no" },
        if snap.persist_session { "yes" } else { "no" },
    ));
    match snap.server_banner.as_deref().filter(|s| !s.is_empty()) {
        Some(banner) => out.push_str(&format!("  Server supports QuicOxSSH: yes ({banner})\r\n")),
        None => out.push_str("  Server supports QuicOxSSH: yes\r\n"),
    }

    let total_paths = 1 + snap.siblings.len();
    if total_paths > 1 {
        out.push_str(&format!(
            "  Active paths ({total_paths}, multipath policy={}):\r\n",
            format_split_policy(&snap.multipath_policy),
        ));
    } else {
        out.push_str("  Active paths (1):\r\n");
    }

    let primary_label = format_transport_kind_label(snap.primary_kind, snap.primary_qmux_links);
    let primary_metrics = format_quic_path_metrics(
        snap.primary_rtt_ms,
        snap.primary_tx_dgrams,
        snap.primary_rx_dgrams,
        snap.primary_lost_pkts,
        (snap.primary_kind == OxTransportKind::DirectUdp).then_some(snap.flaky.raw_loss_rate),
        (snap.primary_kind == OxTransportKind::DirectUdp).then_some(snap.flaky.redundancy_factor),
    );
    out.push_str(&format!(
        "    - primary: {primary_label} -> {} ({primary_metrics})\r\n",
        snap.remote_addr
    ));

    for sib in &snap.siblings {
        let role = if sib.is_tcp_companion {
            "warm TCP companion"
        } else {
            "multipath"
        };
        let label = format_transport_kind_label(sib.transport_kind, sib.qmux_links);
        let metrics = format_quic_path_metrics(
            sib.rtt_ms,
            sib.tx_datagrams,
            sib.rx_datagrams,
            sib.lost_packets,
            None,
            None,
        );
        out.push_str(&format!(
            "    - sibling #{} ({role}): {label} -> {} ({metrics})\r\n",
            sib.path_id.0, sib.remote_addr
        ));
    }

    if let Some(h) = snap.handoff
        && (h.direct_udp_port != 0 || h.direct_tcp_port != 0)
    {
        let mut ports = Vec::new();
        if h.direct_udp_port != 0 {
            ports.push(format!("UDP :{}", h.direct_udp_port));
        }
        if h.direct_tcp_port != 0 {
            ports.push(format!("TCP :{}", h.direct_tcp_port));
        }
        out.push_str(&format!(
            "  Survival handoff ports: {}\r\n",
            ports.join(", ")
        ));
    }
    let _ = snap.port;
    out
}

pub(super) fn build_help_modal_overlay(
    client: &OxQuicClient,
    session_id: SessionId,
    opts: &PrimarySessionOptions,
    jump_specs: &[JumpConnectSpec],
    current_handoff: Option<SessionHandoffInfo>,
    enhance: &InteractiveEnhanceState,
    registry: &ForwardRegistryHandle,
) -> FloatingOverlay {
    let status = format_ox_quic_connection_status(
        client,
        session_id,
        opts,
        jump_specs,
        current_handoff,
        enhance,
    );
    let help = format_escape_help(opts.escape_char);
    let detail = forward_help(registry, opts);
    let status = format!("{detail}{status}");
    let mut lines: Vec<String> = status
        .split('\n')
        .map(|l| l.trim_end_matches('\r').to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    lines.push(String::new());
    for line in help.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if !trimmed.is_empty() {
            lines.push(trimmed.to_owned());
        }
    }
    let footer = if enhance.remote_mouse_active() {
        "Press any key or click [x] to close"
    } else {
        "Press any key to close"
    };
    FloatingOverlay {
        kind: OverlayKind::HelpModal,
        title: "OxSSH Help & Connection".to_owned(),
        lines,
        footer: Some(footer.to_owned()),
        compact_line: None,
        anchor: None,
        capture_mouse: false,
    }
}

pub(super) fn build_stats_hud_overlay(
    client: &OxQuicClient,
    session_id: SessionId,
    opts: &PrimarySessionOptions,
    jump_specs: &[JumpConnectSpec],
    current_handoff: Option<SessionHandoffInfo>,
    enhance: &InteractiveEnhanceState,
) -> FloatingOverlay {
    let conn = client.connection();
    let stats = conn.stats();
    let remote_addr = conn.remote_address();
    let alpn = negotiated_alpn(conn)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|| "oxssh/1".to_owned());
    let flaky = *client.flaky_metrics().borrow();
    let siblings = client.bonded_sibling_paths();
    let handoff = current_handoff.or_else(|| client.session_handoff(session_id));

    let primary_label = format_transport_kind_label(client.transport_kind(), client.qmux_links());
    let primary_metrics = format_quic_path_metrics(
        stats.path.rtt.as_millis() as u64,
        stats.udp_tx.datagrams,
        stats.udp_rx.datagrams,
        stats.path.lost_packets,
        (client.transport_kind() == OxTransportKind::DirectUdp).then_some(flaky.raw_loss_rate),
        (client.transport_kind() == OxTransportKind::DirectUdp).then_some(flaky.redundancy_factor),
    );

    let mut lines = Vec::new();
    lines.push(format!(
        "Proto: QuicOxSSH ({alpn}, 0-RTT={}, persist={})",
        if client.used_zero_rtt() { "yes" } else { "no" },
        if opts.persist_session { "yes" } else { "no" },
    ));
    lines.push(format!("Peer:  {} ({remote_addr})", opts.host));
    if let Some(route) = format_jump_chain(jump_specs, &opts.host, opts.quic_port) {
        lines.push(format!("Jump:  {route}"));
    }
    let total_paths = 1 + siblings.len();
    if total_paths > 1 {
        lines.push(format!(
            "Paths ({total_paths}, policy={}):",
            format_split_policy(&client.multipath_policy())
        ));
    }
    lines.push(format!("P1: {primary_label} | {primary_metrics}"));
    for (idx, sib) in siblings.iter().enumerate() {
        let role = if sib.is_tcp_companion { "TCP-bk" } else { "MP" };
        let label = format_transport_kind_label(sib.transport_kind, sib.qmux_links);
        let m = format_quic_path_metrics(
            sib.rtt_ms,
            sib.tx_datagrams,
            sib.rx_datagrams,
            sib.lost_packets,
            None,
            None,
        );
        lines.push(format!("P{}({role}): {label} | {m}", idx + 2));
    }
    if let Some(h) = handoff
        && (h.direct_udp_port != 0 || h.direct_tcp_port != 0)
    {
        lines.push(format!(
            "Survival: UDP :{} / TCP :{}",
            h.direct_udp_port, h.direct_tcp_port
        ));
    }
    lines.push(enhance.status_summary().trim_end().to_owned());

    let primary_short = match client.transport_kind() {
        OxTransportKind::DirectUdp => "UDP",
        OxTransportKind::TcpQmux => "QMUX",
    };
    let compact_line = format!(
        "QuicOxSSH {primary_short} {}ms drop:{} paths:{total_paths}",
        stats.path.rtt.as_millis(),
        stats.path.lost_packets,
    );

    let remote_mouse = enhance.remote_mouse_active();
    let capture_mouse = !remote_mouse && enhance.stats_hud_mouse_capture;
    let footer = if remote_mouse {
        "Drag title to move | [x] or ~S to close"
    } else if capture_mouse {
        "Drag title | click outside: scroll | [x]/~S"
    } else {
        "~S to close (scrollback active)"
    };
    FloatingOverlay {
        kind: OverlayKind::StatsHud,
        title: "OxSSH Stats".to_owned(),
        lines,
        footer: Some(footer.to_owned()),
        compact_line: Some(compact_line),
        anchor: None,
        capture_mouse,
    }
}

pub(super) fn format_ox_quic_connection_status(
    client: &OxQuicClient,
    session_id: SessionId,
    opts: &PrimarySessionOptions,
    jump_specs: &[JumpConnectSpec],
    current_handoff: Option<SessionHandoffInfo>,
    enhance: &InteractiveEnhanceState,
) -> String {
    let conn = client.connection();
    let stats = conn.stats();
    let alpn = negotiated_alpn(conn)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|| "oxssh/1".to_owned());
    let snap = OxConnectionStatusSnapshot {
        host: opts.host.clone(),
        port: opts.quic_port,
        remote_addr: conn.remote_address(),
        alpn,
        direct_holder: peer_host_key_binding(conn).is_err(),
        used_zero_rtt: client.used_zero_rtt(),
        persist_session: opts.persist_session,
        server_banner: client.server_banner().map(str::to_owned),
        jump_chain: format_jump_chain(jump_specs, &opts.host, opts.quic_port),
        primary_kind: client.transport_kind(),
        primary_qmux_links: client.qmux_links(),
        primary_rtt_ms: stats.path.rtt.as_millis() as u64,
        primary_tx_dgrams: stats.udp_tx.datagrams,
        primary_rx_dgrams: stats.udp_rx.datagrams,
        primary_lost_pkts: stats.path.lost_packets,
        flaky: *client.flaky_metrics().borrow(),
        siblings: client.bonded_sibling_paths(),
        multipath_policy: client.multipath_policy(),
        handoff: current_handoff.or_else(|| client.session_handoff(session_id)),
    };
    let mut out = format_ox_quic_status_snapshot(&snap);
    out.push_str(&enhance.status_summary());
    out
}
