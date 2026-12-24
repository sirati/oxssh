use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn format_ssh2_status_details(
    host: &str,
    peer_addr: Option<SocketAddr>,
    jump_chain: Option<&str>,
    remote_sshid: Option<&str>,
    kex_summary: Option<(&str, &str, bool)>,
    predict_mode: PredictiveEchoConfigMode,
    predictor_active: bool,
    nested_hosted: bool,
) -> String {
    let mut out = String::from("Connection status:\r\n");
    match peer_addr {
        Some(addr) => out.push_str(&format!("  Endpoint: {host} ({addr})\r\n")),
        None => out.push_str(&format!("  Endpoint: {host} (stream/ProxyCommand)\r\n")),
    }
    if let Some(route) = jump_chain {
        out.push_str(&format!("  ProxyJump route: {route}\r\n"));
    }
    match kex_summary {
        Some((kex, cipher, is_pq)) => out.push_str(&format!(
            "  Protocol: SSHv2 over TCP (kex={kex}, cipher={cipher}, PQ={})\r\n",
            if is_pq { "yes" } else { "no" },
        )),
        None => out.push_str("  Protocol: SSHv2 over TCP\r\n"),
    }
    match remote_sshid.filter(|s| !s.is_empty()) {
        Some(banner) if banner.to_ascii_lowercase().contains("oxssh") => {
            out.push_str(&format!(
                "  Server supports QuicOxSSH: yes (banner: {banner}; currently connected via SSHv2/TCP)\r\n"
            ));
        }
        Some(banner) => {
            out.push_str(&format!(
                "  Server supports QuicOxSSH: no (banner: {banner})\r\n"
            ));
        }
        None => out.push_str("  Server supports QuicOxSSH: unknown\r\n"),
    }
    let path_desc = match peer_addr {
        Some(addr) => {
            format!("TCP -> {addr} (kernel TCP retransmission; no QUIC UDP drop counters)")
        }
        None => "stream/ProxyCommand (no QUIC UDP drop counters)".to_owned(),
    };
    out.push_str(&format!(
        "  Active paths (1):\r\n    - primary: {path_desc}\r\n"
    ));
    let pred = if nested_hosted {
        "delegated(outer)"
    } else if predictor_active {
        match predict_mode {
            PredictiveEchoConfigMode::Auto => "auto",
            PredictiveEchoConfigMode::Yes => "on",
            PredictiveEchoConfigMode::No => "off",
        }
    } else {
        "off"
    };
    out.push_str(&format!(
        "Active terminal features: screen-diff=off (SSHv2), predict={pred}, shell-assist=off (SSHv2)\r\n"
    ));
    out
}

pub(super) fn format_ssh2_connection_status(
    client: &Ssh2Client,
    opts: &PrimarySessionOptions,
    jump_specs: &[JumpConnectSpec],
    predictor_active: bool,
    nested_hosted: bool,
) -> String {
    let info = client.connection_info();
    let peer_addr = client.peer_addr();
    let jump_chain = format_jump_chain(
        jump_specs,
        &opts.host,
        peer_addr.map(|a| a.port()).unwrap_or(22),
    );
    let kex_summary = info.as_ref().map(|i| {
        (
            i.negotiated.kex.as_str(),
            i.negotiated.client_to_server_cipher.as_str(),
            i.negotiated.is_post_quantum,
        )
    });
    format_ssh2_status_details(
        &opts.host,
        peer_addr,
        jump_chain.as_deref(),
        info.as_ref().and_then(|i| i.remote_sshid.as_deref()),
        kex_summary,
        opts.predictive_echo,
        predictor_active,
        nested_hosted,
    )
}

pub(super) fn format_ssh3_connection_status(
    client: &Ssh3Client,
    opts: &PrimarySessionOptions,
    jump_specs: &[JumpConnectSpec],
    predictor_active: bool,
    nested_hosted: bool,
) -> String {
    let conn = client.connection();
    let remote_addr = conn.remote_address();
    let stats = conn.stats();
    let mut out = String::from("Connection status:\r\n");
    out.push_str(&format!("  Endpoint: {} ({remote_addr})\r\n", opts.host));
    if let Some(route) = format_jump_chain(jump_specs, &opts.host, remote_addr.port()) {
        out.push_str(&format!("  ProxyJump route: {route}\r\n"));
    }
    out.push_str("  Protocol: SSH3 (HTTP/3 over UDP QUIC)\r\n");
    out.push_str("  Server supports QuicOxSSH: unknown (connected via SSH3/h3)\r\n");
    let metrics = format_quic_path_metrics(
        stats.path.rtt.as_millis() as u64,
        stats.udp_tx.datagrams,
        stats.udp_rx.datagrams,
        stats.path.lost_packets,
        None,
        None,
    );
    out.push_str(&format!(
        "  Active paths (1):\r\n    - primary: direct UDP QUIC (SSH3/h3) -> {remote_addr} ({metrics})\r\n"
    ));
    let pred = if nested_hosted {
        "delegated(outer)"
    } else if predictor_active {
        match opts.predictive_echo {
            PredictiveEchoConfigMode::Auto => "auto",
            PredictiveEchoConfigMode::Yes => "on",
            PredictiveEchoConfigMode::No => "off",
        }
    } else {
        "off"
    };
    out.push_str(&format!(
        "Active terminal features: screen-diff=off (SSH3), predict={pred}, shell-assist=off (SSH3)\r\n"
    ));
    out
}

pub(super) fn format_mux_slave_connection_status(
    host: &str,
    control_path: &Path,
    check: Option<&MasterCheckInfo>,
) -> String {
    let mut out = String::from("Connection status:\r\n");
    out.push_str(&format!(
        "  Endpoint: {host} (multiplexed via ControlMaster {})\r\n",
        printable(&control_path.to_string_lossy())
    ));
    match check {
        Some(info) => out.push_str(&format!(
            "  Protocol: ControlMaster mux channel (master PID {}, sessions={}, forwards={})\r\n",
            info.master_pid, info.active_sessions, info.forwards
        )),
        None => out.push_str("  Protocol: ControlMaster mux channel\r\n"),
    }
    out.push_str("  Server supports QuicOxSSH: managed by primary ControlMaster connection\r\n");
    out.push_str(&format!(
        "  Active paths (1):\r\n    - primary: local IPC -> {}\r\n",
        printable(&control_path.to_string_lossy())
    ));
    out.push_str("Active terminal features: raw passthrough (ControlMaster channel)\r\n");
    out
}

pub(super) fn spawn_resize_watcher() -> mpsc::Receiver<WindowSize> {
    let (tx, rx) = mpsc::channel(16);

    #[cfg(unix)]
    {
        tokio::spawn(async move {
            let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
            else {
                return;
            };
            while sig.recv().await.is_some() {
                if let Ok(size) = local_window_size()
                    && tx.send(size).await.is_err()
                {
                    break;
                }
            }
        });
    }

    #[cfg(not(unix))]
    {
        tokio::spawn(async move {
            let mut last = local_window_size().ok();
            let mut ticker = tokio::time::interval(Duration::from_millis(200));
            loop {
                ticker.tick().await;
                if let Ok(now) = local_window_size() {
                    if last != Some(now) {
                        last = Some(now);
                        if tx.send(now).await.is_err() {
                            break;
                        }
                    }
                }
                if tx.is_closed() {
                    break;
                }
            }
        });
    }

    rx
}
