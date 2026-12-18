use super::*;

impl ClientRunner {
    /// Execute a full OxSSH client invocation from parsed [`CliArgs`], returning the process exit code.
    pub async fn run(args: CliArgs) -> Result<i32> {
        run_cli(args).await
    }
}

/// Execute a ControlMaster `-O <cmd>` command against `control_path`.
pub async fn execute_control_command(
    control_path: &Path,
    cmd: ControlCommand,
    forwards: &[ForwardSpec],
) -> Result<ControlCommandOutput> {
    let client = ControlClient::new(control_path);
    match cmd {
        ControlCommand::Check => {
            let info = client.check().await?;
            Ok(ControlCommandOutput::Check(info))
        }
        ControlCommand::Exit => {
            client.exit().await?;
            Ok(ControlCommandOutput::ExitSent)
        }
        ControlCommand::Stop => {
            client.stop().await?;
            Ok(ControlCommandOutput::StopSent)
        }
        ControlCommand::Forward => {
            let mut added = Vec::with_capacity(forwards.len());
            for spec in forwards {
                let info = client.add_forward(spec.clone()).await?;
                added.push(info);
            }
            Ok(ControlCommandOutput::ForwardsAdded(added))
        }
        ControlCommand::Cancel => {
            let mut count = 0usize;
            for spec in forwards {
                client.cancel_forward(spec.clone()).await?;
                count += 1;
            }
            Ok(ControlCommandOutput::ForwardsCancelled(count))
        }
    }
}

/// Run non-destructive connectivity, banner, UDP/QUIC, agent, and identity key diagnostics (`--doctor`).
pub async fn run_doctor(resolved: &ResolvedHostConfig) -> DoctorReport {
    let host = resolved.hostname.clone();
    let port = resolved.port;
    let quic_port = resolved.effective_quic_port();

    let t_dns = Instant::now();
    let resolved_addrs: Vec<SocketAddr> = match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(addrs)) => filter_addrs_by_family(addrs.collect(), resolved.address_family),
        _ => Vec::new(),
    };
    let dns_latency = (!resolved_addrs.is_empty()).then(|| t_dns.elapsed());

    let mut tcp_reachable = false;
    let mut tcp_rtt = None;
    let mut ssh_banner = None;

    if let Some(&addr) = resolved_addrs.first() {
        let t_tcp = Instant::now();
        if let Ok(Ok(mut stream)) =
            tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await
        {
            tcp_reachable = true;
            tcp_rtt = Some(t_tcp.elapsed());
            let mut buf = [0u8; 256];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await
                && n > 0
            {
                let line = String::from_utf8_lossy(&buf[..n]);
                ssh_banner = line.lines().next().map(|l| l.trim().to_owned());
            }
        }
    }

    let (udp_bind_ok, quic_probe_note) = match resolved_addrs.first() {
        Some(&first_addr) => {
            let quic_addr = SocketAddr::new(first_addr.ip(), quic_port);
            let bind_addr = if quic_addr.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            match UdpSocket::bind(bind_addr).await {
                Ok(sock) => {
                    let local = sock.local_addr().ok();
                    let note = match sock.connect(quic_addr).await {
                        Ok(()) => format!(
                            "local UDP socket bound ({:?}) and routed to {quic_addr} (ALPN: oxssh/1, h3)",
                            local.map(|a| a.to_string()).unwrap_or_default()
                        ),
                        Err(e) => format!("local UDP route to {quic_addr} failed: {e}"),
                    };
                    (true, note)
                }
                Err(e) => (false, format!("UDP socket bind failed: {e}")),
            }
        }
        None => (false, "skipped (DNS failed)".to_owned()),
    };

    let agent_available = connect_local_agent(None).await.is_ok();

    let uid = oxssh_platform::privsep::current_uid();
    let mut identity_checks = Vec::new();
    for id_path in &resolved.identity_files {
        let status = if !id_path.exists() {
            "not found".to_owned()
        } else {
            match check_private_key_modes(id_path, uid) {
                Ok(()) => "present (permissions OK)".to_owned(),
                Err(e) => format!("present (PERMISSION WARNING: {e})"),
            }
        };
        identity_checks.push((id_path.clone(), status));
    }

    let zero_rtt_vault_backend = match ClientChallengeVault::open_default(paths::config_dir()) {
        Ok(v) => v.backend_name().to_owned(),
        Err(e) => format!("unavailable ({e})"),
    };

    DoctorReport {
        host,
        port,
        quic_port,
        resolved_addrs,
        dns_latency,
        tcp_reachable,
        tcp_rtt,
        ssh_banner,
        udp_bind_ok,
        quic_probe_note,
        agent_available,
        identity_checks,
        multipath: resolved.multipath,
        alt_hostnames: resolved.alt_hostnames.clone(),
        screen_diff: resolved.screen_diff,
        predictive_echo: resolved.predictive_echo,
        shell_assist: resolved.shell_assist,
        nested_terminal_passthrough: resolved.nested_terminal_passthrough,
        zero_rtt_vault_backend,
    }
}
