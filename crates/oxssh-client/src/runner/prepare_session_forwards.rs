use super::*;

pub(super) async fn prepare_session_forwards(
    transport: &ClientTransport,
    resolved: &ResolvedHostConfig,
) -> Result<ActiveForwards> {
    // Spawn ForwardRegistryActor and establish configured `-L`, `-R`, `-D` forwards.
    let fwd_opts = ForwardOptions {
        stream_local_bind_mask: resolved.stream_local_bind_mask,
        stream_local_bind_unlink: resolved.stream_local_bind_unlink,
        ..ForwardOptions::default()
    };
    let mut forward_registry = ForwardRegistryActor::spawn_for(
        transport.clone().into(),
        fwd_opts,
        Some(format!(
            "{}@{} ({})",
            resolved.user,
            resolved.hostname,
            transport.protocol_name()
        )),
    );
    let (aux_stop_tx, aux_stop_rx) = watch::channel(false);

    if !resolved.clear_all_forwardings {
        for spec in resolved
            .local_forwards
            .iter()
            .chain(resolved.remote_forwards.iter())
            .chain(resolved.dynamic_forwards.iter())
        {
            match forward_registry.add_forward(spec.clone()).await {
                Ok(entry) => {
                    diag_debug1!(
                        "Forwarding active: {} (bound {}).",
                        format_forward_spec(&entry.spec),
                        entry.bound_addr
                    );
                }
                Err(e) => {
                    if resolved.exit_on_forward_failure {
                        let _ = forward_registry.shutdown().await;
                        transport.close();
                        return Err(e);
                    }
                    emit_pre_session_error(&format!(
                        "oxssh: forward {}: {}",
                        format_forward_spec(spec),
                        format_setup_error(&e)
                    ));
                }
            }
        }
    }

    // Agent forwarding (`-A`).
    let agent_override = match &resolved.forward_agent {
        ForwardAgent::No => None,
        ForwardAgent::Yes => {
            if std::env::var_os("SSH_AUTH_SOCK").is_some_and(|v| !v.is_empty()) {
                Some(None)
            } else if let oxssh_config::IdentityAgent::Path(p) = &resolved.identity_agent {
                Some(Some(p.clone()))
            } else {
                Some(None)
            }
        }
        ForwardAgent::Path(p) => Some(Some(p.clone())),
        ForwardAgent::EnvVar(var) => Some(std::env::var_os(var).map(PathBuf::from)),
    };

    if let Some(ref override_path) = agent_override {
        diag_debug1!("Requesting authentication agent forwarding.");
        if let Err(e) = forward_registry
            .start_auxiliary(
                transport,
                aux_stop_rx.clone(),
                Auxiliary::Agent(override_path.clone()),
                &resolved.hostname,
            )
            .await
        {
            emit_pre_session_error(&format!(
                "oxssh: agent forwarding failed: {}",
                format_setup_error(&e)
            ));
        }
    }

    // X11 forwarding (`-X` / `-Y`).
    let x11_config = if resolved.forward_x11 {
        match X11ForwardConfig::from_env(false) {
            Ok(cfg) => {
                diag_debug1!(
                    "Requesting X11 forwarding (trusted={}, screen={}).",
                    if resolved.forward_x11_trusted {
                        "yes"
                    } else {
                        "no"
                    },
                    cfg.screen_number
                );
                if let Err(e) = forward_registry
                    .start_auxiliary(
                        transport,
                        aux_stop_rx.clone(),
                        Auxiliary::X11(cfg.clone()),
                        &resolved.hostname,
                    )
                    .await
                {
                    emit_pre_session_error(&format!(
                        "oxssh: X11 forwarding failed: {}",
                        format_setup_error(&e)
                    ));
                    None
                } else {
                    Some(cfg)
                }
            }
            Err(e) => {
                emit_pre_session_error(&format!(
                    "oxssh: X11 forwarding disabled: {}",
                    format_setup_error(&e)
                ));
                None
            }
        }
    } else {
        None
    };

    // TUN/TAP VPN device forwarding (`-w`).
    if resolved.tunnel != TunnelOption::No {
        let mode = match resolved.tunnel {
            TunnelOption::Ethernet => TunnelMode::Ethernet,
            TunnelOption::Yes | TunnelOption::PointToPoint | TunnelOption::No => {
                TunnelMode::PointToPoint
            }
        };
        let iface = forward_registry
            .start_auxiliary(
                transport,
                aux_stop_rx.clone(),
                Auxiliary::Tunnel(
                    mode,
                    resolved.tunnel_device.local,
                    resolved.tunnel_device.remote,
                ),
                &resolved.hostname,
            )
            .await?
            .ok_or_else(|| OxError::Transport("missing tunnel interface".into()))?;
        forward_registry.tunnel = Some(iface.to_string());
        diag_debug1!("Tunnel device {} established (mode={:?}).", iface, mode);
    }

    Ok(ActiveForwards {
        forward_registry,
        aux_stop_tx,
        aux_stop_rx,
        agent_override,
        x11_config,
    })
}

pub(super) fn print_effective_ssh_config(resolved: &ResolvedHostConfig) -> Result<()> {
    let mut effective = resolved.clone();
    let known = load_known_hosts_store(resolved)?;
    let has_ca = known
        .entries()
        .iter()
        .any(|e| e.marker == oxssh_crypto::known_hosts::KnownHostMarker::CertAuthority);
    let defaults = oxssh_ssh2::preferred_algorithms(resolved.require_post_quantum, has_ca);
    let (pref, warnings, errors) =
        oxssh_ssh2::kex::resolve_compat_overrides(defaults, &resolved.compat_options);
    for diagnostic in warnings.iter().chain(&errors) {
        eprintln!("oxssh: {diagnostic}");
    }
    effective
        .compat_options
        .extend(oxssh_ssh2::kex::compat_algorithm_names(&pref));
    print!("{}", format_ssh_G(&effective));

    Ok(())
}
