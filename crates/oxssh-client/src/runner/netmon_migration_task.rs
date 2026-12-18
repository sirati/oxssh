use super::*;

// ============================================================================
// Network Change Watcher -> Proactive QUIC Connection Migration
// ============================================================================

pub(super) fn spawn_netmon_migration_task(
    transport_rx: watch::Receiver<ClientTransport>,
    local_bind_addr: Option<SocketAddr>,
    persist_session: bool,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut net_rx = spawn_network_event_watcher();
    tokio::spawn(async move {
        let initial_remote = {
            let current = transport_rx.borrow().clone();
            match current {
                ClientTransport::OxQuic(ox) => Some(ox.connection().remote_address()),
                _ => None,
            }
        };
        let mut last_route_ip = initial_remote.and_then(probe_route_local_ip);
        loop {
            tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                changed = net_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let event = *net_rx.borrow();
                    let current = transport_rx.borrow().clone();
                    let ClientTransport::OxQuic(ox) = current else {
                        continue;
                    };
                    let remote_addr = ox.connection().remote_address();
                    let next_route_ip = probe_route_local_ip(remote_addr);

                    match event {
                        NetworkChangeEvent::Initial => continue,
                        NetworkChangeEvent::InterfaceChanged { generation } => {
                            if ox.is_tcp_qmux() {
                                last_route_ip = next_route_ip;
                                continue;
                            }
                            // Avoid unnecessary UDP port rebinds when unrelated interfaces
                            // (e.g. macOS AirDrop/awdl0 or secondary tunnels) change while
                            // the active route to our peer is unchanged!
                            if next_route_ip == last_route_ip && next_route_ip.is_some() {
                                debug!(
                                    generation,
                                    %remote_addr,
                                    route_ip = ?next_route_ip,
                                    "ignoring unrelated network change; route to peer unchanged"
                                );
                                continue;
                            }
                            last_route_ip = next_route_ip;
                            let new_bind = local_bind_addr.unwrap_or_else(|| {
                                if remote_addr.is_ipv6() {
                                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                                } else {
                                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                                }
                            });
                            match ox.migrate_local_socket(new_bind).await {
                                Ok(new_local) => {
                                    info!(
                                        generation,
                                        new_local_addr = %new_local,
                                        route_ip = ?next_route_ip,
                                        "migrated QUIC socket after route change to peer"
                                    );
                                }
                                Err(e) => {
                                    warn!(
                                        generation,
                                        error = %e,
                                        "QUIC local socket migration failed"
                                    );
                                }
                            }
                        }
                        NetworkChangeEvent::WakeFromSleep {
                            generation,
                            sleep_duration,
                        } => {
                            last_route_ip = next_route_ip;
                            info!(
                                generation,
                                sleep_secs = sleep_duration.as_secs(),
                                %remote_addr,
                                tcp_qmux = ox.is_tcp_qmux(),
                                "local wake-from-sleep detected; probing path"
                            );
                            if !ox.is_tcp_qmux() {
                                let new_bind = local_bind_addr.unwrap_or_else(|| {
                                    if remote_addr.is_ipv6() {
                                        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                                    } else {
                                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                                    }
                                });
                                if let Err(e) = ox.migrate_local_socket(new_bind).await {
                                    debug!(generation, error = %e, "post-wake QUIC socket migration failed");
                                }
                            }
                            let ox_probe = ox.clone();
                            tokio::spawn(async move {
                                // Give Wi-Fi / Tailscale a brief grace window after OS wake
                                // before probing, and only force-close for instant reconnect when
                                // session persistence is enabled.
                                tokio::time::sleep(Duration::from_millis(500)).await;
                                match tokio::time::timeout(Duration::from_secs(8), ox_probe.ping())
                                    .await
                                {
                                    Ok(Ok(rtt)) => {
                                        info!(
                                            rtt_ms = rtt.as_millis() as u64,
                                            "post-wake QUIC path probe succeeded"
                                        );
                                    }
                                    Ok(Err(e)) => {
                                        debug!(
                                            error = %e,
                                            "post-wake QUIC path probe failed"
                                        );
                                        if persist_session {
                                            ox_probe.close();
                                        }
                                    }
                                    Err(_) => {
                                        debug!(
                                            "post-wake QUIC path probe timed out"
                                        );
                                        if persist_session {
                                            ox_probe.close();
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            }
        }
    });
}
