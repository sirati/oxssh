use super::*;
use crate::forwards::{ClientNotice, ClientNoticeSeverity};
use std::sync::atomic::Ordering;

pub(super) use crate::forwards::grant_dial::{
    account_params, dial_forwarding_transport, maybe_spawn_standby_tcp_companion,
    revoke_forward_grant_on_exit, spawn_forward_udp_upgrade_prober,
};
pub(super) use crate::forwards::grant_policy::{
    ensure_forward_grant_for_dynamic_forward, maybe_mint_initial_forward_grant,
};

pub(crate) const fn initial_reconnect_via_tcp(
    force_tcp: bool,
    allow_tcp_fallback: bool,
    was_udp_stall: bool,
) -> bool {
    force_tcp || (allow_tcp_fallback && was_udp_stall)
}

/// Format non-transient warning/error notices for stderr output in headless (`-N`) mode.
pub(crate) fn format_client_notice_stderr(notice: &ClientNotice) -> Option<String> {
    match notice.severity {
        ClientNoticeSeverity::Error | ClientNoticeSeverity::Warning => {
            Some(format!("oxssh: {}: {}\r\n", notice.title, notice.message))
        }
        _ => None,
    }
}

#[path = "../forwards/recovery_publish.rs"]
mod recovery_publish;
use recovery_publish::{
    adopt_account_transport, close_superseded_on_shutdown, reconcile_before_wait_tracked,
    sync_registry_from_account, try_publish_replacement_tracked,
};
#[cfg(test)]
use crate::forwards::grant_dial::{CloseOnDrop, UpgradeProbeRx, send_probed_client};
#[cfg(test)]
use recovery_publish::{reconcile_independent_before_wait, try_publish_replacement};

pub(crate) fn supervise(
    mut params: ConnectParams,
    mut jumps: Vec<JumpConnectSpec>,
    registry: ForwardRegistryHandle,
    account: watch::Sender<ClientTransport>,
    mut stop: watch::Receiver<bool>,
) {
    use oxssh_platform::inventory::Service;
    let base_mode = params.transport_mode;
    let force_tcp = base_mode == TransportMode::QuicOverUdpMux;
    let allow_tcp_fallback = should_failover_to_tcp_qmux(base_mode, params.tcp_companion);
    account_params(&mut params);
    for hop in &mut jumps {
        account_params(&mut hop.params);
    }
    tokio::spawn(async move {
        let mut account_rx = account.subscribe();
        let mut netmon_stop: Option<watch::Sender<bool>> = None;
        let mut independent_client: Option<OxQuicClient> = None;
        let run = async {
            let mut auth_notice_emitted = false;
            let mut last_restored_id: Option<usize> = None;
            loop {
                if reconcile_before_wait_tracked(
                    &mut independent_client, &mut account_rx, &registry, &mut netmon_stop, &mut last_restored_id,
                ).await {
                    auth_notice_emitted = false;
                }
                let client = if let Some(indep) = independent_client.as_ref() {
                    indep.clone()
                } else if let Some(c) = account_rx.borrow().as_ox_quic().cloned() {
                    c
                } else {
                    return;
                };
                let pin = peer_host_key_binding(client.connection())
                    .ok()
                    .map(|b| b.fingerprint_sha256)
                    .or_else(|| params.auth.resume_host_fingerprint.clone());
                let (lost, was_udp_stall) = if let Some(indep) = independent_client.as_ref().cloned() {
                    if netmon_stop.is_none() {
                        let (tx, rx) = watch::channel(false);
                        spawn_netmon_migration_task(account.subscribe(), params.local_bind_addr, true, rx);
                        netmon_stop = Some(tx);
                    }
                    let (_probe_stop, probe_stop_rx) = watch::channel(false);
                    let mut upgrade_rx = (indep.is_tcp_qmux()
                        && base_mode == TransportMode::Auto
                        && jumps.is_empty())
                        .then(|| {
                            spawn_forward_udp_upgrade_prober(
                                params.clone(), pin.clone(), registry.clone(), probe_stop_rx,
                            )
                        });
                    tokio::select! {
                        biased;
                        res = account_rx.changed() => {
                            if res.is_err() { return; }
                            adopt_account_transport(
                                &mut independent_client, &mut account_rx, &registry, &mut netmon_stop, &mut last_restored_id,
                            ).await;
                            auth_notice_emitted = false;
                            (false, false)
                        }
                        Some(udp) = async {
                            match upgrade_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            let (ok, restored) = try_publish_replacement_tracked(
                                &indep, udp.clone(), true, &account, &mut account_rx, &registry,
                            ).await;
                            last_restored_id = restored;
                            if ok {
                                maybe_spawn_standby_tcp_companion(&udp, &params);
                                independent_client = Some(udp);
                                info!("upgraded independent forwarding link back to direct UDP QUIC");
                            } else {
                                if let Some(tx) = netmon_stop.take() { let _ = tx.send(true); }
                                registry.reconnecting.store(false, Ordering::Release);
                                independent_client = None;
                                auth_notice_emitted = false;
                            }
                            (false, false)
                        }
                        stalled = wait_for_loss(&indep) => (true, stalled),
                    }
                } else {
                    if let Some(tx) = netmon_stop.take() { let _ = tx.send(true); }
                    let closed = tokio::select! {
                        biased;
                        res = account_rx.changed() => {
                            if res.is_err() { return; }
                            if let Some(prev_id) = last_restored_id.take() {
                                last_restored_id = sync_registry_from_account(
                                    prev_id, &mut account_rx, &registry,
                                    "forwarding transport resync after shell publish failed",
                                ).await;
                            }
                            false
                        }
                        _ = client.connection().closed() => true,
                    };
                    (closed, false)
                };
                if !lost {
                    continue;
                }
                if registry.master.is_none()
                    && !registry.enabled(Service::Agent)
                    && !registry.enabled(Service::X11)
                {
                    let adopted = tokio::select! {
                        biased;
                        res = account_rx.changed() => { if res.is_err() { return; } true }
                        _ = registry.wait_for_demand() => false,
                    };
                    if adopted {
                        adopt_account_transport(
                            &mut independent_client, &mut account_rx, &registry, &mut netmon_stop, &mut last_restored_id,
                        ).await;
                        continue;
                    }
                }
                if registry.forward_grant().is_some() {
                    // Brief grace so a fast primary shell reconnect binds forwards onto ONE QUIC link.
                    let adopted = tokio::select! {
                        biased;
                        res = account_rx.changed() => { if res.is_err() { return; } true }
                        _ = tokio::time::sleep(Duration::from_millis(300)) => false,
                    };
                    if adopted {
                        adopt_account_transport(
                            &mut independent_client, &mut account_rx, &registry, &mut netmon_stop, &mut last_restored_id,
                        ).await;
                        continue;
                    }
                }
                registry.reconnecting.store(true, Ordering::Release);
                let mut delay = Duration::from_millis(250);
                let mut tcp = initial_reconnect_via_tcp(force_tcp, allow_tcp_fallback, was_udp_stall);
                let next = loop {
                    let dial = dial_forwarding_transport(
                        &params, &jumps, tcp, pin.as_deref(), &registry, Duration::from_secs(20),
                    );
                    let res = tokio::select! {
                        biased;
                        res = account_rx.changed() => { if res.is_err() { return; } break None; }
                        res = dial => res,
                    };
                    match res {
                        Ok(c) => break Some(c),
                        Err(e) => {
                            if matches!(e, OxError::AuthFailed(_) | OxError::PermissionDenied(_))
                                && !auth_notice_emitted
                            {
                                registry.emit_notice(ClientNotice::error(
                                    "Forwarding reauthentication failed",
                                    e.to_string(),
                                ));
                                auth_notice_emitted = true;
                            }
                            if allow_tcp_fallback {
                                tcp = !tcp;
                            }
                            debug!(error = %e, "forwarding link reconnect failed; retrying");
                        }
                    }
                    let adopted = tokio::select! {
                        biased;
                        res = account_rx.changed() => { if res.is_err() { return; } true }
                        _ = tokio::time::sleep(delay) => false,
                    };
                    if adopted {
                        break None;
                    }
                    delay = (delay * 2).min(Duration::from_secs(10));
                };
                if let Some(c) = next {
                    let was_independent = independent_client.is_some();
                    let (ok, restored) = try_publish_replacement_tracked(
                        &client, c.clone(), was_independent, &account, &mut account_rx, &registry,
                    ).await;
                    last_restored_id = restored;
                    if ok {
                        auth_notice_emitted = false;
                        maybe_spawn_standby_tcp_companion(&c, &params);
                        registry.reconnecting.store(false, Ordering::Release);
                        independent_client = Some(c);
                    } else {
                        if let Some(tx) = netmon_stop.take() { let _ = tx.send(true); }
                        registry.reconnecting.store(false, Ordering::Release);
                        independent_client = None;
                    }
                } else {
                    adopt_account_transport(
                        &mut independent_client, &mut account_rx, &registry, &mut netmon_stop, &mut last_restored_id,
                    ).await;
                }
            }
        };
        tokio::select! { biased; _ = stop.changed() => {}, _ = run => {} }
        registry.reconnecting.store(false, Ordering::Release);
        if let Some(tx) = netmon_stop.take() {
            let _ = tx.send(true);
        }
        close_superseded_on_shutdown(&mut independent_client, &account);
    });
}

/// The dedicated forwarding connection has no shell event loop to detect blackholes.
/// Returns `true` when loss was detected by a direct-UDP stall timeout (so reconnect
/// can fail over straight to TCP `QMUX` instead of blocking on dead UDP first).
pub(crate) async fn wait_for_loss(client: &OxQuicClient) -> bool {
    let (_stop, rx) = watch::channel(false);
    let mut stalled = spawn_udp_stall_watcher(client.clone(), rx);
    tokio::select! {
        biased;
        _ = client.connection().closed() => false,
        res = stalled.changed() => {
            let was_udp_stall = res.is_ok()
                && *stalled.borrow()
                && !client.is_tcp_qmux()
                && client.connection().close_reason().is_none();
            client.close();
            was_udp_stall
        }
    }
}

#[cfg(test)]
#[path = "../forwards/recovery_regression_tests.rs"]
mod recovery_regression_tests;
#[cfg(test)]
#[path = "../forwards/recovery_race_tests.rs"]
mod recovery_race_tests;
#[cfg(test)]
#[path = "../forwards/recovery_audit6b_tests.rs"]
mod recovery_audit6b_tests;
