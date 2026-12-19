use super::*;
use std::sync::atomic::Ordering;

// A shell resume authenticates only that shell, never other channels. Keep
// ControlMaster and forwarding on an account-authenticated connection.
pub(super) fn account_params(p: &mut ConnectParams) {
    p.handshake_id = None;
    p.prebuilt_zero_rtt_envelope = None;
    p.forward_secret_zero_rtt_envelopes = None;
    p.zero_rtt = None;
    p.auth.session_resume = None;
    p.auth.batch_mode = true;
    p.auth.password_provider = None;
    p.auth.passphrase_provider = None;
    p.auth.kbd_interactive_handler = None;
    p.auth.kbd_interactive_auth = false;
    p.quic_host_key_prompt = None;
    p.ssh2_host_key_prompt = None;
}

pub(super) fn supervise(
    mut params: ConnectParams,
    mut jumps: Vec<JumpConnectSpec>,
    registry: ForwardRegistryHandle,
    account: watch::Sender<ClientTransport>,
    stop: watch::Receiver<bool>,
) {
    use oxssh_platform::inventory::Service;
    account_params(&mut params);
    for hop in &mut jumps {
        account_params(&mut hop.params);
    }
    let use_mux = params.transport_mode == TransportMode::QuicOverUdpMux;
    let fallback = params.tcp_companion != TcpCompanionMode::No;
    let mut shutdown = stop;
    tokio::spawn(async move {
        let run = async {
            let mut independent = false;
            loop {
                let current = account.borrow().clone();
                let Some(client) = current.as_ox_quic() else {
                    return;
                };
                if independent {
                    wait_for_loss(client).await;
                } else {
                    client.connection().closed().await;
                }
                independent = true;
                if registry.master.is_none()
                    && !registry.enabled(Service::Agent)
                    && !registry.enabled(Service::X11)
                {
                    registry.wait_for_demand().await;
                }
                registry.reconnecting.store(true, Ordering::Release);
                let mut delay = Duration::from_millis(250);
                let mut tcp = use_mux || client.is_tcp_qmux();
                let mut reported = false;
                let next = loop {
                    params.transport_mode = if tcp {
                        TransportMode::QuicOverUdpMux
                    } else {
                        TransportMode::Quic
                    };
                    let connect = async {
                        if jumps.is_empty() {
                            HandshakeRacer::connect(params.clone()).await
                        } else {
                            HandshakeRacer::connect_with_proxy_jump(&jumps, params.clone()).await
                        }
                    };
                    match tokio::time::timeout(Duration::from_secs(20), connect).await {
                        Ok(Ok(RacedConnection::OxQuic(c))) => break ClientTransport::OxQuic(c),
                        Ok(Ok(other)) => ClientTransport::from(other).close(),
                        _ => {}
                    }
                    if !reported {
                        let _ = write_local_stderr(b"\r\n[oxssh: forwarding connection unavailable, retrying account authentication]\r\n");
                        reported = true;
                    }
                    if fallback && !use_mux {
                        tcp = !tcp;
                    }
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(10));
                };
                account.send_replace(next.clone());
                if let Err(e) = registry.replace_transport(next.clone()).await {
                    let _ = write_local_stderr(format!("\r\n[oxssh: {e}]\r\n").as_bytes());
                }
                registry.reconnecting.store(false, Ordering::Release);
            }
        };
        tokio::select! { biased; _ = shutdown.changed()=>{}, _ = run=>{} }
    });
}

/// The dedicated forwarding connection has no shell event loop to detect
/// blackholes. Use the same health test instead of waiting for QUIC idle expiry.
pub(super) async fn wait_for_loss(client: &OxQuicClient) {
    let (_stop, rx) = watch::channel(false);
    let mut stalled = spawn_udp_stall_watcher(client.clone(), rx);
    tokio::select! {
        _=client.connection().closed()=>{}
        _=stalled.changed()=>client.close(),
    }
}
