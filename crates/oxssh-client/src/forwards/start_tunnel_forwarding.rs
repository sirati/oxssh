use super::*;

/// Start X11 forwarding (`-X` / `-Y`), connecting incoming server X11 channels to the local X11 display.
pub async fn start_x11_forwarding(
    transport: &ClientTransport,
    cfg: &X11ForwardConfig,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<()> {
    let display = cfg.display.clone();
    match transport {
        ClientTransport::OxQuic(client) => {
            let mut rx = client
                .request_x11_forwarding(
                    cfg.single_connection,
                    &cfg.auth_protocol,
                    &cfg.auth_cookie,
                    cfg.screen_number,
                )
                .await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        maybe_ch = rx.recv() => {
                            let Some(ch) = maybe_ch else { break; };
                            let disp = display.clone();
                            tokio::spawn(async move {
                                match connect_local_x11(&disp).await {
                                    Ok(local) => {
                                        let _ = pump_forwarded_stream(local, ForwardedStream::OxQuic(ch.stream)).await;
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "X11 local display connect failed");
                                    }
                                }
                            });
                        }
                    }
                }
            });
            Ok(())
        }
        ClientTransport::Ssh2(client) => {
            let mut rx = client.register_x11_receiver().await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        res = stop_rx.changed() => {
                            if res.is_err() || *stop_rx.borrow() {
                                break;
                            }
                        }
                        maybe_ch = rx.recv() => {
                            let Some(ch) = maybe_ch else { break; };
                            let disp = display.clone();
                            tokio::spawn(async move {
                                match connect_local_x11(&disp).await {
                                    Ok(local) => {
                                        let _ = pump_forwarded_stream(local, ForwardedStream::Ssh2(ch.stream)).await;
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "SSH2 X11 local display connect failed");
                                    }
                                }
                            });
                        }
                    }
                }
            });
            Ok(())
        }
        ClientTransport::Ssh3(_) => Err(OxError::Unsupported(
            "X11 forwarding is not supported over SSH3".into(),
        )),
    }
}

/// Start TUN/TAP Layer 3/2 VPN forwarding (`-w local:remote`) between [`oxssh_platform::tunnel::AsyncTunnel`]
/// and [`oxssh_transport::OxTunnelChannel`].
///
/// Returns the local OS tunnel interface name (e.g. `tun0`, `utun3`, `tap0`).
pub async fn start_tunnel_forwarding(
    transport: &ClientTransport,
    mode: TunnelMode,
    local_unit: Option<u32>,
    remote_unit: Option<u32>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<String> {
    let ClientTransport::OxQuic(client) = transport else {
        return Err(OxError::Unsupported(
            "TUN/TAP forwarding (-w) requires native OxSSH QUIC (oxssh/1) transport".into(),
        ));
    };

    let mut local_tun = open_tunnel(mode, local_unit)?;
    let iface_name = local_tun.name().to_owned();
    let ox_tunnel = client.open_tunnel(mode, remote_unit).await?;
    let (mut quic_send, mut quic_recv) = ox_tunnel.split();

    // Split QUIC stream reading/writing into dedicated non-cancelled tasks so
    // `read_message` / `write_message` are never cancelled mid-frame in `select!`.
    let (to_remote_tx, mut to_remote_rx) = mpsc::channel::<Vec<u8>>(256);
    let (from_remote_tx, mut from_remote_rx) = mpsc::channel::<Vec<u8>>(256);

    tokio::spawn(async move {
        while let Some(payload) = to_remote_rx.recv().await {
            if write_message(&mut quic_send, &OxMessage::TunnelPacket { payload })
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = quic_send.finish();
    });

    tokio::spawn(async move {
        loop {
            match read_message(&mut quic_recv).await {
                Ok(OxMessage::TunnelPacket { payload }) => {
                    if from_remote_tx.send(payload).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    });

    let iface_log = iface_name.clone();
    tokio::spawn(async move {
        let mut read_buf = vec![0u8; 65_536];
        loop {
            tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                pkt_res = local_tun.read_packet_into(&mut read_buf) => {
                    match pkt_res {
                        Ok(n) if n > 0 => {
                            if to_remote_tx.try_send(read_buf[..n].to_vec()).is_err()
                                && to_remote_tx.is_closed()
                            {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            warn!(iface = %iface_log, error = %e, "TUN read failed");
                            break;
                        }
                    }
                }
                maybe_in = from_remote_rx.recv() => {
                    let Some(pkt) = maybe_in else { break; };
                    if let Err(e) = local_tun.write_packet(&pkt).await {
                        warn!(iface = %iface_log, error = %e, "TUN write failed");
                        break;
                    }
                }
            }
        }
    });

    Ok(iface_name)
}
