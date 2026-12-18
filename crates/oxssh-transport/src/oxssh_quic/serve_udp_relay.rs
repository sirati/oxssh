use super::*;

/// Helper for `oxssh-server` and bastion handlers: resolve `(target_host, target_port)`, bind an
/// ephemeral UDP socket, accept the `OxUdpChannelResponder`, and relay UDP datagrams bidirectionally
/// (supporting end-to-end QUIC-over-QUIC ProxyJump and `-L udp:...`).
pub async fn serve_udp_relay(
    target_host: &str,
    target_port: u16,
    responder: OxUdpChannelResponder,
) -> Result<()> {
    let target_addr = match tokio::net::lookup_host((target_host, target_port)).await {
        Ok(mut addrs) => match addrs.next() {
            Some(a) => a,
            None => {
                responder
                    .reject(format!(
                        "no addresses resolved for {target_host}:{target_port}"
                    ))
                    .await;
                return Err(OxError::Transport(
                    "DNS resolution returned empty list".into(),
                ));
            }
        },
        Err(e) => {
            responder
                .reject(format!(
                    "DNS lookup failed for {target_host}:{target_port}: {e}"
                ))
                .await;
            return Err(OxError::Io(e));
        }
    };

    let bind_addr = if target_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let udp = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(e) => {
            responder.reject(format!("UDP bind failed: {e}")).await;
            return Err(OxError::Io(e));
        }
    };
    if let Err(e) = udp.connect(target_addr).await {
        responder
            .reject(format!("UDP connect to {target_addr} failed: {e}"))
            .await;
        return Err(OxError::Io(e));
    }

    let channel = responder.accept(None, "udp relay ready").await?;
    let (sender, mut receiver) = channel.split();
    let target_str = target_addr.to_string();
    let mut buf = vec![0u8; 65_535];

    loop {
        tokio::select! {
            biased;
            maybe_in = receiver.recv() => {
                let Some((_, payload)) = maybe_in else { break; };
                if udp.send(&payload).await.is_err() {
                    break;
                }
            }
            recv_res = udp.recv(&mut buf) => {
                match recv_res {
                    Ok(n) => {
                        if sender.send(target_str.clone(), buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    receiver.close();
    Ok(())
}

/// Re-export helper for unrestricted permissions when implementing custom server callbacks.
pub fn unrestricted_permissions() -> AuthorizedPermissions {
    default_authorized_permissions()
}

/// Re-export helper to convert a `SendStream` write error into `OxError`.
pub fn map_quic_write_error(e: quinn::WriteError) -> OxError {
    map_write_err(e)
}

#[allow(dead_code)]
pub(super) fn _assert_send_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    assert_send::<OxQuicClient>();
    assert_sync::<OxQuicClient>();
    assert_send::<OxQuicServer>();
    assert_sync::<OxQuicServer>();
    assert_send::<OxByteStream>();
    assert_send::<OxSessionStream>();
    assert_send::<OxUdpChannel>();
}
