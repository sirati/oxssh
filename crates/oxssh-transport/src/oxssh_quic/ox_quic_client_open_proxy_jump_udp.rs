use super::*;

impl OxQuicClient {
    /// Open a QUIC-over-QUIC UDP ProxyJump relay through this bastion to `(target_host, target_port)`.
    ///
    /// Creates a local loopback UDP socket that forwards datagrams end-to-end through this
    /// connection's `ProxyJumpUdpOpen` channel using QUIC datagrams (with reliable stream fallback
    /// for packets larger than `max_datagram_size`).
    pub async fn open_proxy_jump_udp(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<OxProxyJumpUdpRelay> {
        let channel_id = self.next_udp_channel_id.fetch_add(1, Ordering::Relaxed);
        let (send, recv, _) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::ProxyJumpUdpOpen {
                    channel_id,
                    target_host: target_host.to_owned(),
                    target_port,
                },
            )
            .await?;

        let udp_channel = OxUdpChannel::spawn(
            channel_id,
            None,
            self.conn.clone(),
            self.demux.clone(),
            send,
            recv,
            Some(self.socket_rx.clone()),
        )
        .await?;

        let local_sock =
            UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let local_addr = local_sock.local_addr()?;

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let (udp_sender, mut udp_receiver) = udp_channel.split();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            let mut active_peer: Option<SocketAddr> = None;

            loop {
                tokio::select! {
                    biased;
                    res = stop_rx.changed() => {
                        if res.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    recv_res = local_sock.recv_from(&mut buf) => {
                        match recv_res {
                            Ok((n, peer)) => {
                                active_peer = Some(peer);
                                if let Err(e) = udp_sender.send("", buf[..n].to_vec()).await {
                                    debug!(channel_id, error = %e, "proxy_jump_udp send failed");
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    maybe_dgram = udp_receiver.recv() => {
                        let Some((_, payload)) = maybe_dgram else { break; };
                        if let Some(peer) = active_peer {
                            let _ = local_sock.send_to(&payload, peer).await;
                        }
                    }
                }
            }
            udp_receiver.close();
        });

        Ok(OxProxyJumpUdpRelay {
            local_addr,
            channel_id,
            stop_tx,
        })
    }

    /// Close the connection and shut down background client actors cleanly.
    pub fn close(&self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.ctrl_tx.try_send(ClientControlCmd::Shutdown);
        self.conn
            .close(quinn::VarInt::from_u32(OXSSH_APP_ERR_OK), b"client close");
    }
}

// ============================================================================
// Client Authentication Sequence Helper (PublicKeyProbe -> PublicKey, Cert, Password, Kbd)
// ============================================================================

pub(super) fn ox_auth_has_1rtt_fallback(auth: &OxAuthConfig) -> bool {
    (auth.pubkey_auth
        && (!auth.in_memory_keys.is_empty() || !auth.identity_files.is_empty() || auth.try_agent))
        || (auth.password_auth && (auth.password.is_some() || auth.password_provider.is_some()))
        || (auth.kbd_interactive_auth && auth.kbd_interactive_handler.is_some())
        || auth.session_resume.is_some()
}

pub(super) fn describe_ox_agent_spec(spec: &AgentConnectSpec) -> String {
    match spec {
        AgentConnectSpec::Env => {
            std::env::var("SSH_AUTH_SOCK").unwrap_or_else(|_| "SSH_AUTH_SOCK (unset)".into())
        }
        AgentConnectSpec::Path(p) => p.display().to_string(),
        AgentConnectSpec::Custom(_) => "<custom agent>".into(),
    }
}
