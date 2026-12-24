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

    /// Close the connection with an explicit zero-code QUIC application close reason and shut
    /// down background client actors.
    pub fn close_with_reason(&self, reason: &[u8]) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.ctrl_tx.try_send(ClientControlCmd::Shutdown);
        self.conn
            .close(quinn::VarInt::from_u32(OXSSH_APP_ERR_OK), reason);
    }

    /// Close a superseded, probing, or stalled connection (`OXSSH_CLOSE_REASON_CLIENT_REPLACE`)
    /// and shut down background client actors without signaling an explicit user detach.
    pub fn close(&self) {
        self.close_with_reason(OXSSH_CLOSE_REASON_CLIENT_REPLACE);
    }

    /// Close the connection with [`OXSSH_CLOSE_REASON_CLIENT_EXIT`] and briefly flush QUIC
    /// `CONNECTION_CLOSE(0)` onto the socket before shutting down background actors (bounded at
    /// <= 25 ms so CLI exit stays instant while delivering `ApplicationClosed(0, b"client close")`
    /// cleanly to the peer).
    pub async fn close_graceful(&self) {
        let already_closed = self.conn.close_reason().is_some();
        let tx_before = self.conn.stats().udp_tx.datagrams;
        self.conn.close(
            quinn::VarInt::from_u32(OXSSH_APP_ERR_OK),
            OXSSH_CLOSE_REASON_CLIENT_EXIT,
        );
        if !already_closed {
            tokio::task::yield_now().await;
            let flush = async {
                while self.conn.stats().udp_tx.datagrams == tx_before {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
                // Give indirect relays (TCP QMUX / ProxyJump) or concurrent worker threads a brief
                // scheduling slot to push the final datagram into the OS socket buffer.
                let extra_ms = if self.is_tcp_qmux() { 5 } else { 2 };
                tokio::time::sleep(Duration::from_millis(extra_ms)).await;
            };
            let _ = tokio::time::timeout(Duration::from_millis(25), async {
                if let Some(ref endpoint) = self.endpoint {
                    tokio::select! {
                        _ = endpoint.wait_idle() => {}
                        _ = flush => {}
                    }
                } else {
                    flush.await;
                }
            })
            .await;
        }
        let _ = self.shutdown_tx.send(true);
        let _ = self.ctrl_tx.try_send(ClientControlCmd::Shutdown);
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
        || auth.forward_grant.is_some()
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
