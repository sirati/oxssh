use super::*;

impl OxQuicClient {
    pub(super) async fn open_bulk_path(
        &self,
        grant: &BulkSidecarGrantWire,
        group_id: [u8; 16],
        max_rx_ram_bytes: u64,
        interactive_coexistence: bool,
        require_post_quantum: bool,
        sibling: Option<&BondedPathSnapshot>,
    ) -> Result<BulkSidecarClientHandle> {
        const SIDECAR_TIMEOUT: Duration = Duration::from_secs(10);
        if grant.handshake_id != self.handshake_id.0 {
            return Err(OxError::Protocol(
                "bulk grant belongs to another handshake".into(),
            ));
        }
        let (path, endpoint, is_qmux) = match sibling {
            None => (&self.conn, &self.endpoint, self.is_tcp_qmux()),
            Some(s) => (
                &s.conn,
                &s.endpoint,
                s.info.transport_kind == OxTransportKind::TcpQmux,
            ),
        };
        let cert_sha256 = peer_leaf_cert_sha256(path)?;
        let tls_cfg = build_pinned_client_tls_config_with_pq(
            cert_sha256,
            vec![ALPN_OXSSH_BULK_V1.to_vec()],
            require_post_quantum,
        )?;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| OxError::Crypto(format!("bulk sidecar TLS config failed: {e}")))?;

        let rtt_hint = path.rtt().max(Duration::from_millis(10));
        let path_kind = if is_qmux {
            quinn_bulk::PathKind::ReliableUnderlayMux
        } else {
            quinn_bulk::PathKind::DirectUdp
        };
        let delay_mode = if interactive_coexistence {
            quinn_bulk::DelayTargetMode::InteractiveCoexistence
        } else {
            quinn_bulk::DelayTargetMode::Throughput
        };
        let mut mtu_upper = if is_qmux {
            1350
        } else {
            quinn_bulk::BULK_MTU_UPPER_BOUND
        };
        if grant.max_datagram_bytes > 0 {
            mtu_upper = mtu_upper.min(grant.max_datagram_bytes.max(quinn_bulk::BULK_INITIAL_MTU));
        }

        let ram = max_rx_ram_bytes.min(512 * 1024 * 1024) as usize;
        let budget = quinn_bulk::MemoryBudget::new(ram, ram);
        let (transport_cfg, cc_telemetry) = quinn_bulk::BulkTransportConfig::new(rtt_hint, budget)
            .with_path_kind(path_kind)
            .with_delay_target(delay_mode)
            .with_mtu_upper_bound(mtu_upper)
            .build();
        let registration = crate::bulk_dcid::Registration::new(match sibling {
            None => self.adaptive_socket(),
            Some(path) => path.socket.clone(),
        });
        registration.enable();
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(crate::bulk_dcid::Client(
            Arc::new(quic_crypto),
            registration,
        )));
        let token = grant.grant_token;
        client_cfg.initial_dst_cid_provider(Arc::new(move || {
            crate::bulk_sidecar::initial_bulk_cid(&token, is_qmux, interactive_coexistence)
        }));
        client_cfg.transport_config(Arc::new(transport_cfg));

        let remote_addr = path.remote_address();
        // Keep the authenticated route, including the NAT binding and ProxyJump.
        // Never dial a direct socket to a logical address behind an intermediary.
        let dial_ep = endpoint.as_ref().ok_or_else(|| {
            OxError::Unsupported("bulk sidecar requires the authenticated QUIC endpoint".into())
        })?;

        let connecting = dial_ep
            .connect_with(client_cfg, remote_addr, "oxssh-bulk")
            .map_err(|e| OxError::Transport(format!("bulk sidecar dial failed: {e}")))?;
        let sidecar_conn = tokio::time::timeout(SIDECAR_TIMEOUT, connecting)
            .await
            .map_err(|_| OxError::Timeout("timed out connecting oxssh-bulk/1 sidecar".into()))?
            .map_err(|e| OxError::Transport(format!("oxssh-bulk/1 handshake failed: {e}")))?;

        if negotiated_alpn(&sidecar_conn).as_deref() != Some(ALPN_OXSSH_BULK_V1) {
            sidecar_conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                b"unexpected sidecar ALPN",
            );
            return Err(OxError::Protocol(
                "server did not negotiate oxssh-bulk/1 ALPN on sidecar".into(),
            ));
        }

        let exporter_main = export_oxssh_auth_secret(&self.conn)?;
        let exporter_sidecar = export_oxssh_auth_secret(&sidecar_conn)?;
        let binding_mac = compute_bulk_binding_mac(
            &exporter_main,
            &exporter_sidecar,
            &grant.handshake_id,
            &grant.grant_token,
        );

        let (mut auth_send, mut auth_recv) =
            tokio::time::timeout(SIDECAR_TIMEOUT, sidecar_conn.open_bi())
                .await
                .map_err(|_| OxError::Timeout("timed out opening bulk auth stream".into()))?
                .map_err(|e| OxError::Transport(format!("failed opening bulk auth stream: {e}")))?;
        set_stream_priority(&auth_send, StreamPriority::Control);

        let relay = if sibling.is_none() {
            self.prepare_trusted_relay(require_post_quantum).await
        } else {
            None
        };
        write_message(
            &mut auth_send,
            &OxMessage::BulkSidecarAuth {
                is_qmux,
                group_id,
                max_rx_ram_bytes,
                relay_secret: relay.as_ref().map(|r| r.secret),
                handshake_id: grant.handshake_id,
                grant_token: grant.grant_token,
                binding_mac,
            },
        )
        .await?;
        let _ = auth_send.finish();

        let reply = tokio::time::timeout(SIDECAR_TIMEOUT, read_message(&mut auth_recv))
            .await
            .map_err(|_| OxError::Timeout("timed out reading BulkSidecarAuth reply".into()))??;

        match reply {
            OxMessage::ChannelResponse { ok: true, .. } => Ok(BulkSidecarClientHandle::new(
                sidecar_conn,
                Some(dial_ep.clone()),
                path_kind,
                cc_telemetry,
                max_rx_ram_bytes,
                grant.max_datagram_bytes,
            )
            .with_relay(relay)
            .await),
            OxMessage::ChannelResponse {
                ok: false, message, ..
            } => {
                sidecar_conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    b"bulk auth rejected",
                );
                Err(OxError::AuthFailed(format!(
                    "oxssh-bulk/1 sidecar auth rejected: {message}"
                )))
            }
            other => {
                sidecar_conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                    b"unexpected bulk auth reply",
                );
                Err(OxError::Protocol(format!(
                    "unexpected BulkSidecarAuth reply: {other:?}"
                )))
            }
        }
    }

    /// Open a dedicated `OxAppTransport v1` rich-transport bi-stream (`mode = 1` SPLICE or
    /// `mode = 2` Deliver) and await the server's [`OxMessage::RichTransportAck`].
    pub async fn open_rich_transport(
        &self,
        mode: u8,
        max_rx_ram: u64,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, u64)> {
        const RPC_TIMEOUT: Duration = Duration::from_secs(10);
        let (mut send, mut recv) = tokio::time::timeout(RPC_TIMEOUT, self.conn.open_bi())
            .await
            .map_err(|_| OxError::Timeout("timed out opening RichTransportOpen stream".into()))?
            .map_err(|e| {
                OxError::Transport(format!("failed opening rich transport stream: {e}"))
            })?;
        set_stream_priority(&send, StreamPriority::Shell);

        write_message(
            &mut send,
            &OxMessage::RichTransportOpen { mode, max_rx_ram },
        )
        .await?;
        let reply = tokio::time::timeout(RPC_TIMEOUT, read_message(&mut recv))
            .await
            .map_err(|_| OxError::Timeout("timed out awaiting RichTransportAck".into()))??;
        match reply {
            OxMessage::RichTransportAck {
                accepted: true,
                max_rx_ram: srv_ram,
                ..
            } => Ok((send, recv, srv_ram)),
            OxMessage::RichTransportAck {
                accepted: false,
                message,
                ..
            } => Err(OxError::Unsupported(message)),
            other => Err(OxError::Protocol(format!(
                "expected RichTransportAck, got {other:?}"
            ))),
        }
    }

    /// Open an opt-in `TrustedProxyJump` custody relay control bi-stream toward
    /// `(target_host, target_port)` on a jump host configured with `PermitBulkRelay yes`.
    pub async fn open_trusted_relay(
        &self,
        transfer_id: u32,
        target_host: &str,
        target_port: u16,
        ticket: Vec<u8>,
        custody_ram_bytes: u64,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, u64)> {
        const RPC_TIMEOUT: Duration = Duration::from_secs(10);
        let (mut send, mut recv) = tokio::time::timeout(RPC_TIMEOUT, self.conn.open_bi())
            .await
            .map_err(|_| OxError::Timeout("timed out opening TrustedRelayOpen stream".into()))?
            .map_err(|e| OxError::Transport(format!("failed opening trusted relay stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Bulk);

        write_message(
            &mut send,
            &OxMessage::TrustedRelayOpen {
                transfer_id,
                target_host: target_host.to_owned(),
                target_port,
                ticket,
                custody_ram_bytes,
            },
        )
        .await?;
        let reply = tokio::time::timeout(RPC_TIMEOUT, read_message(&mut recv))
            .await
            .map_err(|_| OxError::Timeout("timed out awaiting TrustedRelayAck".into()))??;
        match reply {
            OxMessage::TrustedRelayAck {
                accepted: true,
                custody_ram_bytes: granted_ram,
                ..
            } if (256 * 1024..=custody_ram_bytes).contains(&granted_ram) => {
                Ok((send, recv, granted_ram))
            }
            OxMessage::TrustedRelayAck { accepted: true, .. } => {
                Err(OxError::Protocol("invalid relay custody grant".into()))
            }
            OxMessage::TrustedRelayAck {
                accepted: false,
                message,
                ..
            } => Err(OxError::PermissionDenied(message)),
            other => Err(OxError::Protocol(format!(
                "expected TrustedRelayAck, got {other:?}"
            ))),
        }
    }
}
