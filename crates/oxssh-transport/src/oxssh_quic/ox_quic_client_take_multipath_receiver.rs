use super::*;

impl OxQuicClient {
    /// Take the ordered receiver of [`DeliveredFrame`]s reassembled across all bonded paths.
    pub async fn take_multipath_receiver(&self) -> Result<Option<mpsc::Receiver<DeliveredFrame>>> {
        ask(&self.ctrl_tx, |reply| {
            ClientControlCmd::TakeMultipathReceiver { reply }
        })
        .await
    }

    // ---- Single-Use Forward-Secret 0-RTT Challenge Pool Replenishment ----

    /// Register this device's host-scoped binding key and request up to `count` single-use
    /// forward-secret 0-RTT challenges from the server on the authenticated control stream.
    ///
    /// Returns `(host_key_fingerprint, challenges)` suitable for persisting in
    /// [`oxssh_crypto::ClientChallengeVault`].
    pub async fn request_zero_rtt_challenges(
        &self,
        client_device_binding: [u8; 32],
        count: u8,
    ) -> Result<(String, Vec<IssuedChallengeWire>)> {
        ask(&self.ctrl_tx, |reply| {
            ClientControlCmd::RequestZeroRttChallenges {
                client_device_binding,
                count,
                reply,
            }
        })
        .await?
    }

    /// Request fresh in-memory, session-scoped forward-secret 0-RTT reconnect challenges strictly
    /// bound to `(username, session_id)` over a dedicated QUIC bidirectional stream.
    ///
    /// Using a dedicated bi-stream preserves 100% wire backwards compatibility with older servers
    /// (which cleanly reject the unknown stream header without disturbing the control stream).
    pub async fn request_session_zero_rtt_challenges(
        &self,
        session_id: SessionId,
        resume_secret: &ResumeSecret,
        client_device_binding: [u8; 32],
        requested_count: u8,
    ) -> Result<(String, [u8; 32], Vec<IssuedChallengeWire>)> {
        const RPC_TIMEOUT: Duration = Duration::from_secs(5);
        let (mut send, mut recv) = tokio::time::timeout(RPC_TIMEOUT, self.conn.open_bi())
            .await
            .map_err(|_| {
                OxError::Timeout("timed out opening session 0-RTT challenge stream".into())
            })?
            .map_err(|e| {
                OxError::Transport(format!(
                    "failed to open session 0-RTT challenge stream: {e}"
                ))
            })?;
        set_stream_priority(&send, StreamPriority::Control);

        let req = OxMessage::ZeroRttSessionChallengeRequest {
            session_id,
            resume_secret: resume_secret.clone(),
            client_device_binding,
            requested_count,
        };
        tokio::time::timeout(RPC_TIMEOUT, write_message(&mut send, &req))
            .await
            .map_err(|_| {
                OxError::Timeout("timed out writing ZeroRttSessionChallengeRequest".into())
            })??;
        let _ = send.finish();

        let reply = tokio::time::timeout(RPC_TIMEOUT, read_message(&mut recv))
            .await
            .map_err(|_| {
                OxError::Timeout("timed out reading ZeroRttSessionChallengeReplenish".into())
            })??;

        match reply {
            OxMessage::ZeroRttSessionChallengeReplenish {
                session_id: resp_sid,
                host_key_fingerprint,
                server_x25519_pub,
                challenges,
            } => {
                if resp_sid != session_id {
                    return Err(OxError::Protocol(
                        "server ZeroRttSessionChallengeReplenish session_id mismatch".into(),
                    ));
                }
                Ok((host_key_fingerprint, server_x25519_pub, challenges))
            }
            OxMessage::ErrorNotice { message, .. } => Err(OxError::AuthFailed(message)),
            OxMessage::ChannelResponse {
                ok: false, message, ..
            } => Err(OxError::Unsupported(message)),
            other => Err(OxError::Protocol(format!(
                "expected ZeroRttSessionChallengeReplenish, got {other:?}"
            ))),
        }
    }

    /// Attach an arbitrary lifetime guard (such as a `udpmux` supervisor group or upstream
    /// ProxyJump bastion relay) so it stays alive until this client closes.
    pub async fn attach_keep_alive(&self, guard: Arc<dyn Any + Send + Sync>) {
        let _ = self
            .ctrl_tx
            .send(ClientControlCmd::AttachKeepAlive { guard })
            .await;
    }

    /// Proactively migrate the client's local QUIC UDP socket to `new_addr` (e.g. Wi-Fi <-> 5G).
    pub async fn migrate_local_socket(&self, new_addr: SocketAddr) -> Result<SocketAddr> {
        ask(&self.ctrl_tx, |reply| ClientControlCmd::MigrateSocket {
            new_addr,
            reply,
        })
        .await?
    }

    /// Send an application-level Ping on the control stream and measure RTT to Pong.
    pub async fn ping(&self) -> Result<Duration> {
        ask(&self.ctrl_tx, |reply| ClientControlCmd::Ping { reply }).await?
    }

    /// Send an unreliable QUIC datagram Ping and measure RTT to the echoed datagram Pong
    /// (zero writes onto the reliable ordered `ctrl_send` stream).
    pub(crate) async fn ping_datagram(&self) -> Result<Duration> {
        self.demux.ping().await
    }

    /// Send explicit wire-loss / redundancy feedback to the server on the control stream.
    pub async fn send_redundancy_feedback(
        &self,
        raw_loss_ppm: u32,
        recommended_factor: u8,
    ) -> Result<()> {
        self.ctrl_tx
            .send(ClientControlCmd::SendRedundancyFeedback {
                raw_loss_ppm,
                recommended_factor,
            })
            .await
            .map_err(|_| OxError::ActorClosed("oxssh/1 control actor closed".into()))
    }

    /// Send dummy keystroke timing chaff padding on the control stream.
    pub async fn send_keystroke_chaff(&self, padding: Vec<u8>) -> Result<()> {
        self.ctrl_tx
            .send(ClientControlCmd::SendKeystrokeChaff { padding })
            .await
            .map_err(|_| OxError::ActorClosed("oxssh/1 control actor closed".into()))
    }

    // ---- Post-Auth Extension Negotiation, Bulk Sidecar (`oxssh-bulk/1`), Rich Transport & Trusted Relay ----

    /// Export a 32-byte E2E bulk encryption secret (`EXPORTER-oxbulk-e2e-v1`) bound to this TLS 1.3 session.
    pub fn export_bulk_e2e_secret(&self) -> Result<[u8; 32]> {
        let mut out = [0u8; 32];
        self.conn
            .export_keying_material(&mut out, quinn_bulk::EXPORTER_E2E_LABEL.as_bytes(), &[])
            .map_err(|_| OxError::Crypto("TLS 1.3 bulk E2E exporter unavailable".into()))?;
        Ok(out)
    }

    /// SHA-256 fingerprint of the authenticated peer's leaf TLS certificate.
    pub fn peer_leaf_cert_sha256(&self) -> Result<[u8; 32]> {
        peer_leaf_cert_sha256(&self.conn)
    }

    /// Negotiate optional post-auth extensions (`"bulk-transport/1"`, `"app-transport/1"`,
    /// `"trusted-proxy/1"`) on a dedicated bi-stream.
    ///
    /// Strictly backwards-compatible: if an older `oxsshd` resets this bi-stream on the
    /// unknown enum tag, this returns an empty [`NegotiatedExtensions`] cleanly without
    /// disturbing the primary `oxssh/1` connection.
    pub async fn negotiate_extensions(&self, requested: &[&str]) -> Result<NegotiatedExtensions> {
        const EXT_TIMEOUT: Duration = Duration::from_secs(5);
        let probe = async {
            let Ok((mut send, mut recv)) = self.conn.open_bi().await else {
                return NegotiatedExtensions::default();
            };
            set_stream_priority(&send, StreamPriority::Control);
            probe_extensions(&mut send, &mut recv, requested).await
        };
        Ok(tokio::time::timeout(EXT_TIMEOUT, probe)
            .await
            .unwrap_or_default())
    }

    /// Dial and cryptographically bind a dedicated `oxssh-bulk/1` QUIC sidecar connection to
    /// this authenticated primary `oxssh/1` session using a server-issued [`BulkSidecarGrantWire`].
    ///
    /// Uses pinned leaf-certificate SHA-256 verification (zero host-key re-prompt, zero MITM risk),
    /// `quinn_bulk::BulkTransportConfig` (`LossTolerantBbrFactory` + 8 MiB datagram buffers +
    /// ACK coalescing), and `HMAC(exporter_main, exporter_sidecar)` channel binding.
    pub async fn open_bulk_sidecar(
        &self,
        grant: &BulkSidecarGrantWire,
        max_rx_ram_bytes: u64,
        interactive_coexistence: bool,
        require_post_quantum: bool,
    ) -> Result<BulkSidecarClientHandle> {
        self.open_bulk_sidecar_with_companion(
            grant,
            max_rx_ram_bytes,
            interactive_coexistence,
            require_post_quantum,
            true,
        )
        .await
    }

    /// Keep a warm TCP backup on the primary session without necessarily
    /// striping this transfer onto the same bottleneck a second time.
    pub async fn open_bulk_sidecar_with_companion(
        &self,
        grant: &BulkSidecarGrantWire,
        max_rx_ram_bytes: u64,
        interactive_coexistence: bool,
        require_post_quantum: bool,
        use_companion: bool,
    ) -> Result<BulkSidecarClientHandle> {
        let mut group_id = [0; 16];
        group_id.copy_from_slice(&grant.grant_token[..16]);
        let negotiated_ram = max_rx_ram_bytes.min(grant.max_rx_ram_bytes);
        if negotiated_ram < 256 * 1024 {
            return Err(OxError::Unsupported(
                "bulk receive budget below 256 KiB".into(),
            ));
        }
        let mut primary = self
            .open_bulk_path(
                grant,
                group_id,
                negotiated_ram,
                interactive_coexistence,
                require_post_quantum,
                None,
            )
            .await?;
        if primary.has_relay() {
            return Ok(primary);
        }

        // Authenticate each additional path with a fresh single-use grant. Sequential
        // attachment gives both endpoints the same path indices without a reorder RPC.
        let siblings = self.bonded_sibling_paths_rx.borrow().clone();
        let include_tcp = use_companion
            || self.is_tcp_qmux()
            || matches!(
                self.multipath_policy(),
                SplitPolicy::EqualSplit | SplitPolicy::Weighted(_)
            );
        for path in siblings
            .iter()
            .filter(|s| {
                (include_tcp || !s.info.is_tcp_companion) && s.conn.close_reason().is_none()
            })
            .take(7)
        {
            let Ok(ext) = self.negotiate_extensions(&[EXT_BULK_TRANSPORT_V1]).await else {
                continue;
            };
            let Some(grant) = ext
                .bulk_grant
                .filter(|g| g.max_rx_ram_bytes >= negotiated_ram)
            else {
                continue;
            };
            match self
                .open_bulk_path(
                    &grant,
                    group_id,
                    negotiated_ram,
                    interactive_coexistence,
                    require_post_quantum,
                    Some(path),
                )
                .await
            {
                Ok(sidecar) => primary.siblings.push(sidecar),
                Err(e) => debug!(error = %e, "could not attach optional bulk sibling"),
            }
        }
        Ok(primary)
    }
}
