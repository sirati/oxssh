use super::*;

impl fmt::Debug for OxQuicServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxQuicServer")
            .field("config", &self.config)
            .finish()
    }
}

impl OxQuicServer {
    pub fn new(mut config: OxQuicServerConfig) -> Self {
        if let Some(pool) = &config.challenge_pool
            && pool.host_key_fingerprint() != config.host_key.fingerprint_sha256()
        {
            tracing::error!("disabling 0-RTT challenge pool bound to a different SSH host key");
            config.challenge_pool = None;
        }
        let multipath_hub = config
            .multipath_hub
            .clone()
            .unwrap_or_else(OxMultipathHub::spawn_default);
        let (notice_tx, _initial_rx) = broadcast::channel(64);
        let bulk_registry = multipath_hub.bulk_registry.clone();
        let relay_registry = multipath_hub.relay_registry.clone();
        Self {
            config: Arc::new(config),
            next_conn_id: multipath_hub.next_conn_id.clone(),
            multipath_hub,
            bulk_registry,
            relay_registry,
            notice_tx,
        }
    }

    /// Return the lock-free [`BulkSidecarRegistry`] owned by this server.
    pub fn bulk_registry(&self) -> &BulkSidecarRegistry {
        &self.bulk_registry
    }

    /// Authenticate and attach an incoming `oxssh-bulk/1` sidecar QUIC connection.
    ///
    /// Expects `OxMessage::BulkSidecarAuth` on the first client-initiated bi-stream,
    /// constant-time verifies `HMAC(exporter_main, exporter_sidecar)` against the
    /// single-use grant issued during `ExtensionNegotiate`, releases the pre-auth
    /// `StartupPermit`, and emits [`OxServerEvent::BulkSidecarAttached`].
    pub(crate) async fn handle_bulk_sidecar_connection(
        &self,
        registration: Arc<crate::bulk_dcid::Registration>,
        cc_bridge: Option<Arc<quinn_bulk::CcTelemetryBridge>>,
        conn: quinn::Connection,
        ddos: DdosHandle,
        permit: Option<StartupPermit>,
        event_tx: mpsc::Sender<OxServerEvent>,
    ) -> Result<()> {
        let peer_addr = conn.remote_address();
        let peer_ip = peer_addr.ip();

        let (mut auth_send, mut auth_recv) =
            tokio::time::timeout(self.config.login_grace_time, conn.accept_bi())
                .await
                .map_err(|_| OxError::Timeout("oxssh-bulk/1 auth stream timed out".into()))?
                .map_err(|e| OxError::Transport(format!("oxssh-bulk/1 accept_bi failed: {e}")))?;

        let msg = tokio::time::timeout(Duration::from_secs(10), read_message(&mut auth_recv))
            .await
            .map_err(|_| OxError::Timeout("oxssh-bulk/1 auth frame timed out".into()))??;

        // A relay leg can only deliver opaque datagrams to a previously registered
        // bulk receiver. Never emit a session or regular BulkSidecarAttached event.
        if let OxMessage::TrustedRelayOpen { ticket, .. } = msg {
            let accepted = self.relay_registry.attach(&ticket, &conn).await;
            if !accepted {
                let _ = ddos.record_auth_fail(peer_ip).await;
                return Err(OxError::AuthFailed("invalid relay leg".into()));
            }
            if let Some(p) = permit {
                p.release();
            }
            registration.enable();
            write_message(
                &mut auth_send,
                &OxMessage::ChannelResponse {
                    ok: true,
                    bound_port: None,
                    message: "relay leg + qmux-order/1".into(),
                },
            )
            .await?;
            let _ = auth_send.finish();
            return Ok(());
        }
        let (
            handshake_id,
            grant_token,
            binding_mac,
            group_id,
            max_rx_ram_bytes,
            relay_secret,
            is_qmux,
        ) = match msg {
            OxMessage::BulkSidecarAuth {
                is_qmux,
                handshake_id,
                grant_token,
                binding_mac,
                group_id,
                max_rx_ram_bytes,
                relay_secret,
            } => (
                handshake_id,
                grant_token,
                binding_mac,
                group_id,
                max_rx_ram_bytes,
                relay_secret,
                is_qmux,
            ),
            _ => {
                let _ = ddos.record_no_auth(peer_ip).await;
                let _ = write_message(
                    &mut auth_send,
                    &OxMessage::ChannelResponse {
                        ok: false,
                        bound_port: None,
                        message: "expected BulkSidecarAuth".into(),
                    },
                )
                .await;
                let _ = auth_send.finish();
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                    b"expected BulkSidecarAuth",
                );
                drop(permit);
                return Err(OxError::Protocol(
                    "unexpected oxssh-bulk/1 first message".into(),
                ));
            }
        };

        let exporter_sidecar = export_oxssh_auth_secret(&conn)?;
        let Some(verified) = self
            .bulk_registry
            .verify_and_consume(handshake_id, grant_token, exporter_sidecar, binding_mac)
            .await
        else {
            let _ = ddos.record_auth_fail(peer_ip).await;
            let _ = write_message(
                &mut auth_send,
                &OxMessage::ChannelResponse {
                    ok: false,
                    bound_port: None,
                    message: "invalid, expired, or replayed bulk sidecar grant".into(),
                },
            )
            .await;
            let _ = auth_send.finish();
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                b"bulk auth failed",
            );
            drop(permit);
            return Err(OxError::AuthFailed("bulk sidecar auth failed".into()));
        };

        let max_rx_ram_bytes = max_rx_ram_bytes.min(verified.max_rx_ram_bytes);
        if max_rx_ram_bytes < 256 * 1024 {
            return Err(OxError::Protocol("invalid sidecar RAM budget".into()));
        }
        if let Some(p) = permit {
            p.release();
        }
        let mut shutdown = verified.shutdown;
        if *shutdown.borrow() || shutdown.has_changed().is_err() {
            return Err(OxError::AuthFailed("primary connection closed".into()));
        }
        registration.enable();
        let kind = if is_qmux {
            quinn_bulk::PathKind::ReliableUnderlayMux
        } else {
            quinn_bulk::PathKind::DirectUdp
        };
        let sidecar = crate::BulkSidecarServerHandle::new(
            conn.clone(),
            kind,
            cc_bridge,
            relay_secret,
            &self.relay_registry,
        )
        .await?;
        // Reserve the backend event before acknowledging. The client's next RPC on
        // the primary connection may be received immediately on a different worker.
        event_tx
            .send(OxServerEvent::BulkSidecarAttached {
                conn_id: verified.conn_id,
                username: verified.username,
                group_id,
                sidecar,
                max_rx_ram_bytes,
            })
            .await
            .map_err(|_| OxError::Transport("bulk sidecar backend closed".into()))?;
        tokio::spawn(async move {
            tokio::select! {
                _ = shutdown.changed() => conn.close(0u32.into(), b"primary closed"),
                _ = conn.closed() => {}
            }
        });
        write_message(
            &mut auth_send,
            &OxMessage::ChannelResponse {
                ok: true,
                bound_port: None,
                message: "ok".into(),
            },
        )
        .await?;
        let _ = auth_send.finish();
        Ok(())
    }

    /// Broadcast an `OxMessage::SystemNotice` onto every active authenticated `oxssh/1`
    /// connection's control stream. Returns the number of active subscribers reached.
    pub fn broadcast_system_notice(
        &self,
        kind: SystemNoticeKind,
        message: impl Into<String>,
        scheduled_unix_secs: Option<u64>,
    ) -> usize {
        self.notice_tx
            .send(SystemNoticeEvent {
                kind,
                message: message.into(),
                scheduled_unix_secs,
            })
            .unwrap_or(0)
    }

    pub(super) fn check_nologin(&self, username: &str) -> Option<String> {
        self.config.nologin_check.as_ref().and_then(|f| f(username))
    }

    pub fn config(&self) -> &OxQuicServerConfig {
        &self.config
    }

    /// Return the lock-free [`MultipathGroupHandle`] owned by this server.
    pub fn multipath_groups(&self) -> &MultipathGroupHandle {
        self.multipath_hub.groups()
    }

    /// Return the lock-free [`OxMultipathHub`] coordinating bonded groups and stripe routers.
    pub fn multipath_hub(&self) -> &OxMultipathHub {
        &self.multipath_hub
    }

    /// Return the configured forward-secret 0-RTT [`ServerChallengePoolHandle`], if enabled.
    pub fn challenge_pool(&self) -> Option<&ServerChallengePoolHandle> {
        self.config.challenge_pool.as_ref()
    }

    /// Drive a single accepted `quinn::Connection` speaking ALPN `"oxssh/1"`.
    ///
    /// Runs `ClientHello` + anti-replay deduplication + 0-RTT / 1-RTT authentication within
    /// `login_grace_time`, releases `permit` as soon as authentication completes, and dispatches
    /// all post-auth control requests and streams into `event_tx`.
    pub async fn handle_connection(
        &self,
        conn: quinn::Connection,
        ddos: DdosHandle,
        permit: Option<StartupPermit>,
        event_tx: mpsc::Sender<OxServerEvent>,
    ) -> Result<()> {
        self.handle_connection_with_socket(conn, ddos, permit, event_tx, None)
            .await
    }
}
