use super::*;

impl ExtensionNegotiateAnswer {
    pub fn empty() -> Self {
        Self {
            supported: Vec::new(),
            max_rx_ram_bytes: 0,
            max_datagram_bytes: 0,
        }
    }
}

// Quinn chooses TransportConfig before it knows the negotiated ALPN. Use
// a random-looking, single-grant lookup hint in the original Initial DCID,
// including after a stateless Retry. A hit changes only congestion settings.
// Admission always requires the full exporter MAC on the encrypted channel.
pub(super) fn profile_digest(token: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("oxssh-bulk/1 original destination CID profile", token)
}

pub(super) fn profile_index(token: &[u8; 32]) -> [u8; 12] {
    profile_digest(token)[..12]
        .try_into()
        .expect("96 bit index")
}

pub(crate) fn initial_bulk_cid(
    token: &[u8; 32],
    is_qmux: bool,
    interactive: bool,
) -> quinn_proto::ConnectionId {
    let digest = profile_digest(token);
    let mut cid: [u8; 20] = rand::random();
    cid[..12].copy_from_slice(&digest[..12]);
    let flags = u8::from(is_qmux) | (u8::from(interactive) << 1);
    cid[12] = (cid[12] & !3) | ((digest[12] ^ flags) & 3);
    quinn_proto::ConnectionId::new(&cid)
}

impl std::fmt::Debug for BulkSidecarRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BulkSidecarRegistry").finish()
    }
}

impl BulkSidecarRegistry {
    /// Spawn a new single-owner grant registry actor with [`DEFAULT_BULK_GRANT_TTL`].
    pub fn spawn() -> Self {
        Self::spawn_with_ttl(DEFAULT_BULK_GRANT_TTL)
    }

    /// Spawn a grant registry actor with a custom grant TTL.
    pub fn spawn_with_ttl(ttl: Duration) -> Self {
        let (tx, mut rx) = mpsc::channel::<RegistryCmd>(256);
        tokio::spawn(async move {
            let mut pending: HashMap<[u8; 12], PendingBulkGrant> = HashMap::new();
            while let Some(cmd) = rx.recv().await {
                let now = Instant::now();
                // Keep untrusted Initial lookups O(1), including misses.
                if let RegistryCmd::Profile {
                    index,
                    flags,
                    reply,
                } = cmd
                {
                    let profile = pending
                        .get(&index)
                        .filter(|entry| entry.expires_at > now)
                        .map(|entry| {
                            let flags = flags ^ profile_digest(&entry.grant_token)[12];
                            let ram = entry.max_rx_ram_bytes.min(512 << 20) as usize;
                            let mut config = quinn_bulk::BulkTransportConfig::new(
                                entry.rtt,
                                quinn_bulk::MemoryBudget::new(ram, ram),
                            );
                            if flags & 1 != 0 {
                                config = config
                                    .with_path_kind(quinn_bulk::PathKind::ReliableUnderlayMux)
                                    .with_mtu_upper_bound(1350);
                            }
                            if flags & 2 != 0 {
                                config = config.with_delay_target(
                                    quinn_bulk::DelayTargetMode::InteractiveCoexistence,
                                );
                            }
                            config
                        });
                    let _ = reply.send(profile);
                    continue;
                }
                pending.retain(|_, g| {
                    g.expires_at > now && !*g.shutdown.borrow() && g.shutdown.has_changed().is_ok()
                });

                match cmd {
                    RegistryCmd::Profile { .. } => unreachable!(),
                    RegistryCmd::Issue {
                        rtt,
                        shutdown,
                        conn_id,
                        handshake_id,
                        exporter_main,
                        username,
                        peer_addr,
                        max_rx_ram_bytes,
                        max_datagram_bytes,
                        reply,
                    } => {
                        if pending.len() >= MAX_PENDING_BULK_GRANTS {
                            // Evict the soonest-expiring grant so active sessions never wedge.
                            if let Some(oldest_key) = pending
                                .iter()
                                .min_by_key(|(_, g)| g.expires_at)
                                .map(|(k, _)| *k)
                            {
                                pending.remove(&oldest_key);
                            }
                        }
                        let mut grant_token = [0u8; 32];
                        rand::rng().fill_bytes(&mut grant_token);
                        pending.insert(
                            profile_index(&grant_token),
                            PendingBulkGrant {
                                rtt,
                                shutdown,
                                conn_id,
                                handshake_id,
                                grant_token,
                                exporter_main,
                                username,
                                peer_addr,
                                max_rx_ram_bytes,
                                expires_at: now + ttl,
                            },
                        );
                        let _ = reply.send(BulkSidecarGrantWire {
                            handshake_id,
                            grant_token,
                            max_rx_ram_bytes,
                            max_datagram_bytes,
                        });
                    }
                    RegistryCmd::VerifyAndConsume {
                        handshake_id,
                        grant_token,
                        exporter_sidecar,
                        binding_mac,
                        reply,
                    } => {
                        let index = profile_index(&grant_token);
                        let verified = if let Some(entry) = pending.get(&index) {
                            let expected = compute_bulk_binding_mac(
                                &entry.exporter_main,
                                &exporter_sidecar,
                                &entry.handshake_id,
                                &entry.grant_token,
                            );
                            let hs_ok = entry.handshake_id == handshake_id;
                            let mac_ok = ct_eq_sha256(&expected, &binding_mac);
                            if hs_ok && mac_ok && ct_eq_sha256(&entry.grant_token, &grant_token) {
                                pending.remove(&index).map(|e| VerifiedBulkSidecarGrant {
                                    shutdown: e.shutdown,
                                    conn_id: e.conn_id,
                                    username: e.username,
                                    peer_addr: e.peer_addr,
                                    max_rx_ram_bytes: e.max_rx_ram_bytes,
                                })
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let _ = reply.send(verified);
                    }
                    RegistryCmd::RevokeConnection { conn_id } => {
                        pending.retain(|_, g| g.conn_id != conn_id);
                    }
                }
            }
        });
        Self { tx }
    }

    /// A CID can select a transport profile but cannot authenticate or consume a grant.
    pub(crate) async fn profile(
        &self,
        original_cid: quinn_proto::ConnectionId,
    ) -> Option<quinn_bulk::BulkTransportConfig> {
        if original_cid.len() != 20 {
            return None;
        }
        let index = original_cid[..12].try_into().ok()?;
        let flags = original_cid[12];
        ask(&self.tx, |reply| RegistryCmd::Profile {
            index,
            flags,
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    /// Issue a fresh single-use bulk sidecar grant bound to `conn_id` and `exporter_main`.
    #[allow(clippy::too_many_arguments)]
    pub async fn issue_grant(
        &self,
        rtt: Duration,
        shutdown: tokio::sync::watch::Receiver<bool>,
        conn_id: OxConnectionId,
        handshake_id: [u8; 16],
        exporter_main: [u8; 32],
        username: String,
        peer_addr: SocketAddr,
        max_rx_ram_bytes: u64,
        max_datagram_bytes: u16,
    ) -> Result<BulkSidecarGrantWire> {
        ask(&self.tx, |reply| RegistryCmd::Issue {
            rtt,
            shutdown,
            conn_id,
            handshake_id,
            exporter_main,
            username,
            peer_addr,
            max_rx_ram_bytes,
            max_datagram_bytes,
            reply,
        })
        .await
        .map_err(|_| OxError::Transport("bulk sidecar registry actor closed".into()))
    }

    /// Constant-time verify and consume a single-use grant presented on `oxssh-bulk/1`.
    pub async fn verify_and_consume(
        &self,
        handshake_id: [u8; 16],
        grant_token: [u8; 32],
        exporter_sidecar: [u8; 32],
        binding_mac: [u8; 32],
    ) -> Option<VerifiedBulkSidecarGrant> {
        ask(&self.tx, |reply| RegistryCmd::VerifyAndConsume {
            handshake_id,
            grant_token,
            exporter_sidecar,
            binding_mac,
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    /// Remove all unused grants belonging to a closed primary connection.
    pub async fn revoke_connection(&self, conn_id: OxConnectionId) {
        let _ = self
            .tx
            .send(RegistryCmd::RevokeConnection { conn_id })
            .await;
    }
}
