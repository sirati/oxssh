use super::*;

impl fmt::Debug for OxMultipathHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxMultipathHub").finish()
    }
}

impl OxMultipathHub {
    /// Spawn a new hub backed by a fresh [`MultipathGroupRegistry::spawn_default`].
    pub fn spawn_default() -> Self {
        Self::from_groups(MultipathGroupRegistry::spawn_default())
    }

    /// Spawn a new hub backed by a caller-provided [`MultipathGroupHandle`].
    pub fn from_groups(groups: MultipathGroupHandle) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServerMultipathCmd>(256);
        let groups_actor = groups.clone();
        tokio::spawn(async move {
            let mut entries: HashMap<MultipathGroupId, ServerGroupBondEntry> = HashMap::new();
            let mut conn_to_group: HashMap<OxConnectionId, MultipathGroupId> = HashMap::new();

            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    ServerMultipathCmd::EnsurePrimaryGroup {
                        handshake_id,
                        primary_conn_id,
                        peer_addr,
                        attempt_idx,
                        exporter_secret,
                        initial_metrics,
                        primary_out_tx,
                        reply,
                    } => {
                        let gid = MultipathGroupId::from_handshake(handshake_id);
                        let primary_pid = PathId(1);
                        if let Some(existing) = entries.get(&gid) {
                            if existing.primary_conn_id == primary_conn_id {
                                let _ = reply.send(Ok((
                                    gid,
                                    existing.group_secret,
                                    primary_pid,
                                    existing.bond.clone(),
                                    existing.inbound_tx.clone(),
                                    false,
                                )));
                            } else {
                                let _ = reply.send(Err(OxError::ReplayRejected(
                                    "multipath group already owned by another connection".into(),
                                )));
                            }
                            continue;
                        }

                        let group_secret = derive_group_secret(handshake_id, &exporter_secret);
                        let now_ms = now_unix_ms();
                        let pkt = MultipathJoinPacket::sign(
                            &group_secret,
                            handshake_id,
                            gid,
                            primary_pid,
                            attempt_idx,
                            now_ms,
                        );
                        let identity = PathIdentity::new(primary_pid, peer_addr, "quic");
                        match groups_actor
                            .admit_path(pkt, group_secret, identity, now_ms)
                            .await
                        {
                            Ok(JoinOutcome::Primary { .. }) => {
                                let (bond, delivered_rx) =
                                    MultipathBond::spawn(MultipathBondConfig::default());
                                let _ = bond.set_auto_standby_on_inbound(true).await;
                                let Some(inbound_tx) = bond.inbound_sender() else {
                                    let _ = bond.shutdown().await;
                                    let _ = groups_actor.close_group(gid).await;
                                    let _ = reply.send(Err(OxError::Protocol(
                                        "multipath bond missing inbound sender".into(),
                                    )));
                                    continue;
                                };
                                if let Err(e) = bond
                                    .add_path(primary_pid, initial_metrics, primary_out_tx)
                                    .await
                                {
                                    let _ = bond.shutdown().await;
                                    let _ = groups_actor.close_group(gid).await;
                                    let _ = reply.send(Err(e));
                                    continue;
                                }
                                conn_to_group.insert(primary_conn_id, gid);
                                entries.insert(
                                    gid,
                                    ServerGroupBondEntry {
                                        group_secret,
                                        primary_conn_id,
                                        bond: bond.clone(),
                                        inbound_tx: inbound_tx.clone(),
                                        delivered_rx: Some(delivered_rx),
                                        live_paths: 1,
                                    },
                                );
                                let _ = reply.send(Ok((
                                    gid,
                                    group_secret,
                                    primary_pid,
                                    bond,
                                    inbound_tx,
                                    true,
                                )));
                            }
                            Ok(JoinOutcome::ReplayRejected) => {
                                let _ = reply.send(Err(OxError::ReplayRejected(
                                    "multipath primary group replay rejected".into(),
                                )));
                            }
                            Ok(other) => {
                                let _ = reply.send(Err(OxError::AuthFailed(format!(
                                    "multipath primary admission rejected: {other:?}"
                                ))));
                            }
                            Err(e) => {
                                let _ = reply.send(Err(e));
                            }
                        }
                    }
                    ServerMultipathCmd::AttachSiblingBond {
                        group_id,
                        path_id,
                        metrics,
                        standby,
                        out_tx,
                        reply,
                    } => {
                        let res = if let Some(entry) = entries.get_mut(&group_id) {
                            let add = if standby {
                                entry.bond.add_standby_path(path_id, metrics, out_tx).await
                            } else {
                                entry.bond.add_path(path_id, metrics, out_tx).await
                            };
                            match add {
                                Ok(()) => {
                                    entry.live_paths = entry.live_paths.saturating_add(1);
                                    Ok((entry.bond.clone(), entry.inbound_tx.clone()))
                                }
                                Err(e) => Err(e),
                            }
                        } else {
                            Err(OxError::Protocol(format!("multipath group {group_id} not found")))
                        };
                        let _ = reply.send(res);
                    }
                    ServerMultipathCmd::DetachPath {
                        group_id,
                        path_id,
                        reply,
                    } => {
                        let _ = groups_actor.remove_path(group_id, path_id).await;
                        let remove_group = if let Some(entry) = entries.get_mut(&group_id) {
                            let _ = entry.bond.remove_path(path_id).await;
                            entry.live_paths = entry.live_paths.saturating_sub(1);
                            entry.live_paths == 0
                        } else {
                            false
                        };
                        if remove_group && let Some(entry) = entries.remove(&group_id) {
                            conn_to_group.remove(&entry.primary_conn_id);
                            let _ = entry.bond.shutdown().await;
                            let _ = groups_actor.close_group(group_id).await;
                        }
                        let _ = reply.send(());
                    }
                    ServerMultipathCmd::GetBond { group_id, reply } => {
                        let _ = reply.send(entries.get(&group_id).map(|e| e.bond.clone()));
                    }
                    ServerMultipathCmd::TakeDeliveredRx { group_id, reply } => {
                        let _ = reply.send(
                            entries
                                .get_mut(&group_id)
                                .and_then(|e| e.delivered_rx.take()),
                        );
                    }
                    ServerMultipathCmd::GetGroupForConn { conn_id, reply } => {
                        let _ = reply.send(conn_to_group.get(&conn_id).copied());
                    }
                }
            }
        });
        Self {
            groups,
            cmd_tx,
            bulk_registry: BulkSidecarRegistry::spawn(),
            relay_registry: crate::trusted_relay::RelayRegistry::spawn(),
            next_conn_id: Arc::new(AtomicU64::new(1)),
            auth_methods_handler: watch::channel(None).0,
            forward_resume_handler: watch::channel(None).0,
            forward_grant_handler: watch::channel(None).0,
        }
    }

    /// Return the underlying lock-free [`MultipathGroupHandle`].
    pub fn groups(&self) -> &MultipathGroupHandle {
        &self.groups
    }

    /// Look up the live [`MultipathBondHandle`] for `group_id`.
    pub async fn get_bond(&self, group_id: MultipathGroupId) -> Option<MultipathBondHandle> {
        ask(&self.cmd_tx, |reply| ServerMultipathCmd::GetBond {
            group_id,
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    /// Take the ordered receiver of [`DeliveredFrame`]s for `group_id`.
    pub async fn take_delivered_rx(
        &self,
        group_id: MultipathGroupId,
    ) -> Option<mpsc::Receiver<DeliveredFrame>> {
        ask(&self.cmd_tx, |reply| ServerMultipathCmd::TakeDeliveredRx {
            group_id,
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    /// Capture a live telemetry snapshot of the server bond for `group_id`.
    pub async fn bond_snapshot(&self, group_id: MultipathGroupId) -> Option<MultipathBondSnapshot> {
        let bond = self.get_bond(group_id).await?;
        bond.snapshot().await.ok()
    }

    /// Look up the [`MultipathGroupId`] associated with a primary connection ID, if any.
    pub async fn group_for_connection(&self, conn_id: OxConnectionId) -> Option<MultipathGroupId> {
        ask(&self.cmd_tx, |reply| ServerMultipathCmd::GetGroupForConn {
            conn_id,
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn ensure_primary_group(
        &self,
        handshake_id: HandshakeId,
        primary_conn_id: OxConnectionId,
        peer_addr: SocketAddr,
        attempt_idx: u8,
        exporter_secret: [u8; 32],
        initial_metrics: PathMetrics,
        primary_out_tx: mpsc::Sender<StripeFrame>,
    ) -> EnsurePrimaryResult {
        ask(&self.cmd_tx, |reply| {
            ServerMultipathCmd::EnsurePrimaryGroup {
                handshake_id,
                primary_conn_id,
                peer_addr,
                attempt_idx,
                exporter_secret,
                initial_metrics,
                primary_out_tx,
                reply,
            }
        })
        .await?
    }

    pub(super) async fn attach_sibling_bond(
        &self,
        group_id: MultipathGroupId,
        path_id: PathId,
        metrics: PathMetrics,
        standby: bool,
        out_tx: mpsc::Sender<StripeFrame>,
    ) -> Result<(MultipathBondHandle, mpsc::Sender<(PathId, StripeFrame)>)> {
        ask(&self.cmd_tx, |reply| ServerMultipathCmd::AttachSiblingBond {
            group_id, path_id, metrics, standby, out_tx, reply,
        })
        .await?
    }
}

impl OxMultipathHub {
    pub(super) async fn detach_path(&self, group_id: MultipathGroupId, path_id: PathId) {
        let _ = ask(&self.cmd_tx, |reply| ServerMultipathCmd::DetachPath {
            group_id,
            path_id,
            reply,
        })
        .await;
    }
}
