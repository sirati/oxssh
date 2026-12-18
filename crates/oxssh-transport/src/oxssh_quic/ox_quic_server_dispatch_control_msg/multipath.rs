use super::*;

impl OxQuicServer {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn grant_multipath_group(
        &self,
        handshake_id: HandshakeId,
        conn_handle: &OxServerConnectionHandle,
        primary_handshake_id: HandshakeId,
        primary_attempt_idx: u8,
        primary_mp: &mut Option<PrimaryServerMultipath>,
        shutdown_tx: &watch::Sender<bool>,
        ctrl_out_tx: &mpsc::Sender<OxMessage>,
    ) {
        if !conn_handle.capabilities.multipath {
            let _ = ctrl_out_tx
                .send(OxMessage::ErrorNotice {
                    code: OXSSH_APP_ERR_PROTOCOL,
                    message: "multipath capability is not enabled on this connection".into(),
                })
                .await;
            return;
        }
        if handshake_id != primary_handshake_id {
            let _ = ctrl_out_tx
                .send(OxMessage::ErrorNotice {
                    code: OXSSH_APP_ERR_PROTOCOL,
                    message: "multipath handshake_id mismatch".into(),
                })
                .await;
            return;
        }
        let exporter_secret =
            export_oxssh_auth_secret(conn_handle.connection()).unwrap_or_else(|_| {
                let mut random = [0u8; 32];
                rand::rng().fill_bytes(&mut random);
                random
            });
        let (primary_out_tx, mut primary_out_rx) = mpsc::channel::<StripeFrame>(256);
        let initial_metrics = quinn_path_metrics(conn_handle.connection());
        match self
            .multipath_hub
            .ensure_primary_group(
                handshake_id,
                conn_handle.conn_id,
                conn_handle.peer_addr,
                primary_attempt_idx,
                exporter_secret,
                initial_metrics,
                primary_out_tx,
            )
            .await
        {
            Ok((gid, group_secret, primary_pid, bond, inbound_tx, created)) => {
                if created {
                    let ctrl_tx_pump = ctrl_out_tx.clone();
                    let mut stop_rx_pump = shutdown_tx.subscribe();
                    let outbound_pump = tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                res = stop_rx_pump.changed() => {
                                    if res.is_err() || *stop_rx_pump.borrow() {
                                        break;
                                    }
                                }
                                maybe_frame = primary_out_rx.recv() => {
                                    let Some(frame) = maybe_frame else { break; };
                                    let wire = OxMessage::MultipathStripe {
                                        group_id: gid.0,
                                        stripe_seq: frame.stripe_seq,
                                        stream_id: frame.stream_id,
                                        flags: frame.flags,
                                        payload: frame.payload.to_vec(),
                                    };
                                    if ctrl_tx_pump.send(wire).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                    let metrics_task = spawn_multipath_metrics_feeder(
                        conn_handle.connection().clone(),
                        bond,
                        primary_pid,
                        shutdown_tx.subscribe(),
                    );
                    *primary_mp = Some(PrimaryServerMultipath {
                        group_id: gid,
                        path_id: primary_pid,
                        inbound_tx,
                        outbound_pump,
                        metrics_task,
                    });
                }
                let _ = ctrl_out_tx
                    .send(OxMessage::MultipathGroupGrant {
                        group_id: gid.0,
                        group_secret,
                        primary_path_id: primary_pid.0,
                    })
                    .await;
            }
            Err(e) => {
                let _ = ctrl_out_tx
                    .send(OxMessage::ErrorNotice {
                        code: OXSSH_APP_ERR_AUTH_FAILED,
                        message: format!("multipath group grant failed: {e}"),
                    })
                    .await;
            }
        }
    }
}
