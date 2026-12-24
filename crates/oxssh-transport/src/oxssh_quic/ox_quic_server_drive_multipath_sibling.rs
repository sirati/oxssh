use super::*;

impl OxQuicServer {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn drive_multipath_sibling(
        &self,
        conn: quinn::Connection,
        peer_addr: SocketAddr,
        group_id: MultipathGroupId,
        path_id: PathId,
        standby: bool,
        failover_active: bool,
        mut ctrl_send: quinn::SendStream,
        ctrl_recv: quinn::RecvStream,
    ) {
        let (path_out_tx, mut path_out_rx) = mpsc::channel::<StripeFrame>(256);
        let (bond, inbound_tx) = match self
            .multipath_hub
            .attach_sibling_bond(
                group_id,
                path_id,
                quinn_path_metrics(&conn),
                standby,
                path_out_tx,
            )
            .await
        {
            Ok(pair) => pair,
            Err(e) => {
                debug!(%peer_addr, %group_id, %path_id, error = %e, "multipath group unavailable for sibling");
                let _ = self
                    .multipath_hub
                    .groups()
                    .remove_path(group_id, path_id)
                    .await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_OK),
                    b"multipath group closed",
                );
                return;
            }
        };
        if failover_active {
            let _ = bond.set_non_standby_stalled(true).await;
        }

        let (sib_stop_tx, sib_stop_rx) = watch::channel(false);
        let metrics_task = spawn_multipath_metrics_feeder(conn.clone(), bond, path_id, sib_stop_rx);
        let (mut sib_in_rx, sib_reader_task) = spawn_ox_message_reader(ctrl_recv);
        let (pong_tx, mut pong_rx) = mpsc::channel::<(u64, u64)>(16);
        let (writer_done_tx, mut writer_done_rx) = watch::channel(false);

        let writer_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    Some((id, sent_ms)) = pong_rx.recv() => {
                        if write_message(&mut ctrl_send, &OxMessage::Pong { id, sent_ms })
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    maybe_out = path_out_rx.recv() => {
                        let Some(frame) = maybe_out else { break; };
                        let msg = OxMessage::MultipathStripe {
                            group_id: group_id.0,
                            stripe_seq: frame.stripe_seq,
                            stream_id: frame.stream_id,
                            flags: frame.flags,
                            payload: frame.payload.to_vec(),
                        };
                        if write_message(&mut ctrl_send, &msg).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = ctrl_send.finish();
            let _ = writer_done_tx.send(true);
        });

        loop {
            tokio::select! {
                biased;

                res = writer_done_rx.changed() => {
                    if res.is_err() || *writer_done_rx.borrow() {
                        break;
                    }
                }

                maybe_inbound = sib_in_rx.recv() => {
                    let Some(inbound) = maybe_inbound else { break; };
                    match inbound {
                        Ok(OxMessage::MultipathStripe {
                            group_id: msg_gid,
                            stripe_seq,
                            stream_id,
                            flags,
                            payload,
                        }) if msg_gid == group_id.0 => {
                            let _ = inbound_tx.try_send((
                                path_id,
                                StripeFrame {
                                    stripe_seq,
                                    stream_id,
                                    flags,
                                    payload: Bytes::from(payload),
                                },
                            ));
                        }
                        Ok(OxMessage::MultipathStripeAck {
                            group_id: msg_gid,
                            acked_seq,
                            missing_seqs,
                            ..
                        }) if msg_gid == group_id.0 => {
                            let frame =
                                stripe_control_frame_from_wire_ack(acked_seq, missing_seqs);
                            let _ = inbound_tx.try_send((path_id, frame));
                        }
                        Ok(OxMessage::Ping { id, sent_ms }) => {
                            let _ = pong_tx.try_send((id, sent_ms));
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }

        writer_task.abort();
        sib_reader_task.abort();
        let _ = sib_stop_tx.send(true);
        metrics_task.abort();
        self.multipath_hub.detach_path(group_id, path_id).await;
    }
}
