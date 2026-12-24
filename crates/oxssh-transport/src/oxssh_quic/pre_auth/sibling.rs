use super::*;

impl OxQuicServer {
    pub(super) async fn admit_multipath_sibling(
        &self,
        conn: &quinn::Connection,
        peer_addr: SocketAddr,
        ddos: &DdosHandle,
        packet: MultipathJoinPacket,
        mut ctrl_send: quinn::SendStream,
        ctrl_recv: quinn::RecvStream,
    ) -> Result<PreAuthOutcome> {
        let peer_ip = peer_addr.ip();
        let group_id = packet.group_id.0;
        let pid = packet.path_id;
        let path_id = pid.0;
        let failover_active = packet.attempt_idx == TCP_COMPANION_ACTIVE_FAILOVER_ATTEMPT_IDX;
        let standby = packet.attempt_idx == TCP_COMPANION_ATTEMPT_IDX || failover_active;
        let identity = PathIdentity::new(pid, peer_addr, "quic");
        let outcome = self
            .multipath_hub
            .groups()
            .admit_sibling(packet, identity, now_unix_ms())
            .await?;

        match outcome {
            JoinOutcome::JoinedSibling {
                group_id: joined_gid,
                path_id: joined_pid,
                active_paths,
            } => {
                write_message(
                    &mut ctrl_send,
                    &OxMessage::MultipathJoinAck {
                        accepted: true,
                        group_id: joined_gid.0,
                        path_id: joined_pid.0,
                        active_paths: active_paths.min(u16::MAX as usize) as u16,
                        message: "bonded".into(),
                    },
                )
                .await?;
                Ok(PreAuthOutcome::MultipathSibling {
                    group_id: joined_gid,
                    path_id: joined_pid,
                    standby,
                    failover_active,
                    ctrl_send,
                    ctrl_recv,
                })
            }
            JoinOutcome::ReplayRejected => {
                let _ = ddos.record_auth_fail(peer_ip).await;
                let _ = write_message(
                    &mut ctrl_send,
                    &OxMessage::MultipathJoinAck {
                        accepted: false,
                        group_id,
                        path_id,
                        active_paths: 0,
                        message: "multipath join replay rejected".into(),
                    },
                )
                .await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_REPLAY),
                    b"multipath replay rejected",
                );
                Err(OxError::ReplayRejected(
                    "multipath join replay rejected".into(),
                ))
            }
            JoinOutcome::GroupFull { max_paths, .. } => {
                let _ = write_message(
                    &mut ctrl_send,
                    &OxMessage::MultipathJoinAck {
                        accepted: false,
                        group_id,
                        path_id,
                        active_paths: max_paths.min(u16::MAX as usize) as u16,
                        message: format!("multipath group full (max {max_paths})"),
                    },
                )
                .await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_OK),
                    b"multipath group full",
                );
                Err(OxError::RateLimited("multipath group full".into()))
            }
            JoinOutcome::AuthFailed | JoinOutcome::Primary { .. } => {
                let _ = ddos.record_auth_fail(peer_ip).await;
                let _ = write_message(
                    &mut ctrl_send,
                    &OxMessage::MultipathJoinAck {
                        accepted: false,
                        group_id,
                        path_id,
                        active_paths: 0,
                        message: "multipath join authentication failed or group not found".into(),
                    },
                )
                .await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    b"multipath join failed",
                );
                Err(OxError::AuthFailed(
                    "multipath join authentication failed or group not found".into(),
                ))
            }
        }
    }
}
