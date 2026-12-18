use super::*;

impl OxQuicServer {
    pub(super) async fn open_legacy_envelope(
        &self,
        exchange: &EarlyExchange<'_>,
        login: &LegacyHello,
        env: ZeroRttEnvelope,
        ctrl_send: &mut quinn::SendStream,
    ) -> Result<ZeroRttPlaintext> {
        let EarlyExchange {
            conn,
            peer_addr,
            ddos,
            now_ms,
            started: z_started,
            ..
        } = *exchange;
        let LegacyHello {
            handshake_id,
            attempt_idx,
            ref username,
        } = *login;
        let peer_ip = peer_addr.ip();

        if env.handshake_id != handshake_id || env.attempt_idx != attempt_idx {
            debug!(%peer_addr, "0-RTT handshake metadata mismatch");
            let _ = ddos.record_auth_fail(peer_ip).await;
            tokio::time::sleep_until(auth_failure_deadline(
                z_started,
                self.config.auth_failure_floor,
            ))
            .await;
            let _ = send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
            let _ = ctrl_send.finish();
            tokio::time::sleep(Duration::from_millis(25)).await;
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
            );
            return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
        }

        let pt = match open_zero_rtt(&env, self.config.host_key.x25519_secret_bytes()) {
            Ok(pt) => pt,
            Err(e) => {
                debug!(%peer_addr, error = %e, "0-RTT decryption failed");
                let _ = ddos.record_auth_fail(peer_ip).await;
                tokio::time::sleep_until(auth_failure_deadline(
                    z_started,
                    self.config.auth_failure_floor,
                ))
                .await;
                let _ = send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                );
                return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
            }
        };

        if !ct_eq_sha256(pt.username.as_bytes(), username.as_bytes()) {
            debug!(%peer_addr, "0-RTT username mismatch");
            let _ = ddos.record_auth_fail(peer_ip).await;
            tokio::time::sleep_until(auth_failure_deadline(
                z_started,
                self.config.auth_failure_floor,
            ))
            .await;
            let _ = send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
            let _ = ctrl_send.finish();
            tokio::time::sleep(Duration::from_millis(25)).await;
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
            );
            return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
        }

        let outcome = ddos
            .check_and_record_zero_rtt(pt.handshake_id, pt.attempt_idx, pt.timestamp_ms, now_ms)
            .await?;
        match outcome {
            DedupOutcome::AcceptFirst => {}
            DedupOutcome::BenignDuplicate { .. } => {
                // Cleanly drop redundant dual-UDP sibling with ZERO DDoS penalty!
                let _ = send_reject_hello(ctrl_send, true, "duplicate winner").await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                    b"benign duplicate",
                );
                return Err(OxError::DuplicateHandshake);
            }
            DedupOutcome::ReplayAttack | DedupOutcome::ExpiredTimestamp => {
                debug!(%peer_addr, ?outcome, "0-RTT replay or expired token rejected");
                let _ = ddos.record_auth_fail(peer_ip).await;
                tokio::time::sleep_until(auth_failure_deadline(
                    z_started,
                    self.config.auth_failure_floor,
                ))
                .await;
                let _ = send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                );
                return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
            }
        }

        Ok(pt)
    }
}
