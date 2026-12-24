use super::*;

pub(super) struct Hello<'a> {
    pub(super) handshake_id: oxssh_core::HandshakeId,
    pub(super) attempt_idx: u8,
    pub(super) now_ms: u64,
    pub(super) negotiated_caps: Capabilities,
    pub(super) banner: &'a Option<String>,
}

impl AuthContext<'_> {
    async fn reject_early(
        &self,
        ctrl_send: &mut quinn::SendStream,
        now_ms: u64,
        z_started: tokio::time::Instant,
    ) -> OxError {
        let _ = self.ddos.record_auth_fail(self.peer_addr.ip()).await;
        tokio::time::sleep_until(auth_failure_deadline(z_started, DEFAULT_AUTH_FAILURE_FLOOR))
            .await;
        let _ = write_message(
            ctrl_send,
            &OxMessage::ServerHello {
                version: OXSSH_PROTO_VERSION,
                accepted: false,
                duplicate_winner: false,
                capabilities: Capabilities::default(),
                server_time_ms: now_ms,
                banner: Some(GENERIC_ZERO_RTT_REJECTED_MSG.into()),
                resumed_session: None,
            },
        )
        .await;
        let _ = ctrl_send.finish();
        tokio::time::sleep(Duration::from_millis(25)).await;
        self.conn.close(
            quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
            GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
        );
        OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into())
    }

    /// The privileged parent unseals early data and verifies TLS-exporter-bound `FreshConnect`
    /// proofs. A rejected or unbound proof leaves the control stream open for 1-RTT interactive
    /// authentication.
    pub(super) async fn early_login(
        &self,
        hello: Hello<'_>,
        env: oxssh_proto::ZeroRttEnvelope,
        username: &str,
        ctrl_send: &mut quinn::SendStream,
        guard: &mut ExecGrantGuard,
    ) -> Result<Option<(AuthorizedPermissions, Option<ResumeSecret>)>> {
        let Hello {
            handshake_id,
            attempt_idx,
            now_ms,
            negotiated_caps,
            banner,
        } = hello;
        let Self {
            conn,
            privsep,
            ddos,
            peer_addr,
            host_info,
            config_rx: _,
        } = *self;
        let peer_ip = peer_addr.ip();
        let auth_failure_floor = DEFAULT_AUTH_FAILURE_FLOOR;
        let z_started = tokio::time::Instant::now();
        let pt = match privsep.unseal_zero_rtt(env).await {
            Ok(pt) => pt,
            Err(e) => {
                debug!(%peer_addr, error = %e, "privsep 0-RTT unseal failed");
                return Err(self.reject_early(ctrl_send, now_ms, z_started).await);
            }
        };
        if pt.handshake_id != handshake_id
            || pt.attempt_idx != attempt_idx
            || !ct_eq_sha256(pt.username.as_bytes(), username.as_bytes())
        {
            debug!(%peer_addr, "privsep 0-RTT handshake mismatch");
            return Err(self.reject_early(ctrl_send, now_ms, z_started).await);
        }
        let dedup = ddos
            .check_and_record_zero_rtt(pt.handshake_id, pt.attempt_idx, pt.timestamp_ms, now_ms)
            .await?;
        match dedup {
            DedupOutcome::AcceptFirst => {}
            DedupOutcome::BenignDuplicate { .. } => {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                    b"duplicate",
                );
                return Err(OxError::DuplicateHandshake);
            }
            DedupOutcome::ReplayAttack | DedupOutcome::ExpiredTimestamp => {
                debug!(%peer_addr, ?dedup, "privsep 0-RTT replay/expired rejected");
                return Err(self.reject_early(ctrl_send, now_ms, z_started).await);
            }
        }
        if let Some((public_key_openssh, signature_blob)) = pt.fresh_proof {
            let auth_secret = export_oxssh_auth_secret(conn)?;
            match privsep
                .verify_auth(
                    username,
                    peer_addr,
                    PrivsepAuthMethod::ZeroRttFresh {
                        public_key_openssh,
                        signature_blob,
                        handshake_id: pt.handshake_id,
                        attempt_idx: pt.attempt_idx,
                        timestamp_ms: pt.timestamp_ms,
                        client_nonce: pt.client_nonce,
                        auth_secret,
                    },
                )
                .await
            {
                Ok(out) if out.accepted => {
                    guard.token.clone_from(&out.exec_grant);
                    write_message(
                        ctrl_send,
                        &OxMessage::ServerHello {
                            version: OXSSH_PROTO_VERSION,
                            accepted: true,
                            duplicate_winner: false,
                            capabilities: negotiated_caps,
                            server_time_ms: now_ms,
                            banner: banner.clone(),
                            resumed_session: None,
                        },
                    )
                    .await?;
                    write_message(
                        ctrl_send,
                        &OxMessage::AuthResult {
                            ok: true,
                            key_accepted_probe: false,
                            message: out.message,
                            server_x25519_pub: Some(host_info.x25519_public_bytes),
                        },
                    )
                    .await?;
                    let perms: AuthorizedPermissions = out
                        .permissions
                        .map(Into::into)
                        .unwrap_or_else(default_authorized_permissions);
                    return Ok(Some((perms, out.exec_grant)));
                }
                Ok(out) => {
                    debug!(%peer_addr, user = %username, reason = %out.message, "privsep 0-RTT fresh connect rejected");
                }
                Err(err @ (OxError::PermissionDenied(_) | OxError::AuthFailed(_))) => {
                    debug!(%peer_addr, user = %username, error = %err, "privsep 0-RTT fresh grant rejected; falling back to 1-RTT");
                }
                Err(err) => return Err(err),
            }
        } else {
            debug!(%peer_addr, user = %username, "privsep 0-RTT intent unsupported; falling back to 1-RTT");
        }
        let _ = ddos.record_auth_fail(peer_ip).await;
        tokio::time::sleep_until(auth_failure_deadline(z_started, auth_failure_floor)).await;
        write_message(
            ctrl_send,
            &OxMessage::ServerHello {
                version: OXSSH_PROTO_VERSION,
                accepted: true,
                duplicate_winner: false,
                capabilities: negotiated_caps,
                server_time_ms: now_ms,
                banner: banner.clone(),
                resumed_session: None,
            },
        )
        .await?;
        write_message(
            ctrl_send,
            &OxMessage::AuthResult {
                ok: false,
                key_accepted_probe: false,
                message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                server_x25519_pub: Some(host_info.x25519_public_bytes),
            },
        )
        .await?;

        Ok(None)
    }
}
