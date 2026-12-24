use super::*;
use oxssh_transport::oxssh_quic::ConnectionScope;

impl OxServerRuntime {
    pub(super) async fn quic_authenticated(&mut self, conn: OxServerConnectionHandle) {
        let max_conns = self.config_rx.borrow().max_connections;
        if max_conns > 0
            && self.ox_conns.len() + self.ssh2_conns.len() + self.ssh3_conns.len() >= max_conns
        {
            conn.close(b"max connections reached");
            return;
        }
        let policy = self
            .privsep
            .get_effective_policy(&conn.username, conn.peer_addr.ip())
            .await;
        let (mut effective, account) = match policy {
            Ok(bundle) => (bundle.effective, bundle.account),
            Err(err) => {
                warn!(user = %conn.username, error = %err, "policy lookup failed after auth");
                conn.close(b"policy lookup failed");
                return;
            }
        };
        let mut forward_grant_bound = None;
        let mut bound_permissions = None;
        match conn.connection_scope() {
            ConnectionScope::SessionResume(_) => {
                // Resume credentials authorize attachment only until an explicit RAM-only
                // `ForwardGrantBind` proves forwarding authority.
                effective.disable_forwarding = true;
            }
            ConnectionScope::ForwardGrant(grant_id) => {
                let Some(grant) = self.forward_grants.lookup(grant_id).await else {
                    conn.close(b"forward grant unavailable");
                    return;
                };
                if grant.username != conn.username {
                    conn.close(b"forward grant mismatch");
                    return;
                }
                let Some((merged, perms)) = crate::forwarding::grants::revalidate_grant_for_peer(
                    &grant,
                    &self.privsep,
                    &self.nologin_paths,
                    conn.peer_addr.ip(),
                )
                .await
                else {
                    conn.close(b"forwarding denied");
                    return;
                };
                effective = merged;
                forward_grant_bound = Some(grant_id);
                bound_permissions = Some(perms);
            }
            ConnectionScope::FullAccount => {
                if enforce_root_forced_command_policy(&conn.username, &effective, &conn.permissions)
                    .is_err()
                {
                    conn.close(b"forced command required");
                    return;
                }
            }
            _ => {
                conn.close(b"unsupported connection scope");
                return;
            }
        }
        if !effective.login_allowed {
            conn.close(b"login not allowed");
            return;
        }
        if let Some(nologin_msg) = self.nologin_denial_for(&conn.username, account.uid) {
            let _ = conn
                .send_system_notice(SystemNoticeKind::NoLogin, nologin_msg, None)
                .await;
            conn.close(b"nologin active");
            return;
        }
        let scope = conn.connection_scope();
        let entry_conn = conn.clone();
        self.ox_conns.insert(
            conn.conn_id,
            OxConnEntry {
                bulk_groups: HashMap::new(),
                conn,
                effective,
                account,
                forwards: ConnectionForwardState::default(),
                attached_sessions: HashMap::new(),
                forward_grant_bound,
                bound_permissions: bound_permissions.clone(),
            },
        );
        match scope {
            ConnectionScope::SessionResume(_) => entry_conn.disable_forward_leases(),
            ConnectionScope::ForwardGrant(_) => {
                if let Some(perms) = bound_permissions {
                    entry_conn.enable_forward_leases_for_grant(self.lease_events.0.clone(), perms);
                } else {
                    entry_conn.disable_forward_leases();
                }
            }
            ConnectionScope::FullAccount => {
                entry_conn.enable_forward_leases(self.lease_events.0.clone());
            }
            _ => entry_conn.disable_forward_leases(),
        }
    }

    pub(super) fn quic_extension_negotiate(
        &mut self,
        conn: OxServerConnectionHandle,
        extensions: Vec<String>,
        reply: oneshot::Sender<oxssh_transport::ExtensionNegotiateAnswer>,
    ) {
        let mut answer = oxssh_transport::ExtensionNegotiateAnswer::empty();
        if let Some(entry) = self.ox_conns.get(&conn.conn_id) {
            let scope = conn.connection_scope();
            if scope == ConnectionScope::FullAccount {
                answer.max_rx_ram_bytes = u64::from(oxssh_core::DEFAULT_BULK_RAM_MB) << 20;
                for ext in [
                    oxssh_core::EXT_BULK_TRANSPORT_V1,
                    oxssh_core::EXT_APP_TRANSPORT_V1,
                    oxssh_core::EXT_SFTP_BULK_V1,
                    oxssh_core::EXT_SFTP_PIPELINE_V3,
                    oxssh_core::EXT_TRUSTED_PROXY_V1,
                ] {
                    if extensions.iter().any(|e| e == ext) && entry.permits_extension(ext) {
                        answer.supported.push(ext.to_owned());
                    }
                }
                if !entry.effective.disable_forwarding
                    && entry.conn.permissions.allow_port_forwarding
                    && extensions.iter().any(|e| e == oxssh_proto::FORWARD_RESUME_V1)
                {
                    answer.supported.push(oxssh_proto::FORWARD_RESUME_V1.to_owned());
                }
            }
            let leases_ok = scope == ConnectionScope::FullAccount
                || matches!(scope, ConnectionScope::ForwardGrant(_))
                || entry.forward_grant_bound.is_some();
            if leases_ok && extensions.iter().any(|e| e == oxssh_proto::FORWARD_LEASE_V1) {
                answer.supported.push(oxssh_proto::FORWARD_LEASE_V1.to_owned());
            }
        }
        let _ = reply.send(answer);
    }

    pub(super) fn quic_bulk_sidecar_attached(
        &mut self,
        conn_id: OxConnectionId,
        username: String,
        sidecar: oxssh_transport::BulkSidecarServerHandle,
        max_rx_ram_bytes: u64,
        group_id: [u8; 16],
    ) {
        let Some(entry) = self.ox_conns.get_mut(&conn_id) else {
            return;
        };
        if entry.conn.username != username
            || entry.conn.connection_scope() != ConnectionScope::FullAccount
        {
            return;
        }
        entry.bulk_groups.retain(|_, g| {
            g.paths.iter().any(|p| p.connection().close_reason().is_none())
        });
        if entry.bulk_groups.len() >= 16 && !entry.bulk_groups.contains_key(&group_id) {
            sidecar.connection().close(0u32.into(), b"too many pending transfers");
            return;
        }
        let bytes = max_rx_ram_bytes.min(u64::from(oxssh_core::DEFAULT_BULK_RAM_MB) << 20) as usize;
        if bytes < 1 << 20 {
            return;
        }
        let group = entry
            .bulk_groups
            .entry(group_id)
            .or_insert_with(|| PendingBulkGroup { paths: Vec::new(), bytes });
        if group.paths.len() < 16 && bytes == group.bytes {
            group.paths.push(sidecar);
        } else {
            sidecar.connection().close(0u32.into(), b"invalid bulk path");
        }
    }
}
