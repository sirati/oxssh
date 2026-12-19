use super::*;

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
        if conn.scoped_session_id.is_some() {
            // Resume credentials authorize attachment only, regardless of key defaults.
            effective.disable_forwarding = true;
        } else if enforce_root_forced_command_policy(&conn.username, &effective, &conn.permissions)
            .is_err()
        {
            conn.close(b"forced command required");
            return;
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
        conn.enable_forward_leases(self.lease_events.0.clone());
        self.ox_conns.insert(
            conn.conn_id,
            OxConnEntry {
                bulk_groups: HashMap::new(),
                conn,
                effective,
                account,
                forwards: ConnectionForwardState::default(),
                attached_sessions: HashMap::new(),
            },
        );
    }

    pub(super) fn quic_extension_negotiate(
        &mut self,
        conn: OxServerConnectionHandle,
        extensions: Vec<String>,
        reply: oneshot::Sender<oxssh_transport::ExtensionNegotiateAnswer>,
    ) {
        let mut answer = oxssh_transport::ExtensionNegotiateAnswer::empty();
        if let Some(entry) = self.ox_conns.get(&conn.conn_id)
            && conn.scoped_session_id.is_none()
        {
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
        }
        if conn.scoped_session_id.is_none()
            && self.ox_conns.contains_key(&conn.conn_id)
            && extensions
                .iter()
                .any(|e| e == oxssh_proto::FORWARD_LEASE_V1)
        {
            answer
                .supported
                .push(oxssh_proto::FORWARD_LEASE_V1.to_owned());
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
        if entry.conn.username != username || entry.conn.scoped_session_id.is_some() {
            return;
        }
        entry.bulk_groups.retain(|_, group| {
            group
                .paths
                .iter()
                .any(|p| p.connection().close_reason().is_none())
        });
        if entry.bulk_groups.len() >= 16 && !entry.bulk_groups.contains_key(&group_id) {
            sidecar
                .connection()
                .close(0u32.into(), b"too many pending transfers");
            return;
        }
        let bytes = max_rx_ram_bytes.min(u64::from(oxssh_core::DEFAULT_BULK_RAM_MB) << 20) as usize;
        if bytes < 1 << 20 {
            return;
        }
        let group = entry
            .bulk_groups
            .entry(group_id)
            .or_insert_with(|| PendingBulkGroup {
                paths: Vec::new(),
                bytes,
            });
        if group.paths.len() < 16 && bytes == group.bytes {
            group.paths.push(sidecar);
        } else {
            sidecar
                .connection()
                .close(0u32.into(), b"invalid bulk path");
        }
    }
}
