use super::*;
use oxssh_crypto::{AuthorizedGrantConstraints, parse_openssh_pubkey};
use oxssh_proto::ForwardGrantReply;
use oxssh_transport::oxssh_quic::{ConnectionScope, ForwardGrantOp, ForwardGrantStreamRequest};

use crate::forwarding::grants::{
    ForwardGrantSnapshot, revalidate_grant_for_peer, strip_agent_x11_perms,
};

fn deny_grant(msg: impl Into<String>) -> ForwardGrantReply {
    ForwardGrantReply {
        ok: false,
        grant_id: None,
        grant_secret: None,
        message: msg.into(),
    }
}

fn ok_grant(id: Option<SessionId>, secret: Option<ResumeSecret>, msg: &str) -> ForwardGrantReply {
    ForwardGrantReply {
        ok: true,
        grant_id: id,
        grant_secret: secret,
        message: msg.to_owned(),
    }
}

impl OxServerRuntime {
    pub(in crate::backend) async fn handle_forward_grant_request(
        &mut self,
        req: ForwardGrantStreamRequest,
    ) {
        let ForwardGrantStreamRequest { conn, op, reply } = req;
        let caller_conn_id = conn.conn_id;
        let caller_scope = conn.connection_scope();
        let mut close_caller_after_reply = false;
        let answer = match op {
            ForwardGrantOp::Mint => self.mint_forward_grant(conn.clone()).await,
            ForwardGrantOp::Revoke {
                grant_id,
                grant_secret,
            } => {
                if !self.ox_conns.contains_key(&conn.conn_id) {
                    deny_grant("not authenticated")
                } else if self
                    .forward_grants
                    .revoke(&conn.username, grant_id, &grant_secret)
                    .await
                {
                    close_caller_after_reply =
                        caller_scope == ConnectionScope::ForwardGrant(grant_id);
                    self.revoke_active_grant_connections(grant_id, Some(caller_conn_id));
                    ok_grant(None, None, "revoked")
                } else {
                    deny_grant("forward grant not found")
                }
            }
            ForwardGrantOp::Bind {
                grant_id,
                grant_secret,
            } => self.bind_forward_grant(conn.clone(), grant_id, grant_secret).await,
            _ => deny_grant("unsupported forward grant operation"),
        };
        let _ = reply.send(answer);
        if close_caller_after_reply {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(b"forward grant revoked");
            });
        }
    }

    async fn mint_forward_grant(&mut self, conn: OxServerConnectionHandle) -> ForwardGrantReply {
        let Some(entry) = self.ox_conns.get(&conn.conn_id) else {
            return deny_grant("not authenticated");
        };
        if conn.connection_scope() != ConnectionScope::FullAccount
            || entry.effective.disable_forwarding
            || !conn.permissions.allow_port_forwarding
        {
            return deny_grant("forwarding grant mint requires full account auth with port forwarding");
        }
        let account = entry.account.clone();
        let mut effective = entry.effective.clone();
        effective.allow_agent_forwarding = false;
        effective.x11_forwarding = false;
        let sessions: Vec<SessionId> = entry
            .attached_sessions
            .iter()
            .filter(|(_, state)| state.active_streams > 0)
            .map(|(&sid, _)| sid)
            .collect();

        let (auth_pubkey_openssh, constraints, perms) =
            if let Some(pk_str) = conn.authed_pubkey_openssh() {
                let Ok((verifier, _)) = self
                    .privsep
                    .resolve_authorized_keys(&conn.username, conn.peer_addr.ip())
                    .await
                else {
                    return deny_grant("authenticating key could not be verified");
                };
                let Ok(presented) = parse_openssh_pubkey(pk_str) else {
                    return deny_grant("invalid authenticating key");
                };
                let Ok((live_perms, constraints)) = verifier.authorize_with_constraints(
                    &conn.username,
                    &presented,
                    conn.peer_addr.ip(),
                ) else {
                    return deny_grant("authenticating key is no longer authorized");
                };
                if !live_perms.allow_port_forwarding {
                    return deny_grant("port forwarding disabled by authorized_keys");
                }
                let mut p = conn.permissions.clone();
                p.allow_port_forwarding = p.allow_port_forwarding && live_perms.allow_port_forwarding;
                (Some(pk_str.to_owned()), constraints, strip_agent_x11_perms(p))
            } else {
                (
                    None,
                    AuthorizedGrantConstraints::default(),
                    strip_agent_x11_perms(conn.permissions.clone()),
                )
            };

        let snapshot = ForwardGrantSnapshot {
            username: conn.username.clone(),
            account,
            effective,
            permissions: perms,
            auth_pubkey_openssh,
            constraints,
        };
        match self
            .forward_grants
            .mint_for_conn(snapshot, Some(conn.conn_id), sessions)
            .await
        {
            Ok((id, secret)) => ok_grant(Some(id), Some(secret), ""),
            Err(e) => deny_grant(e.to_string()),
        }
    }

    async fn bind_forward_grant(
        &mut self,
        conn: OxServerConnectionHandle,
        grant_id: SessionId,
        grant_secret: ResumeSecret,
    ) -> ForwardGrantReply {
        let Some(scoped_sid) = conn.scoped_session_id else {
            return deny_grant("forward grant bind requires a session-resume connection");
        };
        if !self.ox_conns.contains_key(&conn.conn_id) {
            return deny_grant("forward grant bind requires a session-resume connection");
        }
        let Some(grant) = self
            .forward_grants
            .verify(&conn.username, grant_id, &grant_secret)
            .await
        else {
            return deny_grant("invalid or expired forward grant");
        };
        let Some((merged, effective_perms)) = revalidate_grant_for_peer(
            &grant,
            &self.privsep,
            &self.nologin_paths,
            conn.peer_addr.ip(),
        )
        .await
        else {
            return deny_grant("forward grant denied by current policy or key constraints");
        };
        let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) else {
            return deny_grant("connection closed");
        };
        if entry.forward_grant_bound.is_some_and(|prev| prev != grant_id) {
            entry.forwards.cancel_all();
            entry.conn.cancel_bound_forward_relays();
        }
        entry.effective = merged;
        entry.forward_grant_bound = Some(grant_id);
        entry.bound_permissions = Some(effective_perms.clone());
        entry
            .conn
            .enable_forward_leases_for_grant(self.lease_events.0.clone(), effective_perms);
        self.forward_grants
            .associate_session_for_grant(grant_id, scoped_sid)
            .await;
        ok_grant(Some(grant_id), None, "forward grant bound")
    }

    /// Immediately close any active `ConnectionScope::ForwardGrant(grant_id)` connection and
    /// revoke forwarding on any `SessionResume` connection bound to `grant_id`.
    /// When `defer_close_conn` matches a `ForwardGrant` connection, its state & leases are
    /// revoked immediately while the QUIC close is deferred until the RPC reply is flushed.
    pub(in crate::backend) fn revoke_active_grant_connections(
        &mut self,
        grant_id: SessionId,
        defer_close_conn: Option<OxConnectionId>,
    ) {
        self.leases.revoke_grant(grant_id);
        let mut to_remove = Vec::new();
        for (&conn_id, entry) in &mut self.ox_conns {
            match entry.conn.connection_scope() {
                ConnectionScope::ForwardGrant(gid) if gid == grant_id => {
                    entry.forwards.cancel_all();
                    entry.conn.cancel_bound_forward_relays();
                    entry.effective.disable_forwarding = true;
                    entry.forward_grant_bound = None;
                    entry.bound_permissions = None;
                    entry.conn.disable_forward_leases();
                    entry.conn.clear_bound_permissions();
                    if defer_close_conn != Some(conn_id) {
                        entry.conn.close(b"forward grant revoked");
                    }
                    to_remove.push(conn_id);
                }
                ConnectionScope::SessionResume(_)
                    if entry.forward_grant_bound == Some(grant_id) =>
                {
                    entry.forwards.cancel_all();
                    entry.conn.cancel_bound_forward_relays();
                    entry.effective.disable_forwarding = true;
                    entry.forward_grant_bound = None;
                    entry.bound_permissions = None;
                    entry.conn.disable_forward_leases();
                    entry.conn.clear_bound_permissions();
                }
                _ => {}
            }
        }
        for conn_id in to_remove {
            self.ox_conns.remove(&conn_id);
        }
    }
}
