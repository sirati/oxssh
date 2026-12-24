use super::*;

impl OxServerRuntime {
    pub(in crate::backend) async fn handle_register_attached_session(
        &mut self,
        conn_id: OxConnectionId,
        session_id: SessionId,
    ) {
        self.next_attach_gen = self.next_attach_gen.saturating_add(1);
        let attach_gen = self.next_attach_gen;
        if let Some(entry) = self.ox_conns.get_mut(&conn_id) {
            entry
                .attached_sessions
                .entry(session_id)
                .and_modify(|state| {
                    state.attach_gen = attach_gen;
                    state.active_streams = state.active_streams.saturating_add(1);
                })
                .or_insert(AttachedSessionState {
                    handoff: None,
                    attach_gen,
                    active_streams: 1,
                });
            // A genuinely newer attachment supersedes any pending clean-detach revocation and
            // clears stale detached entries left on other live connections.
            self.pending_clean_detach_revocations.remove(&session_id);
            for (&other_id, other) in &mut self.ox_conns {
                if other_id != conn_id
                    && other
                        .attached_sessions
                        .get(&session_id)
                        .is_some_and(|s| s.active_streams == 0)
                {
                    other.attached_sessions.remove(&session_id);
                }
            }
        }
        self.forward_grants
            .associate_session_for_conn(conn_id, session_id)
            .await;
    }

    pub(in crate::backend) async fn handle_unregister_attached_session(
        &mut self,
        conn_id: OxConnectionId,
        session_id: SessionId,
    ) {
        let mut detached_gen = None;
        let mut username = None;
        if let Some(entry) = self.ox_conns.get_mut(&conn_id)
            && let Some(state) = entry.attached_sessions.get_mut(&session_id)
        {
            state.active_streams = state.active_streams.saturating_sub(1);
            if state.active_streams == 0 {
                state.handoff = None;
                detached_gen = Some(state.attach_gen);
                username = Some(entry.conn.username.clone());
            }
        }
        let Some(detached_gen) = detached_gen else {
            return;
        };

        let superseded_by_active = self.ox_conns.iter().any(|(&other_id, other)| {
            other_id != conn_id
                && other.conn.connection().close_reason().is_none()
                && other
                    .attached_sessions
                    .get(&session_id)
                    .is_some_and(|s| s.active_streams > 0 && s.attach_gen > detached_gen)
        });
        let superseded_by_pending = self
            .pending_clean_detach_revocations
            .get(&session_id)
            .is_some_and(|&detach_gen| detach_gen > detached_gen);
        if (superseded_by_active || superseded_by_pending)
            && let Some(entry) = self.ox_conns.get_mut(&conn_id)
        {
            entry.attached_sessions.remove(&session_id);
        }

        if superseded_by_pending && !self.has_live_active_attachment(session_id) {
            self.pending_clean_detach_revocations.remove(&session_id);
            let user = username.as_deref().unwrap_or("");
            self.revoke_session_challenges(
                user,
                session_id,
                "deferred clean client detach after last older stream detached",
            )
            .await;
        }
    }

    pub(super) async fn quic_disconnected(&mut self, conn_id: OxConnectionId) {
        let Some(entry) = self.ox_conns.remove(&conn_id) else {
            return;
        };
        entry.conn.cancel_bound_forward_relays();
        if entry.attached_sessions.is_empty() {
            return;
        }

        let clean_exit = entry.conn.closed_by_clean_client_exit();
        for (session_id, state) in entry.attached_sessions {
            let closed_gen = state.attach_gen;
            let mut has_newer_live = false;
            let mut has_older_live = false;
            for other in self.ox_conns.values() {
                if other.conn.connection().close_reason().is_some() {
                    continue;
                }
                if let Some(other_state) = other.attached_sessions.get(&session_id)
                    && other_state.active_streams > 0
                {
                    if other_state.attach_gen > closed_gen {
                        has_newer_live = true;
                    } else {
                        has_older_live = true;
                    }
                }
            }

            if clean_exit {
                if !has_newer_live && !has_older_live {
                    self.pending_clean_detach_revocations.remove(&session_id);
                    self.revoke_session_challenges(
                        &entry.conn.username,
                        session_id,
                        "clean client detach",
                    )
                    .await;
                } else if !has_newer_live && has_older_live {
                    self.pending_clean_detach_revocations
                        .entry(session_id)
                        .and_modify(|g| *g = (*g).max(closed_gen))
                        .or_insert(closed_gen);
                }
            } else if !has_newer_live
                && !has_older_live
                && self
                    .pending_clean_detach_revocations
                    .get(&session_id)
                    .is_some_and(|&detach_gen| detach_gen > closed_gen)
            {
                self.pending_clean_detach_revocations.remove(&session_id);
                self.revoke_session_challenges(
                    &entry.conn.username,
                    session_id,
                    "deferred clean client detach after older connection dropped",
                )
                .await;
            }
        }
    }

    fn has_live_active_attachment(&self, session_id: SessionId) -> bool {
        self.ox_conns.values().any(|other| {
            other.conn.connection().close_reason().is_none()
                && other
                    .attached_sessions
                    .get(&session_id)
                    .is_some_and(|s| s.active_streams > 0)
        })
    }

    async fn revoke_session_challenges(&self, username: &str, session_id: SessionId, reason: &str) {
        let Some(pool) = self.challenge_pool.clone() else {
            return;
        };
        match pool.revoke_session(session_id).await {
            Ok(revoked) if revoked > 0 => {
                debug!(
                    user = %username,
                    %session_id,
                    revoked,
                    reason,
                    "revoked RAM-only SessionReconnect challenges"
                );
            }
            Ok(_) => {}
            Err(err) => {
                debug!(
                    user = %username,
                    %session_id,
                    reason,
                    error = %err,
                    "failed revoking SessionReconnect challenges"
                );
            }
        }
    }
}
