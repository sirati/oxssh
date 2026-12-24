use super::*;

pub(super) async fn run_grant_actor(
    mut rx: mpsc::Receiver<GrantCmd>,
    idle_ttl: Duration,
    max_lifetime: Duration,
    max_per_user: usize,
    max_total: usize,
) {
    let mut grants: HashMap<SessionId, StoredGrant> = HashMap::new();
    while let Some(cmd) = rx.recv().await {
        let now = Instant::now();
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        grants.retain(|_, g| {
            now.saturating_duration_since(g.last_used) < idle_ttl
                && now.saturating_duration_since(g.minted_at) < max_lifetime
                && !g.snapshot.constraints.is_expired_at(now_unix)
        });
        match cmd {
            GrantCmd::Mint {
                snapshot,
                conn_id,
                sessions,
                reply,
            } => {
                if snapshot.constraints.is_expired_at(now_unix) {
                    let _ = reply.send(Err(OxError::AuthFailed(
                        "authenticating key or certificate has expired".into(),
                    )));
                    continue;
                }
                let user_count = grants
                    .values()
                    .filter(|g| g.snapshot.username == snapshot.username)
                    .count();
                if user_count >= max_per_user
                    && let Some(oldest_id) = grants
                        .iter()
                        .filter(|(_, g)| g.snapshot.username == snapshot.username)
                        .min_by_key(|(_, g)| g.last_used)
                        .map(|(&id, _)| id)
                {
                    grants.remove(&oldest_id);
                }
                if grants.len() >= max_total {
                    let _ = reply.send(Err(OxError::RateLimited(
                        "too many active forwarding grants".into(),
                    )));
                    continue;
                }
                let grant_id = SessionId(rand::random());
                let secret_bytes: [u8; 32] = rand::random();
                grants.insert(
                    grant_id,
                    StoredGrant {
                        secret: Zeroizing::new(secret_bytes),
                        snapshot,
                        minted_at: now,
                        last_used: now,
                        minted_conn_id: conn_id,
                        attached_sessions: sessions.into_iter().collect(),
                    },
                );
                let _ = reply.send(Ok((grant_id, ResumeSecret(secret_bytes))));
            }
            GrantCmd::Verify {
                username,
                grant_id,
                grant_secret,
                reply,
            } => {
                let verified = grants.get_mut(&grant_id).and_then(|stored| {
                    let secret_ok = ct_eq_sha256(stored.secret.as_slice(), &grant_secret.0);
                    if secret_ok && stored.snapshot.username == username {
                        stored.last_used = now;
                        Some(stored.snapshot.clone())
                    } else {
                        None
                    }
                });
                let _ = reply.send(verified);
            }
            GrantCmd::Lookup { grant_id, reply } => {
                let found = grants.get_mut(&grant_id).map(|stored| {
                    stored.last_used = now;
                    stored.snapshot.clone()
                });
                let _ = reply.send(found);
            }
            GrantCmd::Revoke {
                username,
                grant_id,
                grant_secret,
                reply,
            } => {
                let can_remove = grants.get(&grant_id).is_some_and(|stored| {
                    ct_eq_sha256(stored.secret.as_slice(), &grant_secret.0)
                        && stored.snapshot.username == username
                });
                if can_remove {
                    grants.remove(&grant_id);
                }
                let _ = reply.send(can_remove);
            }
            GrantCmd::AssociateSessionForConn {
                conn_id,
                session_id,
                reply,
            } => {
                for stored in grants.values_mut() {
                    if stored.minted_conn_id == Some(conn_id) {
                        stored.attached_sessions.insert(session_id);
                    }
                }
                let _ = reply.send(());
            }
            GrantCmd::AssociateSessionForGrant {
                grant_id,
                session_id,
                reply,
            } => {
                if let Some(stored) = grants.get_mut(&grant_id) {
                    stored.attached_sessions.insert(session_id);
                }
                let _ = reply.send(());
            }
            GrantCmd::OnSessionEnded { session_id, reply } => {
                let mut revoked = Vec::new();
                grants.retain(|&gid, stored| {
                    if stored.attached_sessions.remove(&session_id)
                        && stored.attached_sessions.is_empty()
                    {
                        revoked.push(gid);
                        false
                    } else {
                        true
                    }
                });
                let _ = reply.send(revoked);
            }
            #[cfg(test)]
            GrantCmd::Count { reply } => {
                let _ = reply.send(grants.len());
            }
        }
    }
}
