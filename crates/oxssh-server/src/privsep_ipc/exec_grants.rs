//! The network child can ask for an exec only under a parent-verified login.
//! Never trust a child-supplied environment, identity or forced command.
use super::*;
use std::time::Instant;

const MAX_LOGINS: usize = 4096;
const IDLE: Duration = Duration::from_secs(3600);

// A second, parent-owned freshness check is required even if the child has
// already deduplicated the network packet. Record only verified logins.
#[derive(Clone, Copy)]
enum Proof {
    Early(HandshakeId, u8, u64),
    Tls([u8; 32]),
    Interactive,
}

impl Proof {
    fn from_method(method: &PrivsepAuthMethod) -> Self {
        match method {
            PrivsepAuthMethod::ZeroRttFresh {
                handshake_id,
                attempt_idx,
                timestamp_ms,
                ..
            } => Self::Early(*handshake_id, *attempt_idx, *timestamp_ms),
            PrivsepAuthMethod::PublicKey {
                exporter_secret, ..
            } => Self::Tls(Sha256::digest(exporter_secret).into()),
            _ => Self::Interactive,
        }
    }

    fn claim(
        self,
        early: &mut oxssh_proto::ReplayDedupTable,
        tls: &mut std::collections::HashSet<[u8; 32]>,
        started_ms: u64,
        now_ms: u64,
    ) -> bool {
        match self {
            Self::Early(id, attempt, timestamp) => {
                timestamp > started_ms
                    && timestamp <= now_ms
                    && early.check_and_record(id, attempt, timestamp, now_ms)
                        == oxssh_proto::DedupOutcome::AcceptFirst
            }
            // TLS proofs have no signed expiry. Never evict a valid entry
            // while this network child can still present its old transcript.
            Self::Tls(key) => tls.len() < oxssh_proto::MAX_REPLAY_CACHE_ENTRIES && tls.insert(key),
            Self::Interactive => true,
        }
    }
}

#[derive(Clone)]
pub(super) struct Login {
    proof: Proof,
    generation: std::sync::Weak<ServerConfig>,
    account: UserAccountSummary,
    presented_key: Option<String>,
    user: String,
    peer: SocketAddr,
    permissions: AuthorizedPermissions,
}

impl Login {
    pub(super) fn check_binding(
        &self,
        cfg: &InProcessPrivsepConfig,
        account: &UserAccountSummary,
    ) -> Result<()> {
        if self.account != *account
            || !self
                .generation
                .ptr_eq(&Arc::downgrade(&cfg.config_rx.borrow()))
        {
            return Err(denied());
        }
        Ok(())
    }
}

pub(super) enum Action {
    Issue(Box<Login>, oneshot::Sender<Result<ResumeSecret>>),
    Reserve(
        ResumeSecret,
        oneshot::Sender<Result<(SessionId, ResumeSecret)>>,
    ),
    Claim(
        ResumeSecret,
        SessionId,
        ResumeSecret,
        oneshot::Sender<Result<Login>>,
    ),
    Release(ResumeSecret),
}

fn digest(secret: &ResumeSecret) -> [u8; 32] {
    Sha256::digest(secret.0.as_slice()).into()
}

fn denied() -> OxError {
    OxError::PermissionDenied("privsep request is not authorized".into())
}

pub(super) fn registry() -> mpsc::Sender<Action> {
    let started_ms = oxssh_transport::now_unix_ms();
    let (tx, mut rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let mut active = HashMap::<[u8; 32], (Instant, Box<Login>)>::new();
        let mut reservations = HashMap::<SessionId, ([u8; 32], ResumeSecret, Instant)>::new();
        let mut early = oxssh_proto::ReplayDedupTable::with_defaults();
        let mut tls = std::collections::HashSet::new();
        while let Some(action) = rx.recv().await {
            let now = Instant::now();
            match action {
                Action::Issue(login, reply) => {
                    active.retain(|_, (last, _)| now.duration_since(*last) < IDLE);
                    if active.len() >= MAX_LOGINS
                        || !login.proof.claim(
                            &mut early,
                            &mut tls,
                            started_ms,
                            oxssh_transport::now_unix_ms(),
                        )
                    {
                        let _ = reply.send(Err(denied()));
                        continue;
                    }
                    match generate_resume_secret() {
                        Ok(secret) => {
                            let key = digest(&secret);
                            if reply.send(Ok(secret)).is_ok() {
                                active.insert(key, (now, login));
                            }
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                Action::Reserve(token, reply) => {
                    let owner = digest(&token);
                    reservations.retain(|_, (_, _, created)| {
                        now.duration_since(*created) < Duration::from_secs(60)
                    });
                    let result = (|| {
                        if reservations.len() >= MAX_LOGINS
                            || !active
                                .get(&owner)
                                .is_some_and(|(last, _)| now.duration_since(*last) < IDLE)
                        {
                            return Err(denied());
                        }
                        let id = generate_session_id()?;
                        let secret = generate_resume_secret()?;
                        reservations.insert(id, (owner, secret.clone(), now));
                        Ok((id, secret))
                    })();
                    let _ = reply.send(result);
                }
                Action::Claim(token, id, secret, reply) => {
                    let owner = digest(&token);
                    let result = (|| {
                        let (bound, expected, created) =
                            reservations.get(&id).ok_or_else(denied)?;
                        if bound != &owner
                            || expected != &secret
                            || now.duration_since(*created) >= Duration::from_secs(60)
                        {
                            return Err(denied());
                        }
                        reservations.remove(&id);
                        let (last, login) = active.get_mut(&owner).ok_or_else(denied)?;
                        if now.duration_since(*last) >= IDLE {
                            return Err(denied());
                        }
                        *last = now;
                        Ok(login.as_ref().clone())
                    })();
                    let _ = reply.send(result);
                }
                Action::Release(secret) => {
                    let owner = digest(&secret);
                    active.remove(&owner);
                    reservations.retain(|_, (bound, _, _)| bound != &owner);
                }
            }
        }
    });
    tx
}

pub(super) async fn dispatch(
    auth: &PrivsepAuthHandle,
    grants: &mpsc::Sender<Action>,
    req: PrivsepRequest,
) -> Result<PrivsepResponse> {
    let cfg = auth.authority.as_deref().ok_or_else(denied)?;
    match req {
        PrivsepRequest::VerifyAuth {
            username,
            peer_addr,
            method,
        } => {
            let generation = Arc::downgrade(&cfg.config_rx.borrow());
            let presented_key = match &method {
                PrivsepAuthMethod::PublicKey {
                    public_key_openssh,
                    certificate_openssh,
                    ..
                } => Some(
                    certificate_openssh
                        .as_ref()
                        .unwrap_or(public_key_openssh)
                        .clone(),
                ),
                PrivsepAuthMethod::ZeroRttFresh {
                    public_key_openssh, ..
                } => Some(public_key_openssh.clone()),
                _ => None,
            };
            let proof = Proof::from_method(&method);
            let account = crate::auth::resolve_user_account(
                &username,
                cfg.single_user,
                cfg.overrides.allow_virtual_users,
            );
            let probe = matches!(method, PrivsepAuthMethod::PublicKeyProbe { .. });
            let mut out = auth.verify_auth(&username, peer_addr, method).await?;
            if !probe && out.accepted && !out.probe_ok && out.challenge.is_none() {
                let permissions = out.permissions.clone().ok_or_else(denied)?.into();
                let eff = out.effective.as_deref().ok_or_else(denied)?;
                if !eff.login_allowed {
                    return Err(denied());
                }
                crate::backend::privsep_exec_policy(&username, eff, &permissions)?;
                let policy = auth.get_effective_policy(&username, peer_addr.ip()).await?;
                if &policy.effective != eff || policy.account != account? {
                    return Err(denied());
                }
                let login = Box::new(Login {
                    generation,
                    account: policy.account,
                    presented_key,
                    proof,
                    user: username,
                    peer: peer_addr,
                    permissions,
                });
                login.check_binding(cfg, &login.account)?;
                out.exec_grant = Some(ask(grants, |reply| Action::Issue(login, reply)).await??);
            }
            Ok(PrivsepResponse::AuthVerified(out))
        }
        PrivsepRequest::ReserveExec(token) => {
            let (id, secret) = ask(grants, |reply| Action::Reserve(token, reply)).await??;
            Ok(PrivsepResponse::ExecReserved(id, secret))
        }
        PrivsepRequest::SpawnSession(mut s) => {
            let token = s.exec_grant.take().ok_or_else(denied)?;
            let id = s.session_id.ok_or_else(denied)?;
            let secret = s.resume_secret.clone().ok_or_else(denied)?;
            let login = ask(grants, |reply| Action::Claim(token, id, secret, reply)).await??;
            if s.username != login.user
                || s.pty.is_some()
                || !s.env.is_empty()
                || s.cwd.is_some()
                || s.survival_bind_ip.is_some()
            {
                return Err(denied());
            }
            let SpawnCommandSpec::Command(requested) = s.command else {
                return Err(denied());
            };
            let policy = auth
                .get_effective_policy(&login.user, login.peer.ip())
                .await?;
            login.check_binding(cfg, &policy.account)?;
            let eff = &policy.effective;
            if let Some(key) = &login.presented_key {
                let (verifier, current) = auth
                    .resolve_authorized_keys(&login.user, login.peer.ip())
                    .await?;
                let presented = parse_openssh_pubkey(key)?;
                if !current.pubkey_authentication
                    || current != *eff
                    || verifier.authorize(&login.user, &presented, login.peer.ip())?
                        != login.permissions
                {
                    return Err(denied());
                }
            }
            if !eff.login_allowed || policy.account.username != login.user {
                return Err(denied());
            }
            let forced = crate::backend::privsep_exec_policy(&login.user, eff, &login.permissions)?;
            // This child only implements non-PTY exec. Rebuild the environment
            // from parent-owned policy and avoid accepting arbitrary child input.
            s.env = crate::backend::build_session_env(
                eff,
                &login.permissions,
                &policy.account,
                None,
                login.peer,
                None,
                None,
                None,
                &[],
                forced.as_ref().map(|_| requested.as_str()),
            );
            s.command = SpawnCommandSpec::Command(forced.unwrap_or(requested));
            s.require_ipc = true;
            s.require_post_quantum = eff.require_post_quantum;
            s.idle_timeout_secs = eff.session_timeout_secs;
            s.ring_capacity = DEFAULT_SESSION_RING_BYTES;
            spawn_session_in_parent(cfg, s, Some(&login))
                .await
                .map(PrivsepResponse::SessionSpawned)
        }
        PrivsepRequest::ReleaseExecGrant(secret) => {
            grants
                .send(Action::Release(secret))
                .await
                .map_err(|_| denied())?;
            Ok(PrivsepResponse::ExecGrantReleased)
        }
        PrivsepRequest::SignHostTranscript {
            ref domain,
            ref bytes,
        } if domain != TLS_CERT_BINDING_DOMAIN || bytes.len() != 32 => Err(denied()),
        other => auth.send_request(other).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_checks_signed_time_and_rejects_replayed_attempts_and_exporters() {
        let mut early = oxssh_proto::ReplayDedupTable::with_defaults();
        let mut tls = std::collections::HashSet::new();
        let id = HandshakeId([1; 16]);
        let now = 100_000;
        for invalid in [now - 11, now - 10, now + 1] {
            assert!(!Proof::Early(id, 0, invalid).claim(&mut early, &mut tls, now - 10, now));
        }
        assert!(!Proof::Early(id, 0, 0).claim(&mut early, &mut tls, now - 10, now));
        assert!(Proof::Early(id, 0, now).claim(&mut early, &mut tls, now - 10, now));
        assert!(!Proof::Early(id, 1, now).claim(&mut early, &mut tls, now - 10, now));
        assert!(!Proof::Early(id, 0, now).claim(&mut early, &mut tls, now - 10, now));
        assert!(Proof::Tls([2; 32]).claim(&mut early, &mut tls, now - 10, now));
        assert!(!Proof::Tls([2; 32]).claim(&mut early, &mut tls, now - 10, now + 100_000));
    }
}
