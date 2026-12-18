use super::*;

impl Login {
    pub(in super::super) fn check_binding(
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

pub(super) fn digest(secret: &ResumeSecret) -> [u8; 32] {
    Sha256::digest(secret.0.as_slice()).into()
}

pub(super) fn denied() -> OxError {
    OxError::PermissionDenied("privsep request is not authorized".into())
}

pub(in super::super) fn registry() -> mpsc::Sender<Action> {
    let started_ms = oxssh_transport::now_unix_ms();
    let (tx, mut rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let mut active = HashMap::<[u8; 32], (Instant, Box<Login>)>::new();
        let mut reservations = HashMap::<SessionId, ([u8; 32], ResumeSecret, Instant)>::new();
        let mut early = oxssh_proto::ReplayDedupTable::with_defaults();
        let mut tls = std::collections::HashSet::new();
        let mut prompts = HashMap::<[u8; 32], keyboard::Pending>::new();
        let mut cleanup = tokio::time::interval(Duration::from_secs(10));
        loop {
            let action = tokio::select! {
                action = rx.recv() => match action { Some(a) => a, None => break },
                _ = cleanup.tick() => {
                    prompts.retain(|_,p| p.live());
                    continue;
                }
            };
            let now = Instant::now();
            match action {
                Action::TakePrompt(id, reply) => {
                    let _ =
                        reply.send(prompts.remove(&digest(&id)).filter(keyboard::Pending::live));
                }
                Action::SavePrompt(id, pending, reply) => {
                    let key = digest(&id);
                    if prompts.len() >= 64 || prompts.contains_key(&key) {
                        let _ = reply.send(Err(denied()));
                    } else if reply.send(Ok(())).is_ok() {
                        prompts.insert(key, pending);
                    }
                }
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
