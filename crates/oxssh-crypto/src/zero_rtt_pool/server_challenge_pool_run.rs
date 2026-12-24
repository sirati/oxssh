use super::*;

impl ServerChallengePool {
    pub(super) async fn run(mut self, mut rx: mpsc::Receiver<ServerPoolCmd>) {
        let tick = self.config.sweep_interval.max(Duration::from_millis(10));
        let mut sweep_timer = interval(tick);
        sweep_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Consume immediate first tick.
        sweep_timer.tick().await;

        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(ServerPoolCmd::Issue {
                            username,
                            client_ssh_pubkey_openssh,
                            client_device_binding,
                            count,
                            reply,
                        }) => {
                            let res = self.handle_issue(
                                username,
                                client_ssh_pubkey_openssh,
                                client_device_binding,
                                count,
                            );
                            let _ = reply.send(res);
                        }
                        Some(ServerPoolCmd::IssueSession {
                            username,
                            session_id,
                            resume_secret_digest,
                            client_device_binding,
                            count,
                            reply,
                        }) => {
                            let res = self.handle_issue_session(
                                username,
                                session_id,
                                resume_secret_digest,
                                client_device_binding,
                                count,
                            );
                            let _ = reply.send(res);
                        }
                        Some(ServerPoolCmd::Verify {
                            envelope_bytes,
                            tls_auth_secret,
                            reply,
                        }) => {
                            let res = self.handle_verify(&envelope_bytes, tls_auth_secret);
                            let _ = reply.send(res);
                        }
                        Some(ServerPoolCmd::RevokeUser { username, reply }) => {
                            let count = self.handle_revoke_user(&username);
                            let _ = reply.send(count);
                        }
                        Some(ServerPoolCmd::RevokeSession { session_id, reply }) => {
                            let count = self.handle_revoke_session(session_id);
                            let _ = reply.send(count);
                        }
                        Some(ServerPoolCmd::Stats { reply }) => {
                            let _ = reply.send(self.compute_stats());
                        }
                        Some(ServerPoolCmd::Shutdown { reply }) => {
                            let result = self.persist_vault();
                            drop(self);
                            let _ = reply.send(result);
                            break;
                        }
                        None => {
                            let _ = self.persist_vault();
                            break;
                        }
                    }
                }
                _ = sweep_timer.tick() => {
                    self.sweep_expired_claimed();
                }
            }
        }
    }

    pub(super) fn handle_issue(
        &mut self,
        username: String,
        client_ssh_pubkey_openssh: String,
        client_device_binding: [u8; 32],
        count: usize,
    ) -> Result<Vec<IssuedChallenge>> {
        if username.is_empty() {
            return Err(OxError::Config(
                "empty username for challenge issuance".into(),
            ));
        }
        let parsed_pk = parse_openssh_pubkey(&client_ssh_pubkey_openssh)?;
        let ssh_pubkey_fingerprint = ssh_fingerprint_sha256(&parsed_pk);

        let max_per_user = self.config.max_challenges_per_user.max(1);
        let to_issue = count.clamp(1, max_per_user);
        let mut issued = Vec::with_capacity(to_issue);

        for _ in 0..to_issue {
            let mut challenge_id = [0u8; 16];
            loop {
                fill_random(&mut challenge_id)?;
                if !self.records.contains_key(&challenge_id) {
                    break;
                }
            }
            let mut challenge_secret = Zeroizing::new([0u8; 32]);
            fill_random(&mut *challenge_secret)?;
            let (eph_priv, eph_pub) = generate_x25519_keypair()?;

            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.total_issued = self.total_issued.saturating_add(1);

            issued.push(IssuedChallenge {
                challenge_id,
                challenge_secret: *challenge_secret,
                server_eph_x25519_pub: eph_pub,
            });

            self.insert_record(StoredChallenge {
                challenge_id,
                challenge_secret,
                server_eph_x25519_priv: eph_priv,
                username: username.clone(),
                scope: ChallengeScope::GeneralLogin {
                    client_ssh_pubkey_openssh: client_ssh_pubkey_openssh.clone(),
                    client_ssh_pubkey: parsed_pk.clone(),
                    ssh_pubkey_fingerprint: ssh_pubkey_fingerprint.clone(),
                },
                client_device_binding: Zeroizing::new(client_device_binding),
                issued_seq: seq,
                state: ChallengeState::Unused,
            });
        }

        self.enforce_caps(&username);
        self.persist_vault()?;
        Ok(issued)
    }

    pub(super) fn handle_issue_session(
        &mut self,
        username: String,
        session_id: SessionId,
        resume_secret_digest: Zeroizing<[u8; 32]>,
        client_device_binding: [u8; 32],
        count: usize,
    ) -> Result<Vec<IssuedChallenge>> {
        if username.is_empty() {
            return Err(OxError::Config(
                "empty username for session challenge issuance".into(),
            ));
        }

        let to_issue = count.clamp(1, MAX_CHALLENGES_PER_SESSION);
        let mut issued = Vec::with_capacity(to_issue);

        for _ in 0..to_issue {
            let mut challenge_id = [0u8; 16];
            loop {
                fill_random(&mut challenge_id)?;
                if !self.records.contains_key(&challenge_id) {
                    break;
                }
            }
            let mut challenge_secret = Zeroizing::new([0u8; 32]);
            fill_random(&mut *challenge_secret)?;
            let (eph_priv, eph_pub) = generate_x25519_keypair()?;

            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.total_issued = self.total_issued.saturating_add(1);

            issued.push(IssuedChallenge {
                challenge_id,
                challenge_secret: *challenge_secret,
                server_eph_x25519_pub: eph_pub,
            });

            self.insert_record(StoredChallenge {
                challenge_id,
                challenge_secret,
                server_eph_x25519_priv: eph_priv,
                username: username.clone(),
                scope: ChallengeScope::SessionReconnect {
                    session_id,
                    resume_secret_digest: resume_secret_digest.clone(),
                },
                client_device_binding: Zeroizing::new(client_device_binding),
                issued_seq: seq,
                state: ChallengeState::Unused,
            });
        }

        let evicted_general = self.enforce_session_caps(session_id);
        // Session challenges are strictly RAM-only: only touch disk if global cap evicted a
        // disk-backed GeneralLogin challenge.
        if evicted_general {
            self.persist_vault()?;
        }
        Ok(issued)
    }

    pub(super) fn enforce_caps(&mut self, username: &str) {
        // 1. Per-user unused cap (GeneralLogin challenges): evict oldest unused for this user.
        let max_per_user = self.config.max_challenges_per_user.max(1);
        let mut user_unused: Vec<(u64, [u8; 16])> = self
            .records
            .values()
            .filter(|r| {
                r.username == username
                    && matches!(r.state, ChallengeState::Unused)
                    && matches!(r.scope, ChallengeScope::GeneralLogin { .. })
            })
            .map(|r| (r.issued_seq, r.challenge_id))
            .collect();
        if user_unused.len() > max_per_user {
            user_unused.sort_unstable_by_key(|(seq, _)| *seq);
            let excess = user_unused.len() - max_per_user;
            for &(_, id) in &user_unused[..excess] {
                if self.remove_record(&id).is_some() {
                    self.total_burned = self.total_burned.saturating_add(1);
                }
            }
        }

        // 2. Global cap: evict globally oldest unused challenges.
        let _ = self.enforce_global_cap();
    }

    pub(super) fn enforce_session_caps(&mut self, session_id: SessionId) -> bool {
        // 1. Per-session unused cap: evict oldest unused challenges for this session.
        let mut sess_unused: Vec<(u64, [u8; 16])> = self
            .records
            .values()
            .filter(|r| {
                matches!(r.state, ChallengeState::Unused)
                    && matches!(
                        r.scope,
                        ChallengeScope::SessionReconnect { session_id: sid, .. } if sid == session_id
                    )
            })
            .map(|r| (r.issued_seq, r.challenge_id))
            .collect();
        if sess_unused.len() > MAX_CHALLENGES_PER_SESSION {
            sess_unused.sort_unstable_by_key(|(seq, _)| *seq);
            let excess = sess_unused.len() - MAX_CHALLENGES_PER_SESSION;
            for &(_, id) in &sess_unused[..excess] {
                if self.remove_record(&id).is_some() {
                    self.total_burned = self.total_burned.saturating_add(1);
                }
            }
        }

        // 2. Global cap: evict globally oldest unused challenges.
        self.enforce_global_cap()
    }
}
