use super::*;

impl ClientActor {
    pub(super) async fn public_key_round(
        &mut self,
        cfg: &Ssh2AuthConfig,
        allowed_methods: &mut Option<Vec<MethodKind>>,
        used: &mut Vec<String>,
    ) -> Result<Option<AuthSummary>> {
        let user = &cfg.username;
        // 2. Public-key authentication (OpenSSH parity ordering):
        //    2a. ssh-agent identities matching explicitly configured in-memory keys / IdentityFiles
        //        (avoids passphrase prompts for encrypted keys already loaded in the agent while
        //        NEVER offering unrelated generic agent keys ahead of `-i` / `IdentityFile`)
        //    2b. In-memory private keys / certificates
        //    2c. Disk IdentityFiles + companion / explicit CertificateFiles
        //    2d. Remaining generic ssh-agent identities (only when `!identities_only`)
        if cfg.pubkey_auth && method_allowed(allowed_methods, MethodKind::PublicKey) {
            let configured_pubkeys =
                load_filter_public_keys(&cfg.in_memory_keys, &cfg.identity_files);
            let mut agent_conn: Option<AgentClient<BoxAgentStream>> = None;
            let mut remaining_agent_identities: Vec<AgentIdentity> = Vec::new();
            let mut rejected_raw_keys: Vec<KeyData> = Vec::new();
            let mut rejected_certs: Vec<Certificate> = Vec::new();

            if cfg.try_agent {
                debug!(
                    target: "oxssh_diag::d1",
                    "Trying SSH agent ({})",
                    describe_agent_spec(&cfg.agent)
                );
                match self.connect_and_list_agent(&cfg.agent).await {
                    Ok((mut agent, identities)) => {
                        debug!(
                            target: "oxssh_diag::d2",
                            "SSH agent returned {} identity(ies)",
                            identities.len()
                        );
                        let mut matching: Vec<(usize, bool, AgentIdentity)> = Vec::new();
                        for (idx, id) in identities.into_iter().enumerate() {
                            let pk = id.public_key();
                            let alg = pk.algorithm().to_string();
                            let fp = ssh_fingerprint_sha256(&pk);
                            if used.contains(&fp) {
                                continue;
                            }
                            let comment = pk.comment();
                            if let Some(pos) = configured_pubkeys
                                .iter()
                                .position(|allowed| allowed.key_data() == pk.key_data())
                            {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Agent key #{}: {} {} comment=\"{}\" (matched configured identity)",
                                    idx + 1,
                                    alg,
                                    fp,
                                    comment
                                );
                                // Try certificates before raw keys for the same configured identity.
                                let is_raw = matches!(id, AgentIdentity::PublicKey { .. });
                                matching.push((pos, is_raw, id));
                            } else if !cfg.identities_only {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Agent key #{}: {} {} comment=\"{}\" (queued)",
                                    idx + 1,
                                    alg,
                                    fp,
                                    comment
                                );
                                remaining_agent_identities.push(id);
                            } else {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Agent key #{}: {} {} comment=\"{}\" (skipped: IdentitiesOnly=yes)",
                                    idx + 1,
                                    alg,
                                    fp,
                                    comment
                                );
                            }
                        }
                        matching.sort_by_key(|(pos, is_raw, _)| (*pos, *is_raw));
                        let matching_ids: Vec<AgentIdentity> =
                            matching.into_iter().map(|(_, _, id)| id).collect();

                        // 2a. Try agent identities matching configured keys/files first.
                        if !matching_ids.is_empty() {
                            match self
                                .try_agent_identities(user, &mut agent, matching_ids)
                                .await
                            {
                                Ok(batch) => {
                                    rejected_raw_keys.extend(batch.rejected_raw_keys);
                                    rejected_certs.extend(batch.rejected_certs);
                                    match batch.outcome {
                                        AuthOutcome::Success => {
                                            return Ok(Some(AuthSummary {
                                                username: user.clone(),
                                                method: "publickey(agent)".into(),
                                                key_fingerprint: batch.matched_fingerprint,
                                            }));
                                        }
                                        AuthOutcome::PartialSuccess { remaining_methods } => {
                                            *allowed_methods = Some(remaining_methods);
                                            used.push(batch.matched_fingerprint.ok_or_else(
                                                || {
                                                    OxError::AuthFailed(
                                                        "missing factor key identity".into(),
                                                    )
                                                },
                                            )?);
                                            return Ok(None);
                                        }
                                        AuthOutcome::Rejected { remaining_methods } => {
                                            if !remaining_methods.is_empty() {
                                                *allowed_methods = Some(remaining_methods);
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    if matches!(e, OxError::Transport(_)) {
                                        return Err(e);
                                    }
                                    debug!(error = %e, "ssh-agent auth failed; falling back to identity files");
                                }
                            }
                        }

                        agent_conn = Some(agent);
                    }
                    Err(e) => {
                        debug!(
                            target: "oxssh_diag::d2",
                            "SSH agent unavailable ({}); falling back to identity files",
                            e
                        );
                    }
                }
            }

            let prior_keys = used.len();
            if let Some(summary) = self
                .try_local_identities(
                    cfg,
                    allowed_methods,
                    used,
                    &mut rejected_raw_keys,
                    &mut rejected_certs,
                )
                .await?
            {
                return Ok(Some(summary));
            }

            if used.len() != prior_keys {
                return Ok(None);
            }

            // 2d. Remaining generic ssh-agent identities (only when `!identities_only`)
            if cfg.try_agent
                && !cfg.identities_only
                && method_allowed(allowed_methods, MethodKind::PublicKey)
                && let Some(mut agent) = agent_conn
                && !remaining_agent_identities.is_empty()
            {
                match self
                    .try_agent_identities(user, &mut agent, remaining_agent_identities)
                    .await
                {
                    Ok(batch) => match batch.outcome {
                        AuthOutcome::Success => {
                            return Ok(Some(AuthSummary {
                                username: user.clone(),
                                method: "publickey(agent)".into(),
                                key_fingerprint: batch.matched_fingerprint,
                            }));
                        }
                        AuthOutcome::PartialSuccess { remaining_methods } => {
                            *allowed_methods = Some(remaining_methods);
                            used.push(batch.matched_fingerprint.ok_or_else(|| {
                                OxError::AuthFailed("missing factor key identity".into())
                            })?);
                            return Ok(None);
                        }
                        AuthOutcome::Rejected { remaining_methods } => {
                            if !remaining_methods.is_empty() {
                                *allowed_methods = Some(remaining_methods);
                            }
                        }
                    },
                    Err(e) => {
                        if matches!(e, OxError::Transport(_)) {
                            return Err(e);
                        }
                        debug!(error = %e, "generic ssh-agent auth failed; continuing");
                    }
                }
            }
        }

        Ok(None)
    }
}
