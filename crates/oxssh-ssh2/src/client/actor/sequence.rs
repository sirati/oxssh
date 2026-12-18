use super::*;

mod local_keys;
impl ClientActor {
    pub(super) async fn do_auth_sequence(&mut self, cfg: &Ssh2AuthConfig) -> Result<AuthSummary> {
        let user = &cfg.username;

        // 1. Initial "none" probe to discover server-supported methods (matches OpenSSH).
        let mut allowed_methods: Option<Vec<MethodKind>> = None;
        match self.do_auth_none(user).await? {
            AuthOutcome::Success => {
                if cfg.allow_none_auth {
                    return Ok(AuthSummary {
                        username: user.clone(),
                        method: "none".into(),
                        key_fingerprint: None,
                    });
                }
                return Ok(AuthSummary {
                    username: user.clone(),
                    method: "none".into(),
                    key_fingerprint: None,
                });
            }
            AuthOutcome::PartialSuccess { remaining_methods }
            | AuthOutcome::Rejected { remaining_methods } => {
                if !remaining_methods.is_empty() {
                    debug!(
                        target: "oxssh_diag::d1",
                        "Authentications that can continue: {}",
                        format_method_kinds(&remaining_methods)
                    );
                    allowed_methods = Some(remaining_methods);
                }
            }
        }

        // 2. Public-key authentication (OpenSSH parity ordering):
        //    2a. ssh-agent identities matching explicitly configured in-memory keys / IdentityFiles
        //        (avoids passphrase prompts for encrypted keys already loaded in the agent while
        //        NEVER offering unrelated generic agent keys ahead of `-i` / `IdentityFile`)
        //    2b. In-memory private keys / certificates
        //    2c. Disk IdentityFiles + companion / explicit CertificateFiles
        //    2d. Remaining generic ssh-agent identities (only when `!identities_only`)
        if cfg.pubkey_auth && method_allowed(&allowed_methods, MethodKind::PublicKey) {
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
                                            return Ok(AuthSummary {
                                                username: user.clone(),
                                                method: "publickey(agent)".into(),
                                                key_fingerprint: batch.matched_fingerprint,
                                            });
                                        }
                                        AuthOutcome::PartialSuccess { remaining_methods } => {
                                            allowed_methods = Some(remaining_methods);
                                        }
                                        AuthOutcome::Rejected { remaining_methods } => {
                                            if !remaining_methods.is_empty() {
                                                allowed_methods = Some(remaining_methods);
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

            if let Some(summary) = self
                .try_local_identities(
                    cfg,
                    &mut allowed_methods,
                    &mut rejected_raw_keys,
                    &mut rejected_certs,
                )
                .await?
            {
                return Ok(summary);
            }

            // 2d. Remaining generic ssh-agent identities (only when `!identities_only`)
            if cfg.try_agent
                && !cfg.identities_only
                && method_allowed(&allowed_methods, MethodKind::PublicKey)
                && let Some(mut agent) = agent_conn
                && !remaining_agent_identities.is_empty()
            {
                match self
                    .try_agent_identities(user, &mut agent, remaining_agent_identities)
                    .await
                {
                    Ok(batch) => match batch.outcome {
                        AuthOutcome::Success => {
                            return Ok(AuthSummary {
                                username: user.clone(),
                                method: "publickey(agent)".into(),
                                key_fingerprint: batch.matched_fingerprint,
                            });
                        }
                        AuthOutcome::PartialSuccess { remaining_methods } => {
                            allowed_methods = Some(remaining_methods);
                        }
                        AuthOutcome::Rejected { remaining_methods } => {
                            if !remaining_methods.is_empty() {
                                allowed_methods = Some(remaining_methods);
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

        // 3. Keyboard-interactive authentication.
        if cfg.kbd_interactive_auth
            && !cfg.batch_mode
            && method_allowed(&allowed_methods, MethodKind::KeyboardInteractive)
            && let Some(ref callback) = cfg.kbd_interactive_handler
        {
            debug!(
                target: "oxssh_diag::d1",
                "Next authentication method: keyboard-interactive"
            );
            match self
                .do_auth_kbd_interactive(user, cfg.kbd_interactive_submethods.clone(), callback)
                .await?
            {
                AuthOutcome::Success => {
                    return Ok(AuthSummary {
                        username: user.clone(),
                        method: "keyboard-interactive".into(),
                        key_fingerprint: None,
                    });
                }
                AuthOutcome::PartialSuccess { remaining_methods } => {
                    allowed_methods = Some(remaining_methods);
                }
                AuthOutcome::Rejected { remaining_methods } => {
                    if !remaining_methods.is_empty() {
                        allowed_methods = Some(remaining_methods);
                    }
                }
            }
        }

        // 4. Password authentication.
        if cfg.password_auth && method_allowed(&allowed_methods, MethodKind::Password) {
            debug!(
                target: "oxssh_diag::d1",
                "Next authentication method: password"
            );
            let pw = if let Some(ref static_pw) = cfg.password {
                Some(static_pw.clone())
            } else if !cfg.batch_mode {
                if let Some(ref provider) = cfg.password_provider {
                    provider(user.clone(), String::new()).await
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(password) = pw {
                match self.do_auth_password(user, &password).await? {
                    AuthOutcome::Success => {
                        return Ok(AuthSummary {
                            username: user.clone(),
                            method: "password".into(),
                            key_fingerprint: None,
                        });
                    }
                    AuthOutcome::PartialSuccess { remaining_methods } => {
                        return Err(OxError::AuthFailed(format!(
                            "authentication partially succeeded; remaining methods required: {remaining_methods:?}"
                        )));
                    }
                    AuthOutcome::Rejected { .. } => {}
                }
            }
        }

        Err(OxError::AuthFailed(format!(
            "all configured SSH authentication methods failed for user '{user}'"
        )))
    }
}
