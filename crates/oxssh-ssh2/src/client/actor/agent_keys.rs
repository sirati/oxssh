use super::*;

mod certificates;
pub(super) use certificates::{Offer, select};

impl ClientActor {
    pub(super) async fn connect_and_list_agent(
        &mut self,
        spec: &AgentConnectSpec,
    ) -> Result<(AgentClient<BoxAgentStream>, Vec<AgentIdentity>)> {
        let mut agent = connect_agent_client(spec).await?;
        let binding = self
            .handle
            .as_unauthenticated_mut()?
            .agent_session_binding()
            .cloned();
        if let Some(ref b) = binding
            && let Err(e) = agent.bind_session(b, false).await
        {
            debug!(
                error = %e,
                "ssh-agent did not accept session-bind@openssh.com during auth; continuing"
            );
        }

        list_agent_identities(agent).await
    }

    pub(super) async fn try_agent_identities(
        &mut self,
        user: &str,
        agent: &mut AgentClient<BoxAgentStream>,
        identities: Vec<Offer>,
    ) -> Result<AgentBatchResult> {
        let mut last_remaining = Vec::new();
        let mut rejected_raw_keys = Vec::new();
        let mut rejected_certs = Vec::new();

        for Offer {
            identity,
            sign_with_subject,
        } in identities
        {
            let pubkey = identity.public_key();
            if !self.accepts_identity_size(&pubkey) {
                continue;
            }
            let alg = pubkey.algorithm().to_string();
            let fp = ssh_fingerprint_sha256(&pubkey);
            let comment = pubkey.comment();
            let label = if comment.is_empty() {
                "agent".to_owned()
            } else {
                comment.to_string()
            };
            // Enforce algorithm strength before offering to server.
            if let Err(e) = oxssh_crypto::keys::validate_public_key(&pubkey) {
                debug!(
                    target: "oxssh_diag::d2",
                    "Skipping SSH agent key {} {} ({}): {}",
                    label,
                    alg,
                    fp,
                    e
                );
                continue;
            }

            let is_cert = matches!(identity, AgentIdentity::Certificate { .. });
            let Ok(Some(hash_alg)) = self.identity_hash(&pubkey.algorithm(), is_cert).await else {
                continue;
            };

            let (raw_key_for_reject, cert_for_reject) = match &identity {
                AgentIdentity::PublicKey { key, .. } => (Some(key.key_data().clone()), None),
                AgentIdentity::Certificate { certificate, .. } => (None, Some(certificate.clone())),
            };

            debug!(
                target: "oxssh_diag::d1",
                "Offering public key: {} {} {} agent",
                label,
                alg,
                fp
            );

            let h = self.handle.as_unauthenticated_mut()?;
            let attempt = match identity {
                AgentIdentity::Certificate { certificate, .. } => {
                    if let Err(e) = validate_certificate_keys(&certificate) {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Skipping SSH agent certificate {} {}: {}",
                            label,
                            fp,
                            e
                        );
                        continue;
                    }
                    if sign_with_subject {
                        let mut signer = certificates::SubjectSigner(agent);
                        h.authenticate_certificate_with(user, certificate, hash_alg, &mut signer)
                            .await
                    } else {
                        h.authenticate_certificate_with(user, certificate, hash_alg, agent)
                            .await
                    }
                }
                AgentIdentity::PublicKey { key, .. } => {
                    h.authenticate_publickey_with(user, key, hash_alg, agent)
                        .await
                }
            };

            match attempt {
                Ok(res) => match AuthOutcome::from_russh(res) {
                    AuthOutcome::Success => {
                        debug!(
                            target: "oxssh_diag::d1",
                            "Server accepts key: {} {} {} agent",
                            label,
                            alg,
                            fp
                        );
                        self.handle.promote_authenticated();
                        return Ok(AgentBatchResult {
                            outcome: AuthOutcome::Success,
                            matched_fingerprint: Some(fp),
                            rejected_raw_keys,
                            rejected_certs,
                        });
                    }
                    AuthOutcome::PartialSuccess { remaining_methods } => {
                        debug!(
                            target: "oxssh_diag::d1",
                            "Server accepts key (partial): {} {} {} agent",
                            label,
                            alg,
                            fp
                        );
                        return Ok(AgentBatchResult {
                            outcome: AuthOutcome::PartialSuccess { remaining_methods },
                            matched_fingerprint: Some(fp),
                            rejected_raw_keys,
                            rejected_certs,
                        });
                    }
                    AuthOutcome::Rejected { remaining_methods } => {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Server rejected agent key: {} {} {}",
                            label,
                            alg,
                            fp
                        );
                        if let Some(kd) = raw_key_for_reject {
                            rejected_raw_keys.push(kd);
                        }
                        if let Some(cert) = cert_for_reject {
                            rejected_certs.push(cert);
                        }
                        if !remaining_methods.is_empty() {
                            let still_allows_pubkey =
                                remaining_methods.contains(&MethodKind::PublicKey);
                            last_remaining = remaining_methods;
                            if !still_allows_pubkey {
                                break;
                            }
                        }
                    }
                },
                Err(russh::AgentAuthError::Key(e)) => {
                    debug!(
                        target: "oxssh_diag::d2",
                        "SSH agent declined signing with {} {} ({}): {}",
                        label,
                        alg,
                        fp,
                        e
                    );
                }
                Err(russh::AgentAuthError::Send(_)) => {
                    return Err(OxError::Transport(
                        "SSH session closed during agent auth".into(),
                    ));
                }
            }
        }

        Ok(AgentBatchResult {
            outcome: AuthOutcome::Rejected {
                remaining_methods: last_remaining,
            },
            matched_fingerprint: None,
            rejected_raw_keys,
            rejected_certs,
        })
    }

    pub(super) async fn do_auth_agent(
        &mut self,
        user: &str,
        spec: &AgentConnectSpec,
        filter_keys: Option<&[PublicKey]>,
    ) -> Result<AuthOutcome> {
        let (mut agent, identities) = self.connect_and_list_agent(spec).await?;
        let filtered: Vec<AgentIdentity> = match filter_keys {
            Some(allowed) => identities
                .into_iter()
                .filter(|id| {
                    let pk = id.public_key();
                    allowed.iter().any(|a| a.key_data() == pk.key_data())
                })
                .collect(),
            None => identities,
        };
        let batch = self
            .try_agent_identities(
                user,
                &mut agent,
                filtered.into_iter().map(Offer::from).collect(),
            )
            .await?;
        Ok(batch.outcome)
    }
}
