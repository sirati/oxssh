use super::*;

impl OxClientHandler {
    pub(super) async fn verify_host_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, russh::Error> {
        let presented: PublicKey = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => {
                PublicKey::new(KeyData::Certificate(Box::new(cert.clone())), cert.comment())
            }
        };

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let verify_result = match self
            .known_hosts
            .check_host_key_at(&self.host, self.port, &presented, now)
        {
            Ok(result) => result,
            Err(error) => {
                self.record_host_key_error(error);
                return Ok(false);
            }
        };
        let decision = self.host_key_policy.evaluate(&verify_result);
        let alg = presented.algorithm().to_string();
        let fp = ssh_fingerprint_sha256(&presented);

        match decision {
            HostPolicyDecision::Allow => {
                let status = match verify_result {
                    HostVerifyResult::Trusted => {
                        format!("known and matches the {alg} host key")
                    }
                    HostVerifyResult::Unknown => format!(
                        "accepted without verification (StrictHostKeyChecking={:?})",
                        self.host_key_policy
                    ),
                    _ => format!("accepted under policy {:?}", self.host_key_policy),
                };
                debug!(
                    target: "oxssh_diag::d2",
                    "SSHv2 server host key: {} {} ({})",
                    alg,
                    fp,
                    status
                );
                self.verified_host_key = Some(presented);
                self.host_key_status = Some(status);
                Ok(true)
            }
            HostPolicyDecision::AllowAndPersist => {
                let mut persisted_note = String::new();
                if let Some(ref path) = self.known_hosts_write_path {
                    match append_known_host(
                        path,
                        &self.host,
                        self.port,
                        &presented,
                        self.hash_known_hosts,
                    ) {
                        Ok(()) => {
                            persisted_note = format!(" and added to {}", path.display());
                        }
                        Err(e) => {
                            warn!(path = %path.display(), error = %e, "failed to persist known_hosts entry");
                        }
                    }
                }
                let status = format!(
                    "accepted (StrictHostKeyChecking={:?}){persisted_note}",
                    self.host_key_policy
                );
                debug!(
                    target: "oxssh_diag::d2",
                    "SSHv2 server host key: {} {} ({})",
                    alg,
                    fp,
                    status
                );
                self.verified_host_key = Some(presented);
                self.host_key_status = Some(status);
                Ok(true)
            }
            HostPolicyDecision::PromptUser => {
                let approved = if let Some(ref prompt_fn) = self.host_key_prompt {
                    let info = HostKeyPromptInfo {
                        host: self.host.clone(),
                        port: self.port,
                        key_type: alg.clone(),
                        fingerprint_sha256: fp.clone(),
                        public_key: presented.clone(),
                    };
                    prompt_fn(info).await
                } else {
                    false
                };

                if approved {
                    let mut persisted_note = String::new();
                    if let Some(ref path) = self.known_hosts_write_path {
                        match append_known_host(
                            path,
                            &self.host,
                            self.port,
                            &presented,
                            self.hash_known_hosts,
                        ) {
                            Ok(()) => {
                                persisted_note = format!(" and added to {}", path.display());
                            }
                            Err(e) => {
                                warn!(path = %path.display(), error = %e, "failed to persist known_hosts entry");
                            }
                        }
                    }
                    let status = format!("accepted by user prompt{persisted_note}");
                    debug!(
                        target: "oxssh_diag::d2",
                        "SSHv2 server host key: {} {} ({})",
                        alg,
                        fp,
                        status
                    );
                    self.verified_host_key = Some(presented);
                    self.host_key_status = Some(status);
                    Ok(true)
                } else {
                    debug!(
                        target: "oxssh_diag::d1",
                        "Host key verification failed for {}:{} ({} {}): user declined or non-interactive",
                        self.host,
                        self.port,
                        alg,
                        fp
                    );
                    self.record_host_key_error(OxError::HostKeyMismatch(format!(
                        "host key verification failed for {}:{} (fingerprint {})",
                        self.host, self.port, fp
                    )));
                    Ok(false)
                }
            }
            HostPolicyDecision::Reject(reason) => {
                debug!(
                    target: "oxssh_diag::d1",
                    "Host key verification failed for {}:{} ({} {}): {}",
                    self.host,
                    self.port,
                    alg,
                    fp,
                    reason
                );
                self.record_host_key_error(OxError::HostKeyMismatch(reason));
                Ok(false)
            }
        }
    }
}
