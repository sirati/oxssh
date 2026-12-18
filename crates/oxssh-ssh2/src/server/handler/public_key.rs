use super::*;

impl Ssh2ServerHandler {
    pub(super) async fn handle_auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, russh::Error> {
        let started = tokio::time::Instant::now();
        if self.is_auth_limit_reached(None) {
            return Err(russh::Error::Disconnect);
        }
        if self.is_pubkey_globally_disabled() {
            return self.reject_pubkey_probe(started).await;
        }
        // Unsigned public-key offers never increment `failed_auth_attempts`, matching OpenSSH
        // `sshd` behavior so multi-key agents (e.g. 1Password with 15+ keys) can probe cleanly.
        if validate_ssh2_sig_algorithm(offer.algorithm).is_err() {
            debug!(
                conn = %self.conn_id,
                user,
                alg = %offer.algorithm,
                "rejecting weak offered publickey algorithm"
            );
            return self.reject_pubkey_probe(started).await;
        }
        if validate_public_key(offer.public_key).is_err() {
            debug!(conn = %self.conn_id, user, "rejecting weak offered public key");
            return self.reject_pubkey_probe(started).await;
        }

        // Eliminate the CA-presence username oracle: when global `TrustedUserCAKeys` (or a
        // static CA verifier) is configured, return `PK_OK` (`Auth::Accept`) uniformly for ALL
        // users (valid or unknown) and defer full authorization to the signed
        // `auth_openssh_certificate` / `auth_publickey` step (which enforces `auth_rejection_time`).
        if self.has_global_trusted_user_ca() {
            return Ok(Auth::Accept);
        }

        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if self.check_nologin(user).is_some() {
            return Ok(Auth::reject());
        }
        if let Some(ref e) = eff
            && (!e.login_allowed || !e.pubkey_authentication)
        {
            return self.reject_pubkey_probe(started).await;
        }

        let Some((verifier, may_have_cas)) = self.resolve_pubkey_verifier(user).await else {
            return self.reject_pubkey_probe(started).await;
        };

        // Pre-check public keys against `authorized_keys` whenever no trusted user CAs are
        // configured so multi-key agents (1Password / ssh-agent) skip unauthorized keys during
        // the unsigned probe without prompting the user or consuming `max_auth_attempts`.
        // When user CAs (`TrustedUserCAKeys` or `cert-authority`) ARE configured, `russh` strips
        // the certificate wrapper before calling `auth_publickey_offered`, so we defer full
        // authorization to `auth_publickey` / `auth_openssh_certificate`.
        let has_user_cas = may_have_cas
            && verifier_has_user_cas(&verifier, eff.as_ref(), self.ca_probe_cert.as_deref());
        if !has_user_cas {
            match verifier.authorize(user, offer.public_key, self.peer_ip()) {
                Ok(perms) if Self::check_pubkey_policy(eff.as_ref(), user, &perms) => {
                    Ok(Auth::Accept)
                }
                _ => self.reject_pubkey_probe(started).await,
            }
        } else {
            Ok(Auth::Accept)
        }
    }

    pub(super) async fn handle_auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, russh::Error> {
        let started = tokio::time::Instant::now();
        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if self.check_nologin(user).is_some() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        if validate_ssh2_sig_algorithm(key.algorithm).is_err() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        if validate_public_key(key.public_key).is_err() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }

        let Some((verifier, _)) = self.resolve_pubkey_verifier(user).await else {
            return self.record_auth_failure(started, eff.as_ref()).await;
        };

        match verifier.authorize(user, key.public_key, self.peer_ip()) {
            Ok(perms) => {
                if !Self::check_pubkey_policy(eff.as_ref(), user, &perms) {
                    debug!(conn = %self.conn_id, user, "pubkey login denied by server policy");
                    return self.record_auth_failure(started, eff.as_ref()).await;
                }
                self.authenticated_user = Some(user.to_owned());
                self.permissions = Some(perms);
                self.effective_policy = eff;
                Ok(Auth::Accept)
            }
            Err(e) => {
                debug!(conn = %self.conn_id, user, error = %e, "publickey auth rejected");
                self.record_auth_failure(started, eff.as_ref()).await
            }
        }
    }

    pub(super) async fn handle_auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> Result<Auth, russh::Error> {
        let started = tokio::time::Instant::now();
        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if self.check_nologin(user).is_some() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        // Reject certificates signed with weak SHA-1 RSA or DSA CA signatures.
        if matches!(
            certificate.signature().algorithm(),
            Algorithm::Dsa | Algorithm::Rsa { hash: None }
        ) {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }

        let Some((verifier, _)) = self.resolve_pubkey_verifier(user).await else {
            return self.record_auth_failure(started, eff.as_ref()).await;
        };

        let cert_pubkey = PublicKey::new(
            KeyData::Certificate(Box::new(certificate.clone())),
            certificate.comment(),
        );
        match verifier.authorize(user, &cert_pubkey, self.peer_ip()) {
            Ok(perms) => {
                if !Self::check_pubkey_policy(eff.as_ref(), user, &perms) {
                    debug!(conn = %self.conn_id, user, "cert login denied by server policy");
                    return self.record_auth_failure(started, eff.as_ref()).await;
                }
                self.authenticated_user = Some(user.to_owned());
                self.permissions = Some(perms);
                self.effective_policy = eff;
                Ok(Auth::Accept)
            }
            Err(e) => {
                debug!(conn = %self.conn_id, user, error = %e, "OpenSSH certificate auth rejected");
                self.record_auth_failure(started, eff.as_ref()).await
            }
        }
    }
}
