use super::*;

impl ClientActor {
    pub(super) fn accepts_identity_size(&self, key: &PublicKey) -> bool {
        let data = key.key_data();
        let data = data.certificate().map_or(data, |cert| cert.public_key());
        !matches!(data, KeyData::Rsa(rsa) if oxssh_crypto::rsa_modulus_bits(rsa) < self.min_rsa_bits)
    }

    pub(super) async fn resolve_rsa_hash(&mut self) -> Result<Option<HashAlg>> {
        if let Some(cached) = self.cached_rsa_hash {
            return Ok(cached);
        }
        let h = self.handle.as_unauthenticated_mut()?;
        let server_best = h.best_supported_rsa_hash().await.map_err(map_russh_error)?;
        let chosen = match server_best {
            Some(Some(HashAlg::Sha512)) => Some(HashAlg::Sha512),
            Some(Some(HashAlg::Sha256)) => Some(HashAlg::Sha256),
            Some(Some(other)) => {
                return Err(OxError::AuthFailed(format!(
                    "server advertised unsupported RSA hash algorithm: {other:?}"
                )));
            }
            // Never downgrade to SHA-1 RSA (`ssh-rsa`); default to RSA-SHA2-512 if ext-info absent.
            Some(None) => {
                return Err(OxError::AuthFailed(
                    "server only advertised insecure SHA-1 ssh-rsa signatures".into(),
                ));
            }
            None => Some(HashAlg::Sha512),
        };
        self.cached_rsa_hash = Some(chosen);
        Ok(chosen)
    }

    pub(super) async fn do_auth_none(&mut self, user: &str) -> Result<AuthOutcome> {
        let h = self.handle.as_unauthenticated_mut()?;
        let res = h.authenticate_none(user).await.map_err(map_russh_error)?;
        let outcome = AuthOutcome::from_russh(res);
        if outcome.is_success() {
            self.handle.promote_authenticated();
        }
        Ok(outcome)
    }

    pub(super) async fn do_auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> Result<AuthOutcome> {
        if !self.auth_policy.order.contains(&MethodKind::Password) {
            return Err(OxError::AuthFailed(
                "Password excluded by PreferredAuthentications".into(),
            ));
        }
        let h = self.handle.as_unauthenticated_mut()?;
        let res = h
            .authenticate_password(user, password)
            .await
            .map_err(map_russh_error)?;
        let outcome = AuthOutcome::from_russh(res);
        if outcome.is_success() {
            self.handle.promote_authenticated();
        }
        Ok(outcome)
    }

    pub(super) async fn do_auth_private_key(
        &mut self,
        user: &str,
        private_key: PrivateKey,
        certificate: Option<Certificate>,
        pin: Option<oxssh_crypto::security_key::PinCallback>,
    ) -> Result<AuthOutcome> {
        validate_private_key(&private_key)?;
        if !self.accepts_identity_size(private_key.public_key()) {
            return Err(OxError::AuthFailed(
                "RSA identity below RequiredRSASize".into(),
            ));
        }
        let Some(hash_alg) = self
            .identity_hash(&private_key.algorithm(), certificate.is_some())
            .await?
        else {
            return Ok(AuthOutcome::Rejected {
                remaining_methods: Vec::new(),
            });
        };
        let h = self.handle.as_unauthenticated_mut()?;
        if oxssh_crypto::security_key::is_security_key(&private_key) {
            let outcome =
                security_key::authenticate(h, user, &private_key, certificate, pin).await?;
            if outcome.is_success() {
                self.handle.promote_authenticated();
            }
            return Ok(outcome);
        }
        let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(private_key), hash_alg);
        let res = match certificate {
            Some(cert) => {
                validate_certificate_keys(&cert)?;
                h.authenticate_openssh_cert(user, key_with_hash, cert)
                    .await
                    .map_err(map_russh_error)?
            }
            None => h
                .authenticate_publickey(user, key_with_hash)
                .await
                .map_err(map_russh_error)?,
        };
        let outcome = AuthOutcome::from_russh(res);
        if outcome.is_success() {
            self.handle.promote_authenticated();
        }
        Ok(outcome)
    }

    pub(super) async fn do_auth_kbd_interactive(
        &mut self,
        user: &str,
        submethods: Option<String>,
        callback: &KbdInteractiveCallback,
    ) -> Result<AuthOutcome> {
        if !self
            .auth_policy
            .order
            .contains(&MethodKind::KeyboardInteractive)
        {
            return Err(OxError::AuthFailed(
                "Keyboard-interactive excluded by PreferredAuthentications".into(),
            ));
        }
        let submethods = self.auth_policy.devices.clone().or(submethods);
        let h = self.handle.as_unauthenticated_mut()?;
        let mut resp = h
            .authenticate_keyboard_interactive_start(user, submethods)
            .await
            .map_err(map_russh_error)?;

        loop {
            match resp {
                KeyboardInteractiveAuthResponse::Success => {
                    self.handle.promote_authenticated();
                    return Ok(AuthOutcome::Success);
                }
                KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods,
                    partial_success,
                } => {
                    return Ok(if partial_success {
                        AuthOutcome::PartialSuccess {
                            remaining_methods: remaining_methods.to_vec(),
                        }
                    } else {
                        AuthOutcome::Rejected {
                            remaining_methods: remaining_methods.to_vec(),
                        }
                    });
                }
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => {
                    let challenge = KbdInteractiveChallenge {
                        name,
                        instructions,
                        prompts: prompts
                            .into_iter()
                            .map(|Prompt { prompt, echo }| KbdInteractivePrompt { prompt, echo })
                            .collect(),
                    };
                    let Some(answers) = callback(challenge).await else {
                        return Err(OxError::AuthFailed(
                            "keyboard-interactive authentication cancelled by user".into(),
                        ));
                    };
                    let h = self.handle.as_unauthenticated_mut()?;
                    resp = h
                        .authenticate_keyboard_interactive_respond(answers)
                        .await
                        .map_err(map_russh_error)?;
                }
            }
        }
    }
}
