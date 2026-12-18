use super::*;

impl ClientActor {
    pub(super) async fn try_local_identities(
        &mut self,
        cfg: &Ssh2AuthConfig,
        allowed_methods: &mut Option<Vec<MethodKind>>,
        used: &mut Vec<String>,
        rejected_raw_keys: &mut Vec<KeyData>,
        rejected_certs: &mut Vec<Certificate>,
    ) -> Result<Option<AuthSummary>> {
        let user = &cfg.username;
        let pin = security_key_pin_callback(cfg.kbd_interactive_handler.clone(), cfg.batch_mode);
        // 2b. In-memory private keys / certificates
        if method_allowed(allowed_methods, MethodKind::PublicKey) {
            for ident in &cfg.in_memory_keys {
                let already_rejected = match &ident.certificate {
                    Some(c) => rejected_certs.iter().any(|rc| rc == c),
                    None => rejected_raw_keys
                        .iter()
                        .any(|rk| rk == ident.private_key.public_key().key_data()),
                };
                if already_rejected
                    || !self.accepts_identity_size(ident.private_key.public_key())
                    || !self
                        .auth_policy
                        .can_offer(ident.private_key.public_key(), ident.certificate.is_some())
                {
                    continue;
                }
                let alg = ident.private_key.public_key().algorithm().to_string();
                let fp = ssh_fingerprint_sha256(ident.private_key.public_key());
                if used.contains(&fp) {
                    continue;
                }
                debug!(
                    target: "oxssh_diag::d1",
                    "Offering public key: <in-memory> {} {}",
                    alg,
                    fp
                );
                let outcome = self
                    .do_auth_private_key(
                        user,
                        ident.private_key.clone(),
                        ident.certificate.clone(),
                        pin.clone(),
                    )
                    .await?;
                match outcome {
                    AuthOutcome::Success => {
                        debug!(
                            target: "oxssh_diag::d1",
                            "Server accepts key: <in-memory> {} {}",
                            alg,
                            fp
                        );
                        return Ok(Some(AuthSummary {
                            username: user.clone(),
                            method: if ident.certificate.is_some() {
                                "publickey(cert)".into()
                            } else {
                                "publickey".into()
                            },
                            key_fingerprint: Some(fp),
                        }));
                    }
                    AuthOutcome::PartialSuccess { remaining_methods } => {
                        *allowed_methods = Some(remaining_methods);
                        used.push(fp);
                        return Ok(None);
                    }
                    AuthOutcome::Rejected { remaining_methods } => {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Server rejected key: <in-memory> {} {}",
                            alg,
                            fp
                        );
                        if let Some(ref c) = ident.certificate {
                            rejected_certs.push(c.clone());
                        } else {
                            rejected_raw_keys
                                .push(ident.private_key.public_key().key_data().clone());
                        }
                        if !remaining_methods.is_empty() {
                            *allowed_methods = Some(remaining_methods);
                            if !method_allowed(allowed_methods, MethodKind::PublicKey) {
                                break;
                            }
                        }
                    }
                }
            }
        }

        // 2c. Disk IdentityFiles + companion / explicit CertificateFiles
        if method_allowed(allowed_methods, MethodKind::PublicKey) {
            let explicit_certs = load_certificate_files(&cfg.certificate_files);
            for key_path in &cfg.identity_files {
                if !key_path.exists() {
                    debug!(
                        target: "oxssh_diag::d2",
                        "Trying private key: {} (no such identity)",
                        key_path.display()
                    );
                    continue;
                }
                if let Some(ref known_pub) = load_identity_public_key(key_path) {
                    if !self.accepts_identity_size(known_pub)
                        || used.contains(&ssh_fingerprint_sha256(known_pub))
                    {
                        continue;
                    }
                    let raw_rejected = !self.auth_policy.can_offer(known_pub, false)
                        || rejected_raw_keys
                            .iter()
                            .any(|rk| rk == known_pub.key_data());
                    let cert_candidate =
                        find_matching_certificate(key_path, known_pub, &explicit_certs);
                    let cert_still_needed = self.auth_policy.can_offer(known_pub, true)
                        && cert_candidate
                            .as_ref()
                            .is_some_and(|c| !rejected_certs.iter().any(|rc| rc == c));
                    if raw_rejected && !cert_still_needed {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Skipping {} (already rejected via agent)",
                            key_path.display()
                        );
                        continue;
                    }
                }

                let private_key = match load_client_private_key(
                    key_path,
                    cfg.passphrase_provider.as_ref(),
                    cfg.batch_mode,
                )
                .await
                {
                    Ok(k) => k,
                    Err(e) => {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Skipping identity file {}: {}",
                            key_path.display(),
                            e
                        );
                        continue;
                    }
                };
                if !self.accepts_identity_size(private_key.public_key()) {
                    continue;
                }
                let alg = private_key.public_key().algorithm().to_string();
                let fp = ssh_fingerprint_sha256(private_key.public_key());
                if used.contains(&fp) {
                    continue;
                }
                let matching_cert =
                    find_matching_certificate(key_path, private_key.public_key(), &explicit_certs);

                // If a matching user certificate exists (and wasn't already rejected), try it first.
                if let Some(cert) = matching_cert
                    && self.auth_policy.can_offer(private_key.public_key(), true)
                    && !rejected_certs.iter().any(|rc| rc == &cert)
                {
                    debug!(
                        target: "oxssh_diag::d1",
                        "Offering public key: {} {} {} cert",
                        key_path.display(),
                        alg,
                        fp
                    );
                    match self
                        .do_auth_private_key(
                            user,
                            private_key.clone(),
                            Some(cert.clone()),
                            pin.clone(),
                        )
                        .await?
                    {
                        AuthOutcome::Success => {
                            debug!(
                                target: "oxssh_diag::d1",
                                "Server accepts key: {} {} {} cert",
                                key_path.display(),
                                alg,
                                fp
                            );
                            return Ok(Some(AuthSummary {
                                username: user.clone(),
                                method: "publickey(cert)".into(),
                                key_fingerprint: Some(fp),
                            }));
                        }
                        AuthOutcome::PartialSuccess { remaining_methods } => {
                            *allowed_methods = Some(remaining_methods);
                            used.push(fp);
                            return Ok(None);
                        }
                        AuthOutcome::Rejected { remaining_methods } => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Server rejected key: {} {} {} cert",
                                key_path.display(),
                                alg,
                                fp
                            );
                            rejected_certs.push(cert);
                            if !remaining_methods.is_empty() {
                                *allowed_methods = Some(remaining_methods);
                                if !method_allowed(allowed_methods, MethodKind::PublicKey) {
                                    break;
                                }
                            }
                        }
                    }
                }

                if self.auth_policy.can_offer(private_key.public_key(), false)
                    && !rejected_raw_keys
                        .iter()
                        .any(|rk| rk == private_key.public_key().key_data())
                {
                    let raw_kd = private_key.public_key().key_data().clone();
                    debug!(
                        target: "oxssh_diag::d1",
                        "Offering public key: {} {} {}",
                        key_path.display(),
                        alg,
                        fp
                    );
                    match self
                        .do_auth_private_key(user, private_key, None, pin.clone())
                        .await?
                    {
                        AuthOutcome::Success => {
                            debug!(
                                target: "oxssh_diag::d1",
                                "Server accepts key: {} {} {}",
                                key_path.display(),
                                alg,
                                fp
                            );
                            return Ok(Some(AuthSummary {
                                username: user.clone(),
                                method: "publickey".into(),
                                key_fingerprint: Some(fp),
                            }));
                        }
                        AuthOutcome::PartialSuccess { remaining_methods } => {
                            *allowed_methods = Some(remaining_methods);
                            used.push(fp);
                            return Ok(None);
                        }
                        AuthOutcome::Rejected { remaining_methods } => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Server rejected key: {} {} {}",
                                key_path.display(),
                                alg,
                                fp
                            );
                            rejected_raw_keys.push(raw_kd);
                            if !remaining_methods.is_empty() {
                                *allowed_methods = Some(remaining_methods);
                                if !method_allowed(allowed_methods, MethodKind::PublicKey) {
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        Ok(None)
    }
}
