use super::*;

impl AuthorizedKeysVerifier {
    /// Create an empty verifier.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse an `authorized_keys` text file.
    ///
    /// Fail-closed behavior: any line with an unrecognized or malformed option (or disallowed key
    /// algorithm) is **rejected and excluded** from the verifier, never granting unrestricted access.
    pub fn parse(content: &str) -> Self {
        let mut entries = Vec::new();
        for (idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_authorized_keys_line(line) {
                Ok(entry) => entries.push(entry),
                Err(err) => {
                    tracing::warn!(
                        line = idx + 1,
                        error = %err,
                        "rejecting authorized_keys line (fail-closed)"
                    );
                }
            }
        }
        Self {
            entries,
            trusted_user_cas: Vec::new(),
            revoked_keys: RevokedKeys::new(),
            policy: None,
        }
    }

    /// Load an `authorized_keys` file from disk. Missing file yields an empty verifier.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        match fs::read_to_string(path.as_ref()) {
            Ok(content) => Ok(Self::parse(&content)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::new()),
            Err(e) => Err(e.into()),
        }
    }

    /// Add trusted user CA public keys (equivalent to `TrustedUserCAKeys`).
    pub fn with_trusted_user_cas(mut self, cas: Vec<PublicKey>) -> Result<Self> {
        for ca in &cas {
            validate_public_key(ca)?;
            if ca.key_data().is_certificate() {
                return Err(OxError::Config(
                    "TrustedUserCAKeys must contain raw public keys, not certificates".into(),
                ));
            }
        }
        self.trusted_user_cas = cas;
        Ok(self)
    }

    /// Attach a [`RevokedKeys`] / KRL list.
    pub fn with_revoked_keys(mut self, revoked: RevokedKeys) -> Self {
        self.revoked_keys = revoked;
        self
    }

    /// All accepted (valid) `authorized_keys` entries.
    pub fn entries(&self) -> &[AuthorizedKeyEntry] {
        &self.entries
    }

    /// Authorize a presented public key (or certificate-wrapped `PublicKey`) for `username`
    /// connecting from `peer_ip` at the current system time.
    pub fn authorize(
        &self,
        username: &str,
        presented_key: &PublicKey,
        peer_ip: IpAddr,
    ) -> Result<AuthorizedPermissions> {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.authorize_at(username, presented_key, peer_ip, now_unix)
    }

    /// Authorize a presented public key or OpenSSH user certificate for `username`
    /// connecting from `peer_ip` at explicit Unix timestamp `now_unix`.
    pub fn authorize_at(
        &self,
        username: &str,
        presented_key: &PublicKey,
        peer_ip: IpAddr,
        now_unix: u64,
    ) -> Result<AuthorizedPermissions> {
        validate_public_key(presented_key)?;

        // Revocation always takes precedence.
        if self.revoked_keys.is_key_revoked(presented_key) {
            return Err(OxError::AuthFailed(
                "presented key or certificate is revoked".into(),
            ));
        }

        if let Some(cert) = presented_key.key_data().certificate() {
            return self.authorize_certificate_at(username, cert, peer_ip, now_unix);
        }

        if let Some(policy) = &self.policy {
            policy.check(presented_key.key_data(), None)?;
        }

        // Plain public key authorization against non-CA `authorized_keys` entries.
        // Scan all entries without early `return` using constant-time 32-byte digest comparison.
        let presented_digest = compute_key_data_digest(presented_key.key_data());
        let mut matched_perms: Option<AuthorizedPermissions> = None;
        let mut last_err: Option<OxError> = None;
        for entry in &self.entries {
            let is_non_ca = !entry.options.cert_authority;
            let digest_eq = verify_slices_are_equal(&entry.key_digest, &presented_digest).is_ok();
            if is_non_ca && digest_eq {
                match check_entry_constraints(&entry.options, peer_ip, now_unix) {
                    Ok(()) => {
                        if matched_perms.is_none() {
                            matched_perms = Some(permissions_from_options(&entry.options));
                        }
                    }
                    Err(e) => last_err = Some(e),
                }
            }
        }

        if let Some(perms) = matched_perms {
            return Ok(self.constrained(perms));
        }

        Err(last_err.unwrap_or_else(|| {
            OxError::AuthFailed("public key is not present in authorized_keys".into())
        }))
    }

    /// Explicitly authorize an OpenSSH user [`Certificate`] at `now_unix`.
    pub fn authorize_certificate_at(
        &self,
        username: &str,
        cert: &Certificate,
        peer_ip: IpAddr,
        now_unix: u64,
    ) -> Result<AuthorizedPermissions> {
        validate_certificate_keys(cert)?;

        if self.revoked_keys.is_certificate_revoked(cert) {
            return Err(OxError::AuthFailed("user certificate is revoked".into()));
        }

        if let Some(policy) = &self.policy {
            policy.check(cert.public_key(), Some(cert))?;
        }

        // 1. Check `cert-authority` lines in `authorized_keys` without early return.
        let ca_digest = compute_key_data_digest(cert.signature_key());
        let mut matched_perms: Option<AuthorizedPermissions> = None;
        let mut last_err: Option<OxError> = None;
        for entry in &self.entries {
            let is_ca = entry.options.cert_authority;
            let digest_eq = verify_slices_are_equal(&entry.key_digest, &ca_digest).is_ok();
            if is_ca && digest_eq {
                if let Err(e) = check_entry_constraints(&entry.options, peer_ip, now_unix) {
                    last_err = Some(e);
                } else {
                    match validate_user_certificate(
                        cert,
                        username,
                        peer_ip,
                        now_unix,
                        std::slice::from_ref(&entry.public_key),
                        entry.options.principals.as_deref(),
                        Some(&entry.options),
                    ) {
                        Ok(perms) => {
                            if matched_perms.is_none() {
                                matched_perms = Some(perms);
                            }
                        }
                        Err(e) => last_err = Some(e),
                    }
                }
            }
        }
        if let Some(perms) = matched_perms {
            return Ok(self.constrained(perms));
        }

        // 2. Check global `TrustedUserCAKeys`.
        if !self.trusted_user_cas.is_empty() {
            let principal = self.global_principal(cert, username, peer_ip, now_unix)?;
            match validate_user_certificate(
                cert,
                username,
                peer_ip,
                now_unix,
                &self.trusted_user_cas,
                principal
                    .as_ref()
                    .map(|(name, _)| std::slice::from_ref(name)),
                principal.as_ref().map(|(_, options)| options),
            ) {
                Ok(perms) => return Ok(self.constrained(perms)),
                Err(e) => last_err = Some(e),
            }
        }

        Err(last_err
            .unwrap_or_else(|| OxError::AuthFailed("user certificate CA is not trusted".into())))
    }
}
