//! Per-account constraints applied independently of the source of authorized keys.
use super::*;

/// A policy is attached by the application after it resolves per-login settings.
pub trait UserKeyPolicy: Send + Sync + std::fmt::Debug {
    /// Check subject and signing CA before any authorization source can grant access.
    fn check(&self, subject: &KeyData, certificate: Option<&Certificate>) -> Result<()>;

    /// Tighten the per-key presence and verification requirements. The
    /// transport checks them against the actual signed authenticator data.
    fn security_key_requirements(&self) -> (bool, bool) { (false, false) }

    /// Return None for normal username matching, Some for a matched explicit
    /// principal and its restrictions, or an error to reject this certificate.
    /// Only called for valid certificates signed by a trusted global CA.
    fn principal(
        &self,
        certificate: &Certificate,
        username: &str,
        peer_ip: IpAddr,
        now_unix: u64,
    ) -> Result<Option<(String, AuthorizedKeyOptions)>>;
}

impl AuthorizedKeysVerifier {
    pub(super) fn constrained(&self, mut permissions: AuthorizedPermissions) -> AuthorizedPermissions {
        if let Some(policy) = &self.policy {
            let (touch, verify) = policy.security_key_requirements();
            permissions.no_touch_required &= !touch;
            permissions.verify_required |= verify;
        }
        permissions
    }

    /// Refuse to replace an existing policy, which could discard prior restrictions.
    pub fn with_user_key_policy(mut self, policy: impl UserKeyPolicy + 'static) -> Result<Self> {
        if self.policy.is_some() {
            return Err(OxError::Config("user key policy already installed".into()));
        }
        self.policy = Some(std::sync::Arc::new(policy));
        Ok(self)
    }

    pub(super) fn global_principal(
        &self,
        cert: &Certificate,
        username: &str,
        peer_ip: IpAddr,
        now_unix: u64,
    ) -> Result<Option<(String, AuthorizedKeyOptions)>> {
        let Some(policy) = &self.policy else {
            return Ok(None);
        };
        if cert.cert_type() != CertType::User || cert.valid_principals().is_empty() {
            return Err(OxError::AuthFailed(
                "user certificate requires explicit principals".into(),
            ));
        }
        let ca_fps: Vec<_> = self
            .trusted_user_cas
            .iter()
            .map(|k| k.key_data().fingerprint(HashAlg::Sha256))
            .collect();
        // Never feed attacker-selected certificate metadata to a lookup command
        // until its signer and validity interval have been authenticated.
        verify_certificate_signature_and_validity(cert, now_unix, &ca_fps)?;
        policy.principal(cert, username, peer_ip, now_unix)
    }
}

/// Parse the first applicable line of an OpenSSH AuthorizedPrincipalsFile.
/// Malformed lines never become a plain principal or erase their options.
pub fn match_certificate_principal(
    input: &str,
    principals: &[String],
    peer_ip: IpAddr,
    now_unix: u64,
) -> Option<(String, AuthorizedKeyOptions)> {
    for line in input.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, options) = if line.contains(char::is_whitespace) {
            let Ok((prefix, rest)) = split_options_and_key(line) else {
                continue;
            };
            if rest.starts_with('#') {
                (prefix, AuthorizedKeyOptions::default())
            } else {
                let Ok(opts) = parse_options_list(prefix) else {
                    continue;
                };
                if opts.cert_authority || opts.principals.is_some() {
                    continue;
                }
                let mut words = rest.split_whitespace();
                let Some(name) = words.next() else { continue };
                if words.next().is_some_and(|s| !s.starts_with('#')) {
                    continue;
                }
                (name, opts)
            }
        } else {
            (line, AuthorizedKeyOptions::default())
        };
        if principals.iter().any(|entry| entry == name)
            && check_entry_constraints(&options, peer_ip, now_unix).is_ok()
        {
            return Some((name.to_owned(), options));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn principal_restrictions_and_comments() {
        let allowed = ["ops".to_owned()];
        let check =
            |text| match_certificate_principal(text, &allowed, "127.0.0.1".parse().unwrap(), 100);
        assert!(check("from=\"10.0.0.0/8\" ops").is_none());
        assert!(check("unknown ops\nrestrict other\nops trailing").is_none());
        let (_, opts) = check("# comment\nrestrict,command=\"echo allowed\" ops # note").unwrap();
        assert_eq!(opts.command.as_deref(), Some("echo allowed"));
        assert!(!opts.allow_pty);
        assert!(check("ops # note").is_some());
    }
}
