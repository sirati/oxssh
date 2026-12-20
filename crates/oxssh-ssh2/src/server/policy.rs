use super::*;

impl Ssh2ServerHandler {
    pub(super) fn peer_ip(&self) -> IpAddr {
        self.peer_addr
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    pub(super) fn resolve_policy(&self, user: &str) -> Option<EffectiveServerConfig> {
        let cfg = self.policy.as_ref()?;
        let groups: Vec<String> = match &self.user_groups_resolver {
            Some(resolver) => resolver(user),
            None => lookup_unix_user_groups(user),
        };
        let group_refs: Vec<&str> = groups.iter().map(String::as_str).collect();
        Some(cfg.resolve_for_login(user, &group_refs, self.peer_ip()))
    }

    pub(super) fn has_global_trusted_user_ca(&self) -> bool {
        if let Some(ref cfg) = self.policy
            && (cfg.trusted_user_ca_keys.is_some()
                || cfg
                    .match_blocks
                    .iter()
                    .any(|m| m.trusted_user_ca_keys.is_some()))
        {
            return true;
        }
        match &self.auth.pubkey {
            PubkeyAuthSource::Static {
                verifier,
                may_have_cas,
            } => {
                *may_have_cas
                    && verifier_has_user_cas(verifier, None, self.ca_probe_cert.as_deref())
            }
            _ => false,
        }
    }

    pub(super) fn is_pubkey_globally_disabled(&self) -> bool {
        if matches!(self.auth.pubkey, PubkeyAuthSource::Disabled) {
            return true;
        }
        if let Some(ref cfg) = self.policy
            && !cfg.pubkey_authentication
            && !cfg
                .match_blocks
                .iter()
                .any(|m| m.pubkey_authentication == Some(true))
        {
            return true;
        }
        false
    }

    pub(super) async fn reject_pubkey_probe(
        &mut self,
        user: &str,
        started: tokio::time::Instant,
        eff: Option<&EffectiveServerConfig>,
    ) -> std::result::Result<Auth, russh::Error> {
        // An explicit max-pk-ok:N grants exactly N free rejected offers.
        // An accepted probe only grants permission to attempt a signature.
        let prior = self.rejected_offers;
        self.rejected_offers = self.rejected_offers.saturating_add(1);
        if eff
            .and_then(|e| e.key_policy.max_pk_ok())
            .is_some_and(|limit| prior >= limit)
        {
            return self.record_auth_failure(user, started, eff).await;
        }
        let floor = self.auth_rejection_time.min(Duration::from_millis(20));
        if !floor.is_zero() {
            tokio::time::sleep_until(started + floor).await;
        }
        Ok(Auth::reject())
    }

    pub(super) fn check_nologin(&self, user: &str) -> Option<String> {
        self.nologin_check.as_ref().and_then(|f| f(user))
    }

    pub(super) fn check_pubkey_policy(
        eff: Option<&EffectiveServerConfig>,
        user: &str,
        perms: &AuthorizedPermissions,
    ) -> bool {
        let Some(eff) = eff else {
            return true;
        };
        if !eff.login_allowed || !eff.pubkey_authentication {
            return false;
        }
        if user == "root" {
            match eff.permit_root_login {
                PermitRootLogin::No => return false,
                PermitRootLogin::ForcedCommandsOnly => {
                    if perms.force_command.is_none() && eff.force_command.is_none() {
                        return false;
                    }
                }
                PermitRootLogin::Yes | PermitRootLogin::ProhibitPassword => {}
            }
        }
        true
    }

    pub(super) async fn resolve_pubkey_verifier(
        &self,
        user: &str,
    ) -> Option<(Arc<AuthorizedKeysVerifier>, bool)> {
        match &self.auth.pubkey {
            PubkeyAuthSource::Disabled => None,
            PubkeyAuthSource::Static {
                verifier,
                may_have_cas,
            } => Some((Arc::clone(verifier), *may_have_cas)),
            PubkeyAuthSource::Dynamic {
                resolver,
                may_have_cas,
            } => match resolver(user.to_owned(), self.peer_ip()).await {
                Ok(v) => Some((v, *may_have_cas)),
                Err(e) => {
                    debug!(user, error = %e, "dynamic authorized_keys resolution failed");
                    None
                }
            },
        }
    }

    pub(super) fn effective_max_auth_attempts(&self, eff: Option<&EffectiveServerConfig>) -> usize {
        eff.map(|e| e.max_auth_tries)
            .unwrap_or(self.max_auth_attempts)
    }

    pub(super) fn is_auth_limit_reached(&self, eff: Option<&EffectiveServerConfig>) -> bool {
        let limit = self.effective_max_auth_attempts(eff);
        limit > 0 && self.failed_auth_attempts >= limit
    }

    /// Record an actual failed authentication attempt (`auth_publickey`,
    /// `auth_openssh_certificate`, `auth_password`, or `auth_keyboard_interactive`),
    /// apply constant-time `auth_rejection_time`, and disconnect once `max_auth_attempts`
    /// is reached. Rejected probes count after an explicit max-pk-ok budget.
    pub(super) async fn record_auth_failure(
        &mut self,
        user: &str,
        started: tokio::time::Instant,
        eff: Option<&EffectiveServerConfig>,
    ) -> std::result::Result<Auth, russh::Error> {
        self.failed_auth_attempts = self.failed_auth_attempts.saturating_add(1);
        if !self.auth_rejection_time.is_zero() {
            tokio::time::sleep_until(started + self.auth_rejection_time).await;
        }
        let limit = self.effective_max_auth_attempts(eff);
        if limit > 0 && self.failed_auth_attempts >= limit {
            debug!(
                conn = %self.conn_id,
                failed_attempts = self.failed_auth_attempts,
                limit,
                "disconnecting client: exceeded max_auth_attempts"
            );
            return Err(russh::Error::Disconnect);
        }
        Ok(Auth::Reject {
            proceed_with_methods: Some(self.next_methods(user, eff)),
            partial_success: false,
        })
    }
}
