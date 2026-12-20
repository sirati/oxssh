//! Per-connection SSH authentication progress. Only verified proofs reach
//! complete_factor. In particular a public key offer never records a factor.
use super::*;
use oxssh_crypto::authorized_keys::PermitTarget;

#[derive(Default)]
pub(super) struct Factors {
    pub(super) verified_flags: Option<u8>,
    pub(super) key_algorithm: Option<String>,
    completed: Vec<MethodKind>,
    keys: Vec<KeyData>,
    permissions: Option<AuthorizedPermissions>,
    bound: Option<(String, EffectiveServerConfig)>,
}

impl Factors {
    pub(super) fn used_key(&self, key: &KeyData) -> bool {
        self.keys.iter().any(|k| k == key)
    }

    fn accepts_user(&self, user: &str, eff: Option<&EffectiveServerConfig>) -> bool {
        self.bound
            .as_ref()
            .is_none_or(|(original, policy)| original == user && Some(policy) == eff)
    }

    /// Keep every alternative matching the entire prefix, never allowing a
    /// factor from another branch to stand in for the next required proof.
    fn remaining(&self, eff: &EffectiveServerConfig, enabled: &MethodSet) -> Option<MethodSet> {
        let mut next = MethodSet::empty();
        for entry in &eff.authentication_methods {
            if entry == "any" {
                return if self.completed.is_empty() {
                    Some(enabled.clone())
                } else {
                    None
                };
            }
            let sequence = entry
                .split(',')
                .map(|word| {
                    let kind = match word {
                        "publickey" if eff.pubkey_authentication => MethodKind::PublicKey,
                        "password" if eff.password_authentication => MethodKind::Password,
                        "keyboard-interactive" if eff.kbd_interactive_authentication => {
                            MethodKind::KeyboardInteractive
                        }
                        "keyboard-interactive:pam"
                            if eff.kbd_interactive_authentication && eff.use_pam =>
                        {
                            MethodKind::KeyboardInteractive
                        }
                        _ => return None,
                    };
                    enabled.contains(&kind).then_some(kind)
                })
                .collect::<Option<Vec<_>>>();
            let Some(sequence) = sequence else { continue };
            if let Some(rest) = sequence.strip_prefix(self.completed.as_slice()) {
                let &kind = rest.first()?;
                if !next.contains(&kind) {
                    next.push(kind);
                }
            }
        }
        Some(next)
    }
}

impl Ssh2ServerHandler {
    pub(super) fn next_methods(
        &self,
        user: &str,
        eff: Option<&EffectiveServerConfig>,
    ) -> MethodSet {
        let mut enabled = self.auth.advertised_methods();
        let Some(e) = eff else {
            return enabled;
        };
        // A per-connection verifier may also serve other Match blocks. Do not
        // ask this user for a password or OTP the effective policy disables.
        if !e.allows_password_for(user) {
            enabled.remove(MethodKind::Password);
        }
        if !e.kbd_interactive_authentication
            || (user == "root" && e.permit_root_login != PermitRootLogin::Yes)
        {
            enabled.remove(MethodKind::KeyboardInteractive);
        }
        if !e.pubkey_authentication {
            enabled.remove(MethodKind::PublicKey);
        }
        self.factors
            .remaining(e, &enabled)
            .unwrap_or_else(MethodSet::empty)
    }

    pub(super) fn can_attempt(
        &self,
        user: &str,
        eff: Option<&EffectiveServerConfig>,
        kind: MethodKind,
    ) -> bool {
        self.factors.accepts_user(user, eff) && self.next_methods(user, eff).contains(&kind)
    }

    pub(super) async fn complete_factor(
        &mut self,
        user: &str,
        eff: Option<EffectiveServerConfig>,
        kind: MethodKind,
        permissions: AuthorizedPermissions,
        key: Option<(&KeyData, String)>,
        started: tokio::time::Instant,
    ) -> std::result::Result<Auth, russh::Error> {
        let flags = self.factors.verified_flags.take();
        if !self.can_attempt(user, eff.as_ref(), kind)
            || key.as_ref().is_some_and(|(k, _)| {
                self.factors.used_key(k) || !security_key_allowed(k, &permissions, eff.as_ref(), flags)
            })
        {
            return self.record_auth_failure(user, started, eff.as_ref()).await;
        }
        let Some(permissions) = intersect(self.factors.permissions.clone(), permissions) else {
            return self.record_auth_failure(user, started, eff.as_ref()).await;
        };
        self.factors.completed.push(kind);
        if let Some(policy) = &eff
            && let Some(next) = self
                .factors
                .remaining(policy, &self.auth.advertised_methods())
        {
            if next.is_empty() {
                return Err(russh::Error::Disconnect);
            }
            self.factors.bound = Some((user.to_owned(), policy.clone()));
            self.factors.permissions = Some(permissions);
            if let Some((key, alg)) = key {
                self.factors.keys.push(key.clone());
                self.factors.key_algorithm = Some(alg);
            }
            return Ok(Auth::Reject {
                proceed_with_methods: Some(next),
                partial_success: true,
            });
        }
        let account_ok = match &self.account {
            Some(check) => check(user.to_owned(), self.peer_ip())
                .await
                .unwrap_or(false),
            None => !eff.as_ref().is_some_and(|p| p.use_pam),
        };
        if !account_ok {
            warn!(conn = %self.conn_id, "account policy denied SSH2 login");
            tokio::time::sleep_until(started + self.auth_rejection_time).await;
            return Err(russh::Error::Disconnect);
        }
        // Awaiting the account verifier can cross a policy reload. Do not send
        // SSH_MSG_USERAUTH_SUCCESS using mixed-generation decisions.
        if let Some(rx) = &self.live_server_policy
            && !self
                .policy
                .as_ref()
                .is_some_and(|p| Arc::ptr_eq(p, &rx.borrow()))
        {
            warn!(conn = %self.conn_id, "SSH2 login interrupted by policy change");
            return Err(russh::Error::Disconnect);
        }
        // An asynchronous verifier can finish after the transport's deadline.
        // Partial success and unsigned public-key probes never disarm it.
        if self.login_grace.as_ref().is_some_and(|g| !g.finish()) {
            return Err(russh::Error::Disconnect);
        }
        if let Some((_, alg)) = key {
            self.factors.key_algorithm = Some(alg);
        }
        self.authenticated_user = Some(user.to_owned());
        self.permissions = Some(permissions);
        self.effective_policy = eff;
        Ok(Auth::Accept)
    }
}

fn security_key_allowed(
    key: &KeyData,
    permissions: &AuthorizedPermissions,
    eff: Option<&EffectiveServerConfig>,
    flags: Option<u8>,
) -> bool {
    if !matches!(key, KeyData::SkEd25519(_) | KeyData::SkEcdsaSha2NistP256(_)) {
        return true;
    }
    let mut policy = permissions.clone();
    if let Some(eff) = eff {
        policy.no_touch_required &= !eff.key_policy.touch_required();
        policy.verify_required |= eff.key_policy.verify_required();
    }
    policy.accepts_security_key_flags(flags)
}

fn targets(
    a: Option<Vec<PermitTarget>>,
    b: Option<Vec<PermitTarget>>,
) -> Option<Vec<PermitTarget>> {
    match (a, b) {
        (None, x) | (x, None) => x,
        // Intersect literal or identical patterns conservatively. Never union
        // wildcards, which could grant a destination denied by either key.
        (Some(a), Some(b)) => Some(a.into_iter().filter(|x| b.contains(x)).collect()),
    }
}

fn intersect(
    prev: Option<AuthorizedPermissions>,
    mut p: AuthorizedPermissions,
) -> Option<AuthorizedPermissions> {
    let Some(a) = prev else {
        return Some(p);
    };
    if let Some(command) = a.force_command {
        if p.force_command
            .as_ref()
            .is_some_and(|other| other != &command)
        {
            return None;
        }
        p.force_command = Some(command);
    }
    p.allow_pty &= a.allow_pty;
    p.allow_port_forwarding &= a.allow_port_forwarding;
    p.allow_agent_forwarding &= a.allow_agent_forwarding;
    p.allow_x11_forwarding &= a.allow_x11_forwarding;
    p.allow_user_rc &= a.allow_user_rc;
    p.permit_open = targets(a.permit_open, p.permit_open);
    p.permit_listen = targets(a.permit_listen, p.permit_listen);
    p.no_touch_required &= a.no_touch_required;
    p.verify_required |= a.verify_required;
    p.cert_key_id = p.cert_key_id.or(a.cert_key_id);
    p.cert_serial = p.cert_serial.or(a.cert_serial);
    for (name, value) in a.environment {
        if let Some((_, other)) = p.environment.iter().find(|(k, _)| k == &name) {
            if other != &value {
                return None;
            }
        } else {
            p.environment.push((name, value));
        }
    }
    Some(p)
}
