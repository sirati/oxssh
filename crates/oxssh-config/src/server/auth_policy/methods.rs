use super::*;

pub(in crate::server) fn default_methods() -> Vec<String> {
    vec!["any".to_owned()]
}

pub(super) fn parse(rest: &str) -> Result<Vec<String>> {
    let entries = split_config_tokens(rest)?;
    validate(&entries)?;
    Ok(entries)
}

pub(super) fn validate(entries: &[String]) -> Result<()> {
    if entries == ["any"] {
        return Ok(());
    }
    if entries.is_empty()
        || entries.iter().any(|entry| {
            entry.split(',').any(|method| {
                !matches!(
                    method,
                    "publickey" | "password" | "keyboard-interactive" | "keyboard-interactive:pam"
                )
            })
        })
    {
        return Err(OxError::Config(
            "AuthenticationMethods requires any or supported nonempty method sequences".into(),
        ));
    }
    Ok(())
}

impl EffectiveServerConfig {
    /// Whether a transport completing just one method satisfies an entire alternative.
    /// The caller still enforces the underlying method, login and root policy.
    pub fn allows_single_auth_method(&self, method: &str) -> bool {
        if method == "keyboard-interactive:pam" && !self.use_pam {
            return false;
        }
        self.authentication_methods.iter().any(|entry| {
            entry == "any"
                || entry == method
                || (method == "keyboard-interactive"
                    && self.use_pam
                    && entry == "keyboard-interactive:pam")
        })
    }
}

impl ServerConfig {
    pub(super) fn validate_methods(&self, block: Option<&ServerMatchBlock>) -> Result<()> {
        let methods = block
            .and_then(|m| m.authentication_methods.as_ref())
            .unwrap_or(&self.authentication_methods);
        validate(methods)?;
        let key = block
            .and_then(|m| m.pubkey_authentication)
            .unwrap_or(self.pubkey_authentication);
        let password = block
            .and_then(|m| m.password_authentication)
            .unwrap_or(self.password_authentication);
        let kbd = block
            .and_then(|m| m.kbd_interactive_authentication)
            .unwrap_or(self.kbd_interactive_authentication);
        if methods.iter().any(|entry| {
            // The current UDP transports cannot express SSH2 partial success.
            if !self.tcp_enabled && entry.contains(',') {
                return false;
            }
            entry.split(',').all(|factor| match factor {
                "any" => true,
                "publickey" => key,
                "password" => password,
                "keyboard-interactive" => kbd,
                "keyboard-interactive:pam" => kbd && self.use_pam,
                _ => false,
            })
        }) {
            return Ok(());
        }
        Err(OxError::Config(
            "AuthenticationMethods has no fully enabled authentication sequence".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_factors_and_alternatives() {
        for input in [
            "AuthenticationMethods publickey,password\nPasswordAuthentication no",
            "AuthenticationMethods keyboard-interactive:pam\nKbdInteractiveAuthentication yes\nUsePAM no",
            "AuthenticationMethods publickey\nMatch User guest\n PubkeyAuthentication no",
        ] {
            assert!(
                ServerConfig::from_sshd_config_str(input)
                    .and_then(|cfg| cfg.validate())
                    .is_err()
            );
        }
        let cfg=ServerConfig::from_sshd_config_str("UsePAM yes\nKbdInteractiveAuthentication yes\nAuthenticationMethods publickey,password keyboard-interactive:pam\nMatch User guest\n AuthenticationMethods publickey,publickey").unwrap();
        cfg.validate().unwrap();
        let addr = "127.0.0.1".parse().unwrap();
        let user = cfg.resolve_for_login("alice", &[], addr);
        assert!(user.allows_single_auth_method("keyboard-interactive"));
        assert!(!user.allows_single_auth_method("publickey"));
        assert!(
            !cfg.resolve_for_login("guest", &[], addr)
                .allows_single_auth_method("keyboard-interactive")
        );
    }
}
