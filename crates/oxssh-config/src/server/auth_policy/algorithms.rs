use super::*;

// These are signature algorithms, not public key wire encodings. In particular
// ssh-rsa in an allowlist must not enable an RSA/SHA-1 signature.
const RAW: &[&str] = &[
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ssh-mldsa44-ed25519",
    "ssh-mldsa87-p384",
];
const CERT: &[&str] = &[
    "ssh-ed25519-cert-v01@openssh.com",
    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
    "sk-ssh-ed25519-cert-v01@openssh.com",
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
    "rsa-sha2-512-cert-v01@openssh.com",
    "rsa-sha2-256-cert-v01@openssh.com",
    "ssh-mldsa44-ed25519-cert",
    "ssh-mldsa87-p384-cert",
];

pub(super) fn check_list(spec: &str) -> Result<()> {
    let list = spec.strip_prefix(['+', '-', '^']).unwrap_or(spec);
    if list.split(',').any(|p| {
        p.is_empty()
            || p.starts_with(['-', '+', '^', '!'])
            || p.chars().any(|c| c.is_control() || c.is_whitespace())
    }) {
        return Err(OxError::Config(
            "invalid authentication signature list".into(),
        ));
    }
    Ok(())
}

fn matches(spec: Option<&str>, name: &str) -> bool {
    let Some(spec) = spec else { return true };
    if let Some(excluded) = spec.strip_prefix('-') {
        return !excluded.split(',').any(|p| match_wildcard(name, p, false));
    }
    // All safe signature algorithms are already enabled. Prepending or
    // appending only changes order, which has no effect on a verifier.
    spec.starts_with(['+', '^']) || spec.split(',').any(|p| match_wildcard(name, p, false))
}

impl ServerKeyPolicy {
    /// Check the exact signature name, including the hash for RSA and certificate suffix.
    pub fn permits_user_signature(&self, name: &str) -> bool {
        (RAW.contains(&name) || CERT.contains(&name))
            && matches(self.pubkey_accepted_algorithms.as_deref(), name)
    }

    pub fn permits_ca_signature(&self, name: &str) -> bool {
        RAW.contains(&name) && matches(self.ca_signature_algorithms.as_deref(), name)
    }

    pub(super) fn dump_signature_lists(&self, out: &mut String) {
        let user = CERT
            .iter()
            .chain(RAW)
            .copied()
            .filter(|n| self.permits_user_signature(n))
            .collect::<Vec<_>>()
            .join(",");
        let ca = RAW
            .iter()
            .copied()
            .filter(|n| self.permits_ca_signature(n))
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&format!(
            "pubkeyacceptedalgorithms {user}\ncasignaturealgorithms {ca}\n"
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restrict_authentication_lists_and_inherit_independent_match_fields() {
        let cfg = ServerConfig::from_sshd_config_str(
            r#"
             PubkeyAcceptedKeyTypes -rsa-sha2-*
             PubkeyAcceptedAlgorithms ssh-rsa
             CASignatureAlgorithms ^ssh-ed25519
             AuthorizedPrincipalsFile /etc/ssh/principals/%u
             RequiredRSASize 3072
             Match Group staff
               PubkeyAcceptedAlgorithms ssh-ed25519-cert-v01@openssh.com
               CASignatureAlgorithms -ecdsa-*
               PubkeyAuthOptions verify-required touch-required max-pk-ok:4
             Match User alice
               AuthorizedPrincipalsFile none
               PubkeyAcceptedAlgorithms rsa-sha2-512
               RequiredRSASize 4096
        "#,
        )
        .unwrap();
        cfg.validate().unwrap();
        let global = &cfg.key_policy;
        assert!(global.permits_user_signature("ssh-ed25519"));
        assert!(!global.permits_user_signature("rsa-sha2-256"));
        assert!(!global.permits_user_signature("ssh-rsa"));
        assert!(global.permits_ca_signature("ecdsa-sha2-nistp256"));
        let alice = cfg.resolve_for_login("alice", &["staff"], "::1".parse().unwrap());
        let p = &alice.key_policy;
        assert!(p.permits_user_signature("ssh-ed25519-cert-v01@openssh.com"));
        assert!(!p.permits_user_signature("ssh-ed25519"));
        assert!(!p.permits_user_signature("rsa-sha2-512"));
        assert!(!p.permits_ca_signature("ecdsa-sha2-nistp256"));
        assert!(p.touch_required() && p.verify_required());
        assert_eq!(p.max_pk_ok(), Some(4));
        assert_eq!(global.max_pk_ok(), None);
        assert!(ServerConfig::from_sshd_config_str("PubkeyAuthOptions max-pk-ok:256").is_err());
        assert_eq!(p.required_rsa_size, Some(4096));
        assert!(
            alice
                .dump_effective()
                .contains("authorizedprincipalsfile none\n")
        );
        assert_eq!(
            ServerConfig::from_toml_str(&toml::to_string(&cfg).unwrap()).unwrap(),
            cfg
        );
    }

    #[test]
    fn empty_restrictions_and_incomplete_lookup_commands_never_weaken_policy() {
        for input in [
            "PubkeyAcceptedAlgorithms +",
            "CASignatureAlgorithms a,,b",
            "AuthorizedPrincipalsCommand /bin/false",
            "RequiredRSASize 512",
            "AuthenticationMethods publickey,,password",
        ] {
            assert!(
                ServerConfig::from_sshd_config_str(input)
                    .and_then(|cfg| cfg.validate())
                    .is_err(),
                "{input}"
            );
        }
        let mut cfg = ServerConfig::default();
        cfg.apply_auth_directive("pubkeyacceptedalgorithms", "+ssh-rsa")
            .unwrap();
        assert!(!cfg.key_policy.permits_user_signature("ssh-rsa"));
        assert!(cfg.key_policy.permits_user_signature("ssh-ed25519"));
        cfg.apply_auth_directive("pubkeyacceptedalgorithms", "ssh-rsa")
            .unwrap();
        assert!(!cfg.key_policy.permits_user_signature("ssh-ed25519"));
    }
}
