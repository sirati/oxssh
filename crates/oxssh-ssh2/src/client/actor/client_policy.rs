use super::*;
use oxssh_config::server::ServerKeyPolicy;
use std::collections::BTreeMap;

pub(super) struct ClientPolicy {
    pub(super) order: Vec<MethodKind>,
    pub(super) devices: Option<String>,
    signatures: ServerKeyPolicy,
}

impl ClientPolicy {
    pub(super) fn new(options: &BTreeMap<String, String>) -> Self {
        let mut order = Vec::new();
        for entry in options
            .get("preferredauthentications")
            .map(String::as_str)
            .unwrap_or("publickey,keyboard-interactive,password")
            .split(',')
        {
            let method = match entry {
                "publickey" => MethodKind::PublicKey,
                "password" => MethodKind::Password,
                "keyboard-interactive" => MethodKind::KeyboardInteractive,
                _ => continue,
            };
            if !order.contains(&method) {
                order.push(method);
            }
        }
        Self {
            order,
            devices: options.get("kbdinteractivedevices").cloned(),
            signatures: ServerKeyPolicy {
                pubkey_accepted_algorithms: options.get("pubkeyacceptedalgorithms").cloned(),
                ..Default::default()
            },
        }
    }

    /// The configured name describes the authentication signature, not the
    /// SSH key blob. RSA SHA-2 variants and certificates are separate names.
    pub(super) fn permits(&self, algorithm: &ssh_key::Algorithm, certificate: bool) -> bool {
        if !self.order.contains(&MethodKind::PublicKey) {
            return false;
        }
        let name = if certificate {
            algorithm.to_certificate_type()
        } else {
            algorithm.to_string()
        };
        self.signatures.permits_user_signature(&name)
    }

    pub(super) fn can_offer(&self, key: &PublicKey, cert: bool) -> bool {
        let algorithm = key.algorithm();
        if matches!(algorithm, ssh_key::Algorithm::Rsa { .. }) {
            self.rsa_hash(HashAlg::Sha512, cert).is_some()
        } else {
            self.permits(&algorithm, cert)
        }
    }

    pub(super) fn rsa_hash(&self, best: HashAlg, certificate: bool) -> Option<HashAlg> {
        [best, HashAlg::Sha256]
            .into_iter()
            .find(|hash| self.permits(&ssh_key::Algorithm::Rsa { hash: Some(*hash) }, certificate))
    }
}

impl ClientActor {
    pub(super) async fn identity_hash(
        &mut self,
        algorithm: &ssh_key::Algorithm,
        certificate: bool,
    ) -> Result<Option<Option<HashAlg>>> {
        if !matches!(algorithm, ssh_key::Algorithm::Rsa { .. }) {
            return Ok(self
                .auth_policy
                .permits(algorithm, certificate)
                .then_some(None));
        }
        let Some(best) = self.resolve_rsa_hash().await? else {
            return Ok(None);
        };
        Ok(self.auth_policy.rsa_hash(best, certificate).map(Some))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::Algorithm;

    #[test]
    fn exact_signature_device_and_order_policies() {
        let policy = ClientPolicy::new(&BTreeMap::from([
            (
                "preferredauthentications".into(),
                "keyboard-interactive,publickey,keyboard-interactive".into(),
            ),
            ("kbdinteractivedevices".into(), "pam".into()),
            (
                "pubkeyacceptedalgorithms".into(),
                "ssh-ed25519-cert-v01@openssh.com,rsa-sha2-256".into(),
            ),
        ]));
        assert_eq!(
            policy.order,
            [MethodKind::KeyboardInteractive, MethodKind::PublicKey]
        );
        assert_eq!(policy.devices.as_deref(), Some("pam"));
        assert!(!policy.permits(&Algorithm::Ed25519, false));
        assert!(policy.permits(&Algorithm::Ed25519, true));
        assert_eq!(
            policy.rsa_hash(HashAlg::Sha512, false),
            Some(HashAlg::Sha256)
        );
        assert_eq!(policy.rsa_hash(HashAlg::Sha512, true), None);
    }

    #[test]
    fn excluded_method_and_empty_signature_set_never_recover_to_defaults() {
        for (k, v) in [
            ("preferredauthentications", "password"),
            ("pubkeyacceptedalgorithms", "-*"),
            ("pubkeyacceptedalgorithms", "ssh-rsa"),
        ] {
            let policy = ClientPolicy::new(&BTreeMap::from([(k.into(), v.into())]));
            assert!(!policy.permits(&Algorithm::Ed25519, false));
            assert_eq!(policy.rsa_hash(HashAlg::Sha512, false), None);
        }
    }
}
