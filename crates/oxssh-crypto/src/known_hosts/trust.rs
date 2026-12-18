//! Per-connection host restrictions are mandatory even for StrictHostKeyChecking=no.
use super::*;
use crate::{
    RevokedKeys,
    keys::{MIN_RSA_BITS, rsa_modulus_bits},
};
use std::{collections::BTreeMap, path::PathBuf};

#[derive(Clone, Default)]
pub(super) struct HostTrust {
    revoked: Option<PathBuf>,
    ca_signatures: Option<String>,
    min_rsa_bits: Option<u32>,
    command: Option<Vec<String>>,
    ordered_ca: bool,
    ordered_keys: Vec<ssh_key::Algorithm>,
}

impl std::fmt::Debug for HostTrust {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("HostTrust")
            .field("revocation_file", &self.revoked.is_some())
            .field("known_hosts_command", &self.command.is_some())
            .field("min_rsa_bits", &self.min_rsa_bits)
            .finish_non_exhaustive()
    }
}

impl KnownHostsStore {
    /// Set the rules carried by every clone and dial attempt. Resolution of
    /// command arguments is deferred until the target is known. No I/O here.
    pub fn set_host_trust_options(
        &mut self,
        options: &BTreeMap<String, String>,
        command: Option<Vec<String>>,
    ) -> Result<()> {
        let enabled = |name| {
            options
                .get(name)
                .filter(|s| !s.eq_ignore_ascii_case("none"))
        };
        if enabled("knownhostscommand").is_some() != command.is_some()
            || command
                .as_ref()
                .is_some_and(|args| args.first().is_none_or(String::is_empty))
        {
            return Err(OxError::Config(
                "missing KnownHostsCommand arguments".into(),
            ));
        }
        let min_rsa_bits = options
            .get("requiredrsasize")
            .map(|s| {
                s.parse::<u32>()
                    .ok()
                    .filter(|n| *n >= 1024)
                    .ok_or_else(|| OxError::Config("invalid RequiredRSASize".into()))
            })
            .transpose()?;
        self.trust = HostTrust {
            revoked: enabled("revokedhostkeys").map(PathBuf::from),
            ca_signatures: options.get("casignaturealgorithms").cloned(),
            min_rsa_bits,
            command,
            ordered_ca: false,
            ordered_keys: Vec::new(),
        };
        Ok(())
    }

    /// Probe command-provided certificate authorities before SSH2 negotiation.
    /// ORDER records are hints only. HOSTNAME output is independently verified.
    pub fn prepare_host_key_order(&mut self, host: &str, port: u16) -> Result<()> {
        if let Some(args) = &self.trust.command {
            let entries = command::lookup(args, host, port, None)?;
            self.trust.ordered_keys = entries
                .iter()
                .filter(|entry| {
                    entry.marker == KnownHostMarker::None && entry.host_spec.matches(host, port)
                })
                .map(|entry| entry.public_key.algorithm())
                .collect();
            self.trust.ordered_ca = entries.iter().any(|entry| {
                entry.marker == KnownHostMarker::CertAuthority
                    && entry.host_spec.matches_any_port_if_unbracketed(host, port)
            });
        }
        Ok(())
    }

    /// Prefer algorithm families previously seen for this host. Never add
    /// algorithms or change the order within a family (notably RSA SHA-2).
    pub fn order_host_keys(&self, keys: &mut [ssh_key::Algorithm]) {
        keys.sort_by_key(|key| {
            !self.trust.ordered_keys.iter().any(|known| {
                key == known
                    || matches!(
                        (key, known),
                        (
                            ssh_key::Algorithm::Rsa { .. },
                            ssh_key::Algorithm::Rsa { .. }
                        )
                    )
            })
        });
    }

    pub fn advertises_host_certificates(&self) -> bool {
        self.trust.ordered_ca
            || self
                .entries
                .iter()
                .any(|e| e.marker == KnownHostMarker::CertAuthority)
    }

    /// A direct holder uses a distinct TLS pin and cannot present the server's
    /// original SSH identity. Require a daemon handshake for these policies.
    pub fn requires_server_identity(&self) -> bool {
        self.trust.revoked.is_some()
            || self.trust.command.is_some()
            || self.trust.ca_signatures.is_some()
            || self.trust.min_rsa_bits.is_some()
    }

    /// Effective minimum for host keys and SSH2 client authentication identities.
    pub fn required_rsa_size(&self) -> u32 {
        self.trust
            .min_rsa_bits
            .unwrap_or(MIN_RSA_BITS)
            .max(MIN_RSA_BITS)
    }

    /// Check the current revocation file and apply the configured policy before
    /// looking up pins. A missing file, helper error or restriction is fatal.
    pub fn check_host_key_at(
        &self,
        host: &str,
        port: u16,
        key: &PublicKey,
        now: u64,
    ) -> Result<HostVerifyResult> {
        if let Some(path) = &self.trust.revoked {
            let list = read_revocations(path)?;
            if list.is_key_revoked(key) || list.is_fingerprint_revoked(&ssh_fingerprint_sha256(key))
            {
                return Ok(HostVerifyResult::Revoked);
            }
        }
        validate_public_key(key).map_err(|e| OxError::HostKeyMismatch(e.to_string()))?;
        let bits = self.required_rsa_size();
        let check_size = |data: &KeyData| {
            if let KeyData::Rsa(rsa) = data
                && rsa_modulus_bits(rsa) < bits
            {
                Err(OxError::HostKeyMismatch(format!(
                    "RSA key below RequiredRSASize {bits}"
                )))
            } else {
                Ok(())
            }
        };
        if let Some(cert) = key.key_data().certificate() {
            check_size(cert.public_key())?;
            check_size(cert.signature_key())?;
            if let Some(spec) = &self.trust.ca_signatures
                && !allow_ca_signature(spec, cert.signature().algorithm().as_str())
            {
                return Err(OxError::HostKeyMismatch(
                    "certificate signature excluded by CASignatureAlgorithms".into(),
                ));
            }
        } else {
            check_size(key.key_data())?;
        }
        if let Some(args) = &self.trust.command {
            let mut augmented = self.clone();
            augmented
                .entries
                .extend(command::lookup(args, host, port, Some(key))?);
            return Ok(host::verify_entries(&augmented, host, port, key, now));
        }
        Ok(host::verify_entries(self, host, port, key, now))
    }
}

fn read_revocations(path: &Path) -> Result<RevokedKeys> {
    const LIMIT: u64 = 16 * 1024 * 1024;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    let file = options
        .open(path)
        .map_err(|e| OxError::Config(format!("cannot open RevokedHostKeys: {e}")))?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > LIMIT {
        return Err(OxError::Config(
            "RevokedHostKeys must be a regular file up to 16 MiB".into(),
        ));
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(OxError::Config("RevokedHostKeys exceeds 16 MiB".into()));
    }
    RevokedKeys::parse_bytes(&bytes)
}

fn allow_ca_signature(spec: &str, alg: &str) -> bool {
    // Configured additions cannot re-enable legacy signatures. Signature
    // verification still applies the independent cryptographic policy.
    if matches!(alg, "ssh-rsa" | "ssh-dss") {
        return false;
    }
    if let Some(excluded) = spec.strip_prefix('-') {
        return !excluded.split(',').any(|pat| wildcard_match(pat, alg));
    }
    if spec.starts_with(['+', '^']) {
        return true;
    }
    spec.split(',').any(|name| name == alg)
}
