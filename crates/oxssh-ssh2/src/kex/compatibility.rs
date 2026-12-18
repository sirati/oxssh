//! Resolve OpenSSH transport lists against the caller's permitted algorithms.
//! The client and daemon share the same selection and reporting rules.

use std::{borrow::Cow, collections::BTreeMap};

use oxssh_config::match_wildcard;
use russh::{Preferred, kex};
use ssh_key::Algorithm;

use super::{
    OXSSH_CIPHER_ORDER, OXSSH_HOST_CERT_ALGORITHMS, OXSSH_KEX_ORDER, OXSSH_KEY_ORDER,
    OXSSH_MAC_ORDER,
};

const MARKERS: &[kex::Name] = &[
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

/// Return the negotiated algorithm lists for configuration dumps, omitting
/// protocol markers. Quinn and SSH3 use separate TLS configurations.
pub fn compat_algorithm_names(pref: &Preferred) -> BTreeMap<String, String> {
    let host_names = pref
        .host_key_certificates
        .iter()
        .map(Algorithm::to_certificate_type)
        .chain(pref.key.iter().map(ToString::to_string))
        .collect::<Vec<_>>()
        .join(",");
    let exchanges = pref.kex.iter().filter(|k| !MARKERS.contains(k));
    BTreeMap::from([
        ("kexalgorithms".into(), names(exchanges)),
        ("hostkeyalgorithms".into(), host_names),
        ("ciphers".into(), names(pref.cipher.iter())),
        ("macs".into(), names(pref.mac.iter())),
    ])
}

fn names<'a, T: AsRef<str> + 'a>(algorithms: impl Iterator<Item = &'a T>) -> String {
    algorithms.map(AsRef::as_ref).collect::<Vec<_>>().join(",")
}

/// Resolve lowercase OpenSSH options against safe defaults. Supply
/// [`super::preferred_algorithms`] narrowed to the actual peer role, host
/// keys and post-quantum policy. A list can never enable anything outside
/// that selection. A server must also restrict its loaded certificates since
/// russh consults `host_key_certificates` only on the client.
///
/// Returns the effective preferences, ignored-entry warnings, and one error
/// per directive which left no usable algorithm and required fallback.
/// Use [`super::apply_compat_overrides`] for strict explicit-list validation.
pub fn resolve_compat_overrides(
    mut base: Preferred,
    options: &BTreeMap<String, String>,
) -> (Preferred, Vec<String>, Vec<String>) {
    let mut report = Report::default();
    let mut exchanges = report.select(
        "KexAlgorithms",
        options,
        base.kex
            .iter()
            .filter(|alg| OXSSH_KEX_ORDER.contains(alg) && !MARKERS.contains(alg))
            .copied(),
        |alg| alg.as_ref().to_owned(),
    );
    // Extension negotiation and strict key exchange are never selectable or
    // removable as algorithms, and cannot make an empty KEX list usable.
    exchanges.extend_from_slice(MARKERS);
    base.kex = Cow::Owned(exchanges);
    base.cipher = Cow::Owned(
        report.select(
            "Ciphers",
            options,
            base.cipher
                .iter()
                .filter(|alg| OXSSH_CIPHER_ORDER.contains(alg))
                .copied(),
            |alg| alg.as_ref().to_owned(),
        ),
    );
    base.mac = Cow::Owned(
        report.select(
            "MACs",
            options,
            base.mac
                .iter()
                .filter(|alg| OXSSH_MAC_ORDER.contains(alg))
                .copied(),
            |alg| alg.as_ref().to_owned(),
        ),
    );

    // russh represents raw and certificate algorithms with the same enum.
    // Keep them distinct through expansion so selecting one cannot add the other.
    let certs = base
        .host_key_certificates
        .iter()
        .filter(|alg| OXSSH_HOST_CERT_ALGORITHMS.contains(alg))
        .map(|alg| (alg, true));
    let raw = base
        .key
        .iter()
        .filter(|alg| OXSSH_KEY_ORDER.contains(alg))
        .map(|alg| (alg, false));
    let hosts = report.select(
        "HostKeyAlgorithms",
        options,
        certs.chain(raw),
        |(alg, cert)| {
            if *cert {
                alg.to_certificate_type()
            } else {
                alg.to_string()
            }
        },
    );
    let mut keys = Vec::new();
    let mut certificates = Vec::new();
    for (algorithm, cert) in hosts {
        if cert {
            certificates.push(algorithm.clone());
        } else {
            keys.push(algorithm.clone());
        }
    }
    base.key = Cow::Owned(keys);
    base.host_key_certificates = Cow::Owned(certificates);
    (base, report.warnings, report.errors)
}

#[derive(Default)]
struct Report {
    warnings: Vec<String>,
    errors: Vec<String>,
}

impl Report {
    fn select<T: Clone + Eq>(
        &mut self,
        label: &str,
        options: &BTreeMap<String, String>,
        allowed: impl Iterator<Item = T>,
        name: impl Fn(&T) -> String,
    ) -> Vec<T> {
        let defaults: Vec<_> = allowed.collect();
        if defaults.is_empty() {
            self.errors
                .push(format!("{label} has no safe algorithms available"));
            return defaults;
        }
        let Some(spec) = options.get(&label.to_ascii_lowercase()) else {
            return defaults;
        };
        let spec = spec.trim();
        let candidates: Vec<_> = defaults.iter().map(&name).collect();
        let mut selected = Vec::new();
        if let Some(remove) = spec.strip_prefix('-') {
            for (alg, candidate) in defaults.iter().zip(&candidates) {
                if !remove
                    .split(',')
                    .any(|p| match_wildcard(candidate, p.trim(), false))
                {
                    selected.push(alg.clone());
                }
            }
        } else {
            let prepend = spec.starts_with('^');
            let append = spec.starts_with('+');
            if append {
                selected.clone_from(&defaults);
            }
            let entries = spec.strip_prefix(['+', '^']).unwrap_or(spec);
            for entry in entries.split(',').map(str::trim) {
                if let Some(i) = candidates.iter().position(|candidate| candidate == entry) {
                    if !selected.contains(&defaults[i]) {
                        selected.push(defaults[i].clone());
                    }
                } else {
                    let display: String = entry.chars().take(128).collect();
                    self.warnings.push(format!(
                        "{label} ignored unsupported or disallowed algorithm {display:?}"
                    ));
                }
            }
            if prepend {
                for alg in &defaults {
                    if !selected.contains(alg) {
                        selected.push(alg.clone());
                    }
                }
            }
        }
        if selected.is_empty() {
            self.errors.push(format!(
                "{label} leaves no usable algorithms, using safe defaults ({})",
                candidates.join(",")
            ));
            return defaults;
        }
        selected
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kex::{default_preferred, post_quantum_only_preferred, preferred_algorithms};

    fn options<const N: usize>(entries: [(&str, &str); N]) -> BTreeMap<String, String> {
        entries
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .collect()
    }

    #[test]
    fn mixed_lists_keep_only_safe_choices_in_order() {
        let options = options([
            (
                "ciphers",
                "aes128-cbc,aes128-ctr,aes256-ctr,aes128-ctr,none",
            ),
            ("macs", "hmac-sha1,hmac-sha2-256"),
            ("kexalgorithms", "unknown,curve25519-sha256"),
        ]);
        let (p, warnings, errors) = resolve_compat_overrides(default_preferred(), &options);
        assert!(errors.is_empty());
        assert_eq!(warnings.len(), 4);
        let dump = compat_algorithm_names(&p);
        assert_eq!(dump["ciphers"], "aes128-ctr,aes256-ctr");
        assert_eq!(dump["macs"], "hmac-sha2-256");
        assert_eq!(dump["kexalgorithms"], "curve25519-sha256");
        assert!(p.kex.ends_with(MARKERS));
    }

    #[test]
    fn removal_prepending_and_appending_cannot_add_weak_algorithms() {
        let options = options([
            ("ciphers", "^aes128-ctr,3des-cbc"),
            ("macs", "-*-etm@openssh.com,hmac-sha2-51?"),
            ("hostkeyalgorithms", "+ssh-rsa,ssh-ed25519"),
        ]);
        let (p, warnings, errors) = resolve_compat_overrides(default_preferred(), &options);
        assert!(errors.is_empty());
        assert_eq!(warnings.len(), 2);
        assert_eq!(p.cipher[0].as_ref(), "aes128-ctr");
        assert_eq!(p.cipher.len(), OXSSH_CIPHER_ORDER.len());
        assert_eq!(p.key.as_ref(), OXSSH_KEY_ORDER);
        assert_eq!(compat_algorithm_names(&p)["macs"], "hmac-sha2-256");
    }

    #[test]
    fn fallback_is_per_list_and_never_relaxes_pq_or_key_availability() {
        let mut base = post_quantum_only_preferred();
        base.key = Cow::Owned(vec![Algorithm::Ed25519]);
        let options = options([
            ("kexalgorithms", "curve25519-sha256,ext-info-s"),
            ("ciphers", "-*"),
            ("macs", "hmac-sha2-256"),
            ("hostkeyalgorithms", "rsa-sha2-512"),
        ]);
        let (p, _, errors) = resolve_compat_overrides(base.clone(), &options);
        assert_eq!(errors.len(), 3);
        assert_eq!(p.kex, base.kex);
        assert_eq!(p.cipher, base.cipher);
        assert_eq!(p.key, base.key);
        assert_eq!(compat_algorithm_names(&p)["macs"], "hmac-sha2-256");
    }

    #[test]
    fn certificate_and_raw_host_key_allowlists_remain_distinct() {
        for (spec, wanted) in [
            ("-*-cert-*,*-cert", None),
            (
                "rsa-sha2-256-cert-v01@openssh.com",
                Some("rsa-sha2-256-cert-v01@openssh.com"),
            ),
        ] {
            let options = options([("hostkeyalgorithms", spec)]);
            let (p, warnings, errors) =
                resolve_compat_overrides(preferred_algorithms(false, true), &options);
            assert!(errors.is_empty() && warnings.is_empty());
            if let Some(name) = wanted {
                assert!(p.key.is_empty());
                assert_eq!(compat_algorithm_names(&p)["hostkeyalgorithms"], name);
            } else {
                assert!(p.host_key_certificates.is_empty());
                assert_eq!(p.key.as_ref(), OXSSH_KEY_ORDER);
            }
        }
    }
}
