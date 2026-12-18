//! An agent can hold a certificate itself, or only its signing key while
//! CertificateFile supplies the public certificate. These use different
//! SSH_AGENTC_SIGN_REQUEST key blobs but identical SSH userauth data.
use super::*;

pub(in crate::client::actor) struct Offer {
    pub(super) identity: AgentIdentity,
    pub(super) sign_with_subject: bool,
}

impl From<AgentIdentity> for Offer {
    fn from(identity: AgentIdentity) -> Self {
        Self {
            identity,
            sign_with_subject: false,
        }
    }
}

fn configured_certificates(cfg: &Ssh2AuthConfig, configured: &[PublicKey]) -> Vec<Certificate> {
    let mut certs = load_certificate_files(&cfg.certificate_files);
    certs.extend(
        cfg.in_memory_keys
            .iter()
            .filter_map(|i| i.certificate.clone()),
    );
    certs.extend(
        configured
            .iter()
            .filter_map(|p| p.key_data().certificate().cloned()),
    );
    // As in OpenSSH, only search for sibling certificates in the absence
    // of explicit CertificateFile settings.
    if cfg.certificate_files.is_empty() {
        for path in &cfg.identity_files {
            let mut sibling = path.as_os_str().to_os_string();
            sibling.push("-cert.pub");
            if let Ok(cert) = oxssh_crypto::load_openssh_certificate(PathBuf::from(sibling)) {
                certs.push(cert);
            }
        }
    }
    certs.retain(|cert| cert.cert_type().is_user());
    for cert in &mut certs {
        // Comments are local metadata and are not present in the agent's wire blob.
        cert.set_comment("");
    }
    certs
}

/// An explicit certificate authorizes using the matching agent key to sign
/// that certificate. It never implicitly authorizes offering the raw key.
pub(in crate::client::actor) fn select(
    cfg: &Ssh2AuthConfig,
    configured: &[PublicKey],
    identities: Vec<AgentIdentity>,
    used: &[String],
) -> (Vec<Offer>, Vec<Offer>) {
    let certs = configured_certificates(cfg, configured);
    let mut matching = Vec::new();
    let mut remaining = Vec::new();
    let mut offered = std::collections::HashSet::new();
    for (index, cert) in certs.iter().enumerate() {
        if !offered.insert(cert) {
            continue;
        }
        let subject = cert.public_key();
        if used.contains(&oxssh_crypto::keys::key_data_fingerprint_sha256(subject)) {
            continue;
        }
        let in_agent = identities.iter().any(|id| {
            matches!(id, AgentIdentity::Certificate { certificate, .. } if certificate == cert)
        });
        if !in_agent && !identities.iter().any(|id| {
            matches!(id, AgentIdentity::PublicKey { key, .. } if key.key_data() == subject)
        }) {
            continue;
        }
        let pos = configured
            .iter()
            .position(|key| key.key_data() == subject)
            .unwrap_or(configured.len() + index);
        matching.push((
            pos,
            false,
            Offer {
                identity: cert.clone().into(),
                sign_with_subject: !in_agent,
            },
        ));
    }
    for id in identities {
        let key = id.public_key();
        if used.contains(&ssh_fingerprint_sha256(&key)) {
            continue;
        }
        // A raw IdentityFile is not permission to offer every agent-loaded
        // certificate with that subject. OpenSSH keeps such certificates in
        // the general agent queue only when IdentitiesOnly is off.
        if let AgentIdentity::Certificate { certificate, .. } = &id {
            if !offered.contains(certificate) && !cfg.identities_only {
                remaining.push(id.into());
            }
            continue;
        }
        if let Some(pos) = configured
            .iter()
            .position(|allowed| allowed.key_data() == key.key_data())
        {
            matching.push((pos, true, id.into()));
        } else if !cfg.identities_only {
            remaining.push(id.into());
        }
    }
    matching.sort_by_key(|(pos, raw, _)| (*pos, *raw));
    (
        matching.into_iter().map(|(_, _, id)| id).collect(),
        remaining,
    )
}

pub(super) struct SubjectSigner<'a>(pub(super) &'a mut AgentClient<BoxAgentStream>);

impl russh::Signer for SubjectSigner<'_> {
    type Error = russh::AgentAuthError;

    async fn auth_sign(
        &mut self,
        identity: &AgentIdentity,
        hash_alg: Option<HashAlg>,
        to_sign: Vec<u8>,
    ) -> std::result::Result<Vec<u8>, Self::Error> {
        let AgentIdentity::Certificate { certificate, .. } = identity else {
            return Err(russh::keys::Error::AgentProtocolError.into());
        };
        let subject = PublicKey::new(certificate.public_key().clone(), "");
        self.0
            .sign_request(&subject.into(), hash_alg, to_sign)
            .await
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxssh_crypto::HostKeyPair;
    use ssh_key::{certificate::Builder, getrandom::SysRng, rand_core::UnwrapErr};

    fn fixture() -> (PublicKey, Certificate) {
        let subject = HostKeyPair::generate_ed25519("subject").unwrap();
        let ca = HostKeyPair::generate_ed25519("issuer").unwrap();
        let mut builder = Builder::new_with_random_nonce(
            &mut UnwrapErr(SysRng),
            subject.public_key(),
            1,
            2_000_000_000,
        )
        .unwrap();
        builder.valid_principal("user").unwrap();
        let cert = builder.sign(ca.private_key()).unwrap();
        (subject.public_key().clone(), cert)
    }

    #[test]
    fn identities_only_distinguishes_agent_certificate_from_its_subject() {
        let (key, cert) = fixture();
        let mut cfg = Ssh2AuthConfig::new("user");
        cfg.identities_only = true;
        let (selected, other) = select(
            &cfg,
            std::slice::from_ref(&key),
            vec![cert.clone().into()],
            &[],
        );
        assert!(selected.is_empty() && other.is_empty());
        let pinned = PublicKey::new(cert.clone().into(), "");
        let (selected, other) = select(
            &cfg,
            std::slice::from_ref(&pinned),
            vec![key.clone().into()],
            &[],
        );
        assert!(other.is_empty());
        assert_eq!(selected.len(), 1);
        assert!(selected[0].sign_with_subject);
        let (selected, other) = select(&cfg, &[pinned], vec![key.into(), cert.into()], &[]);
        assert!(other.is_empty());
        assert_eq!(selected.len(), 1);
        assert!(!selected[0].sign_with_subject);
    }

    #[test]
    fn configured_order_and_mfa_subject_consumption_survive_agent_pairing() {
        let (key, cert) = fixture();
        let next = HostKeyPair::generate_ed25519("next")
            .unwrap()
            .public_key()
            .clone();
        let cfg = Ssh2AuthConfig::new("user");
        let ids = [key.clone(), next.clone(), PublicKey::new(cert.into(), "")];
        let agent = || vec![next.clone().into(), key.clone().into()];
        let (offers, _) = select(&cfg, &ids, agent(), &[]);
        assert_eq!(offers.len(), 3);
        assert!(matches!(
            &offers[0].identity,
            AgentIdentity::Certificate { .. }
        ));
        assert_eq!(offers[1].identity.public_key().key_data(), key.key_data());
        assert_eq!(offers[2].identity.public_key().key_data(), next.key_data());
        let (offers, other) = select(&cfg, &ids, agent(), &[ssh_fingerprint_sha256(&key)]);
        assert!(other.is_empty());
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].identity.public_key().key_data(), next.key_data());
    }
}
