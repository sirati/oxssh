use super::*;

/// Compute the 32-byte constant-time channel-binding MAC linking a newly dialed
/// `oxssh-bulk/1` sidecar QUIC connection to its authenticated primary `oxssh/1` session.
pub fn compute_bulk_binding_mac(
    exporter_main: &[u8; 32],
    exporter_sidecar: &[u8; 32],
    handshake_id: &[u8; 16],
    grant_token: &[u8; 32],
) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, exporter_main);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(BULK_BINDING_DOMAIN);
    ctx.update(handshake_id);
    ctx.update(grant_token);
    ctx.update(exporter_sidecar);
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Extract the SHA-256 fingerprint of a `quinn::Connection`'s peer leaf TLS certificate
/// so an `oxssh-bulk/1` sidecar can pin the exact same host certificate without re-prompting.
pub fn peer_leaf_cert_sha256(conn: &quinn::Connection) -> Result<[u8; 32]> {
    let certs = conn
        .peer_identity()
        .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or_else(|| OxError::HostKeyMismatch("missing peer TLS certificate chain".into()))?;
    let leaf = certs
        .first()
        .ok_or_else(|| OxError::HostKeyMismatch("empty peer TLS certificate chain".into()))?;
    let hash = digest::digest(&digest::SHA256, leaf.as_ref());
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_ref());
    Ok(out)
}

impl NegotiatedExtensions {
    pub fn supports(&self, ext: &str) -> bool {
        self.supported.iter().any(|s| s == ext)
    }

    pub fn supports_bulk(&self) -> bool {
        self.supports(EXT_BULK_TRANSPORT_V1) && self.bulk_grant.is_some()
    }

    pub fn supports_app_transport(&self) -> bool {
        self.supports(EXT_APP_TRANSPORT_V1)
    }

    pub fn supports_trusted_proxy(&self) -> bool {
        self.supports(EXT_TRUSTED_PROXY_V1)
    }
}
