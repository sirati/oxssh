use super::*;

/// Compute `started + floor + jitter_0_to_20ms` for uniform auth-failure pacing.
/// Returns `started` without jitter when `floor.is_zero()`.
pub fn auth_failure_deadline(
    started: tokio::time::Instant,
    floor: Duration,
) -> tokio::time::Instant {
    if floor.is_zero() {
        return started;
    }
    let jitter_ms = rand::rng().next_u64() % 21;
    started + floor + Duration::from_millis(jitter_ms)
}

/// Current wall-clock Unix time in milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Extract the negotiated ALPN protocol bytes from a `quinn::Connection`.
pub fn negotiated_alpn(conn: &quinn::Connection) -> Option<Vec<u8>> {
    conn.handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|h| h.protocol)
}

/// Export the 32-byte RFC 8446 / RFC 5705 TLS 1.3 authentication binding secret from `conn`.
pub fn export_oxssh_auth_secret(conn: &quinn::Connection) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, OXSSH_TLS_EXPORTER_LABEL, &[])
        .map_err(|_| OxError::Crypto("TLS 1.3 exporter keying material unavailable".into()))?;
    Ok(out)
}

/// Extract and verify the server's embedded SSH host key binding from a client `quinn::Connection`.
pub fn peer_host_key_binding(conn: &quinn::Connection) -> Result<EmbeddedHostKeyBinding> {
    let certs = conn
        .peer_identity()
        .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or_else(|| OxError::HostKeyMismatch("missing peer TLS certificate chain".into()))?;
    let leaf = certs
        .first()
        .ok_or_else(|| OxError::HostKeyMismatch("empty peer TLS certificate chain".into()))?;
    extract_and_verify_host_key_binding(leaf.as_ref())
}

pub(super) fn require_primary_alpn(conn: &quinn::Connection) -> Result<()> {
    if negotiated_alpn(conn).as_deref() != Some(ALPN_OXSSH_V1) {
        return Err(OxError::Protocol("expected oxssh/1 ALPN".into()));
    }
    Ok(())
}

pub(super) fn validate_server_hello(msg: &OxMessage, offered: Capabilities) -> Result<()> {
    if let OxMessage::ServerHello {
        version,
        accepted,
        duplicate_winner,
        capabilities,
        ..
    } = msg
    {
        if *version != OXSSH_PROTO_VERSION {
            return Err(OxError::Protocol("unsupported ServerHello version".into()));
        }
        if *accepted && (*duplicate_winner || offered.intersect(*capabilities) != *capabilities) {
            return Err(OxError::Protocol("invalid ServerHello negotiation".into()));
        }
    }
    Ok(())
}
