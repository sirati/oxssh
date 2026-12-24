use super::*;

/// Domain separation label for TLS-exporter-bound v1 0-RTT `FreshConnect` authentication
/// signatures.
pub const ZERO_RTT_FRESH_TLS_BOUND_DOMAIN: &str = "oxssh-v1-0rtt-fresh-tls-bound";

/// Build the canonical TLS-exporter-bound transcript for v1 0-RTT `FreshConnect` client
/// authentication.
///
/// Mixing in `tls_auth_secret` (exported from the live 1-RTT anonymous PQ-QUIC TLS 1.3 handshake)
/// prevents a malicious client from pre-signing `FreshConnect` envelopes at an earlier time while
/// `ssh-agent` is unlocked and replaying them on a future connection.
pub fn build_zero_rtt_fresh_transcript_bound(
    handshake_id: HandshakeId,
    attempt_idx: u8,
    timestamp_ms: u64,
    client_nonce: &[u8; 16],
    server_x25519_pub: &[u8; 32],
    username: &str,
    tls_auth_secret: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(
        ZERO_RTT_FRESH_TLS_BOUND_DOMAIN.len() + 120 + username.len(),
    );
    push_len_prefixed(&mut buf, b"oxssh-v1-0rtt-fresh-tls-bound\0")?;
    buf.extend_from_slice(tls_auth_secret);
    buf.extend_from_slice(&handshake_id.0);
    buf.push(attempt_idx);
    buf.extend_from_slice(&timestamp_ms.to_be_bytes());
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(server_x25519_pub);
    push_len_prefixed(&mut buf, username.as_bytes())?;
    Ok(buf)
}

/// Build the exact `SSHSIG` enveloped data buffer to be signed by an external signer
/// (e.g. `ssh-agent`, 1Password, or FIDO2 token) for a TLS-exporter-bound v1 0-RTT `FreshConnect`.
pub fn zero_rtt_fresh_agent_sign_data_bound(
    handshake_id: HandshakeId,
    attempt_idx: u8,
    timestamp_ms: u64,
    client_nonce: &[u8; 16],
    server_x25519_pub: &[u8; 32],
    username: &str,
    tls_auth_secret: &[u8; 32],
) -> Result<Vec<u8>> {
    let transcript = build_zero_rtt_fresh_transcript_bound(
        handshake_id,
        attempt_idx,
        timestamp_ms,
        client_nonce,
        server_x25519_pub,
        username,
        tls_auth_secret,
    )?;
    SshSig::signed_data(ZERO_RTT_FRESH_TLS_BOUND_DOMAIN, HashAlg::Sha512, &transcript)
        .map_err(|e| OxError::Crypto(format!("SSHSIG envelope failed: {e}")))
}

/// Wrap an external signer's `Signature` into the canonical `SSHSIG` wire blob for
/// TLS-exporter-bound v1 0-RTT `FreshConnect`.
pub fn build_zero_rtt_fresh_bound_sshsig(
    pubkey: &PublicKey,
    signature: Signature,
) -> Result<Vec<u8>> {
    validate_public_key(pubkey)?;
    let subject = match pubkey.key_data().certificate() {
        Some(cert) => cert.public_key().clone(),
        None => pubkey.key_data().clone(),
    };
    SshSig::new(
        subject,
        ZERO_RTT_FRESH_TLS_BOUND_DOMAIN,
        HashAlg::Sha512,
        signature,
    )
    .map_err(|e| OxError::Crypto(format!("SSHSIG construction failed: {e}")))?
    .encode_vec()
    .map_err(|e| OxError::Crypto(format!("SSHSIG encoding failed: {e}")))
}

/// Sign a TLS-exporter-bound v1 0-RTT `FreshConnect` transcript using `privkey`.
#[allow(clippy::too_many_arguments)]
pub fn sign_zero_rtt_fresh_bound(
    privkey: &PrivateKey,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    timestamp_ms: u64,
    client_nonce: &[u8; 16],
    server_x25519_pub: &[u8; 32],
    username: &str,
    tls_auth_secret: &[u8; 32],
) -> Result<Vec<u8>> {
    let transcript = build_zero_rtt_fresh_transcript_bound(
        handshake_id,
        attempt_idx,
        timestamp_ms,
        client_nonce,
        server_x25519_pub,
        username,
        tls_auth_secret,
    )?;
    sign_domain_message(privkey, ZERO_RTT_FRESH_TLS_BOUND_DOMAIN, &transcript)
}

/// Sign a TLS-exporter-bound v1 0-RTT `FreshConnect` transcript using an external signer closure
/// (such as `ssh-agent` / 1Password / FIDO2) that signs raw `SSHSIG` enveloped data.
#[allow(clippy::too_many_arguments)]
pub fn sign_zero_rtt_fresh_with_signer_bound<F>(
    pubkey: &PublicKey,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    timestamp_ms: u64,
    client_nonce: &[u8; 16],
    server_x25519_pub: &[u8; 32],
    username: &str,
    tls_auth_secret: &[u8; 32],
    sign_data: F,
) -> Result<Vec<u8>>
where
    F: FnOnce(&[u8]) -> Result<Signature>,
{
    validate_public_key(pubkey)?;
    let signed_data = zero_rtt_fresh_agent_sign_data_bound(
        handshake_id,
        attempt_idx,
        timestamp_ms,
        client_nonce,
        server_x25519_pub,
        username,
        tls_auth_secret,
    )?;
    let sig = sign_data(&signed_data)?;
    build_zero_rtt_fresh_bound_sshsig(pubkey, sig)
}

/// Verify a TLS-exporter-bound v1 0-RTT `FreshConnect` signature against `pubkey`.
#[allow(clippy::too_many_arguments)]
pub fn verify_zero_rtt_fresh_bound(
    pubkey: &PublicKey,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    timestamp_ms: u64,
    client_nonce: &[u8; 16],
    server_x25519_pub: &[u8; 32],
    username: &str,
    tls_auth_secret: &[u8; 32],
    sig: &[u8],
) -> Result<()> {
    let transcript = build_zero_rtt_fresh_transcript_bound(
        handshake_id,
        attempt_idx,
        timestamp_ms,
        client_nonce,
        server_x25519_pub,
        username,
        tls_auth_secret,
    )?;
    verify_domain_message(pubkey, ZERO_RTT_FRESH_TLS_BOUND_DOMAIN, &transcript, sig)
}

/// Return a validly framed `SSHSIG` blob matching [`dummy_ed25519_public_key`] and
/// [`ZERO_RTT_FRESH_TLS_BOUND_DOMAIN`] with a deliberately invalid 64-byte Ed25519 signature so
/// [`verify_zero_rtt_fresh_bound`] executes full Ed25519 verification before failing.
pub fn dummy_zero_rtt_fresh_bound_signature() -> Vec<u8> {
    let pk = dummy_ed25519_public_key();
    let sig = Signature::new(Algorithm::Ed25519, vec![0x5Bu8; 64])
        .expect("64-byte Ed25519 dummy signature is structurally valid");
    SshSig::new(
        pk.key_data().clone(),
        ZERO_RTT_FRESH_TLS_BOUND_DOMAIN,
        HashAlg::Sha512,
        sig,
    )
    .expect("dummy bound 0-RTT fresh SSHSIG construction")
    .encode_vec()
    .expect("dummy bound 0-RTT fresh SSHSIG encoding")
}
