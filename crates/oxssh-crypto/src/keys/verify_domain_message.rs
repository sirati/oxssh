use super::*;

/// Verify a TLS-exporter authentication binding signature against `pubkey`.
pub fn verify_tls_binding(
    pubkey: &PublicKey,
    exporter_secret: &[u8; 32],
    host_key_fp: &str,
    username: &str,
    sig: &[u8],
) -> Result<()> {
    let transcript = build_tls_binding_transcript(exporter_secret, host_key_fp, username)?;
    verify_domain_message(pubkey, AUTH_BINDING_DOMAIN, &transcript, sig)
}

/// Build the canonical transcript for 0-RTT `FreshConnect` client authentication.
pub fn build_zero_rtt_fresh_transcript(
    handshake_id: HandshakeId,
    attempt_idx: u8,
    timestamp_ms: u64,
    client_nonce: &[u8; 16],
    server_x25519_pub: &[u8; 32],
    username: &str,
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(ZERO_RTT_FRESH_DOMAIN.len() + 80 + username.len());
    push_len_prefixed(&mut buf, ZERO_RTT_FRESH_DOMAIN.as_bytes())?;
    buf.extend_from_slice(&handshake_id.0);
    buf.push(attempt_idx);
    buf.extend_from_slice(&timestamp_ms.to_be_bytes());
    buf.extend_from_slice(client_nonce);
    buf.extend_from_slice(server_x25519_pub);
    push_len_prefixed(&mut buf, username.as_bytes())?;
    Ok(buf)
}

/// Sign a 0-RTT `FreshConnect` transcript using `privkey`.
pub fn sign_zero_rtt_fresh(
    privkey: &PrivateKey,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    timestamp_ms: u64,
    client_nonce: &[u8; 16],
    server_x25519_pub: &[u8; 32],
    username: &str,
) -> Result<Vec<u8>> {
    let transcript = build_zero_rtt_fresh_transcript(
        handshake_id,
        attempt_idx,
        timestamp_ms,
        client_nonce,
        server_x25519_pub,
        username,
    )?;
    sign_domain_message(privkey, ZERO_RTT_FRESH_DOMAIN, &transcript)
}

/// Verify a 0-RTT `FreshConnect` signature against `pubkey`.
#[allow(clippy::too_many_arguments)]
pub fn verify_zero_rtt_fresh(
    pubkey: &PublicKey,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    timestamp_ms: u64,
    client_nonce: &[u8; 16],
    server_x25519_pub: &[u8; 32],
    username: &str,
    sig: &[u8],
) -> Result<()> {
    let transcript = build_zero_rtt_fresh_transcript(
        handshake_id,
        attempt_idx,
        timestamp_ms,
        client_nonce,
        server_x25519_pub,
        username,
    )?;
    verify_domain_message(pubkey, ZERO_RTT_FRESH_DOMAIN, &transcript, sig)
}

/// Sign an arbitrary message under `domain` using OpenSSH `SSHSIG` framing,
/// supporting Ed25519, RSA >= 2048, ML-DSA, and ECDSA (P-256/P-384/P-521 via aws-lc-rs).
pub(crate) fn sign_domain_message(
    privkey: &PrivateKey,
    domain: &str,
    msg: &[u8],
) -> Result<Vec<u8>> {
    validate_private_key(privkey)?;

    let sshsig = match privkey.key_data() {
        KeypairData::Ecdsa(ecdsa_kp) => {
            let signed_data = SshSig::signed_data(domain, HashAlg::Sha512, msg)
                .map_err(|e| OxError::Crypto(format!("SSHSIG envelope failed: {e}")))?;
            let sig = sign_ecdsa_aws_lc(ecdsa_kp, &signed_data)?;
            SshSig::new(
                privkey.public_key().key_data().clone(),
                domain,
                HashAlg::Sha512,
                sig,
            )
            .map_err(|e| OxError::Crypto(format!("SSHSIG build failed: {e}")))?
        }
        _ => privkey
            .sign(domain, HashAlg::Sha512, msg)
            .map_err(|e| OxError::Crypto(format!("SSH signature generation failed: {e}")))?,
    };

    sshsig
        .encode_vec()
        .map_err(|e| OxError::Crypto(format!("failed to encode SSHSIG: {e}")))
}

/// Verify an `SSHSIG`-encoded domain-separated signature against `pubkey`
/// (extracting the subject key if `pubkey` wraps a `Certificate`).
pub(crate) fn verify_domain_message(
    pubkey: &PublicKey,
    domain: &str,
    msg: &[u8],
    sig: &[u8],
) -> Result<()> {
    validate_public_key(pubkey)?;

    let mut decoder = Decoder::new(sig)
        .map_err(|e| OxError::AuthFailed(format!("malformed signature blob: {e}")))?;
    let sshsig = SshSig::decode(&mut decoder)
        .map_err(|e| OxError::AuthFailed(format!("failed to decode SSHSIG: {e}")))?;
    let sshsig = decoder
        .finish(sshsig)
        .map_err(|e| OxError::AuthFailed(format!("trailing bytes in signature blob: {e}")))?;

    // Reject weak signature algorithms (DSA, SHA-1 RSA).
    match sshsig.algorithm() {
        Algorithm::Dsa => {
            return Err(OxError::AuthFailed("DSA signatures are rejected".into()));
        }
        Algorithm::Rsa { hash: None } => {
            return Err(OxError::AuthFailed(
                "legacy SHA-1 RSA signatures (ssh-rsa) are rejected".into(),
            ));
        }
        _ => {}
    }

    let subject_key_data = match pubkey.key_data().certificate() {
        Some(cert) => cert.public_key(),
        None => pubkey.key_data(),
    };

    if subject_key_data != sshsig.public_key() {
        return Err(OxError::AuthFailed(
            "signature public key does not match expected key".into(),
        ));
    }
    if sshsig.namespace() != domain {
        return Err(OxError::AuthFailed(format!(
            "signature domain mismatch: expected {domain}, got {}",
            sshsig.namespace()
        )));
    }

    match subject_key_data {
        KeyData::Ecdsa(ecdsa_pub) => {
            let signed_data = SshSig::signed_data(domain, sshsig.hash_alg(), msg)
                .map_err(|e| OxError::AuthFailed(format!("SSHSIG envelope failed: {e}")))?;
            verify_ecdsa_aws_lc(ecdsa_pub, &signed_data, sshsig.signature())
        }
        _ => {
            let subject_pk = PublicKey::from(subject_key_data.clone());
            subject_pk
                .verify(domain, msg, &sshsig)
                .map_err(|_| OxError::AuthFailed("SSH signature verification failed".into()))
        }
    }
}

/// Verify an OpenSSH certificate's CA signature and validity window at `now_unix`,
/// supporting ECDSA CAs via `aws-lc-rs` even when `ssh-key`'s optional RustCrypto curve
/// crates are not enabled.
pub(crate) fn verify_certificate_signature_and_validity(
    cert: &Certificate,
    now_unix: u64,
    trusted_ca_fps: &[ssh_key::Fingerprint],
) -> Result<()> {
    validate_certificate_keys(cert)?;

    let ca_fp = cert.signature_key().fingerprint(HashAlg::Sha256);
    if !trusted_ca_fps.iter().any(|fp| fp == &ca_fp) {
        return Err(OxError::AuthFailed(
            "certificate signing CA is not trusted".into(),
        ));
    }

    if !(cert.valid_after() <= now_unix && now_unix < cert.valid_before()) {
        return Err(OxError::AuthFailed(format!(
            "certificate is outside validity window ({}..{}, now={now_unix})",
            cert.valid_after(),
            cert.valid_before()
        )));
    }

    // Reject weak CA signature algorithms (DSA or legacy SHA-1 RSA).
    match cert.signature().algorithm() {
        Algorithm::Dsa => {
            return Err(OxError::AuthFailed("DSA CA signatures are rejected".into()));
        }
        Algorithm::Rsa { hash: None } => {
            return Err(OxError::AuthFailed(
                "legacy SHA-1 RSA CA signatures are rejected".into(),
            ));
        }
        _ => {}
    }

    match cert.signature_key() {
        KeyData::Ecdsa(ecdsa_ca) => {
            let full_bytes = cert
                .to_bytes()
                .map_err(|e| OxError::Crypto(format!("failed to serialize certificate: {e}")))?;
            let sig_prefixed_len = cert
                .signature()
                .encoded_len_prefixed()
                .map_err(|e| OxError::Crypto(format!("failed to size certificate sig: {e}")))?;
            if sig_prefixed_len > full_bytes.len() {
                return Err(OxError::AuthFailed(
                    "malformed certificate signature".into(),
                ));
            }
            let tbs = &full_bytes[..full_bytes.len() - sig_prefixed_len];
            verify_ecdsa_aws_lc(ecdsa_ca, tbs, cert.signature())
        }
        _ => cert.validate_at(now_unix, trusted_ca_fps).map_err(|_| {
            OxError::AuthFailed("certificate CA signature verification failed".into())
        }),
    }
}

// ============================================================================
// aws-lc-rs ECDSA signing & verification (P-256 / P-384 / P-521)
// ============================================================================

pub(super) fn ecdsa_field_size(curve: EcdsaCurve) -> usize {
    match curve {
        EcdsaCurve::NistP256 => 32,
        EcdsaCurve::NistP384 => 48,
        EcdsaCurve::NistP521 => 66,
    }
}
