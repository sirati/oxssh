use super::*;

/// Domain separation label for TLS-exporter-bound 0-RTT challenge proofs (`ChallengeScope::GeneralLogin`).
pub const ZERO_RTT_PROOF_TLS_BOUND_DOMAIN: &str = "oxssh-0rtt-sig-v3-tls-bound";

/// Build the deterministic domain-separated signing transcript for a TLS-exporter-bound live SSH
/// proof inside a `ChallengeScope::GeneralLogin` 0-RTT envelope:
/// `"oxssh-0rtt-sig-v3-tls-bound\0" || tls_auth_secret || challenge_id || handshake_id || len(fp) || fp || len(username) || username || blake3(encode_payload(intent))`.
///
/// Binding `tls_auth_secret` (exported from the live 1-RTT anonymous PQ-QUIC TLS 1.3 handshake)
/// makes pre-signing challenges at an earlier time while `ssh-agent` is unlocked cryptographically
/// impossible because `tls_auth_secret` depends on the server's fresh ephemeral TLS handshake.
pub fn zero_rtt_challenge_sign_transcript_bound(
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    tls_auth_secret: &[u8; 32],
) -> Result<Vec<u8>> {
    let encoded_intent = encode_payload(intent)?;
    let intent_hash = blake3::hash(&encoded_intent);
    let fp_len = u32::try_from(server_host_key_fp.len())
        .map_err(|_| OxError::Crypto("host key fingerprint too long".into()))?;
    let user_len = u32::try_from(username.len())
        .map_err(|_| OxError::Crypto("username too long".into()))?;
    let mut out = Vec::with_capacity(
        28 + 32 + 16 + 16 + 4 + server_host_key_fp.len() + 4 + username.len() + 32,
    );
    out.extend_from_slice(b"oxssh-0rtt-sig-v3-tls-bound\0");
    out.extend_from_slice(tls_auth_secret);
    out.extend_from_slice(challenge_id);
    out.extend_from_slice(&handshake_id.0);
    out.extend_from_slice(&fp_len.to_be_bytes());
    out.extend_from_slice(server_host_key_fp.as_bytes());
    out.extend_from_slice(&user_len.to_be_bytes());
    out.extend_from_slice(username.as_bytes());
    out.extend_from_slice(intent_hash.as_bytes());
    Ok(out)
}

/// Build the exact `SSHSIG` enveloped byte buffer to sign via an external signer (`ssh-agent`,
/// 1Password, or FIDO2 hardware key) for a TLS-exporter-bound `ChallengeScope::GeneralLogin`
/// 0-RTT proof.
pub fn zero_rtt_challenge_agent_sign_data_bound(
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    tls_auth_secret: &[u8; 32],
) -> Result<Vec<u8>> {
    let transcript = zero_rtt_challenge_sign_transcript_bound(
        challenge_id,
        handshake_id,
        server_host_key_fp,
        username,
        intent,
        tls_auth_secret,
    )?;
    SshSig::signed_data(ZERO_RTT_PROOF_TLS_BOUND_DOMAIN, HashAlg::Sha512, &transcript).map_err(
        |e| OxError::Crypto(format!("failed to construct bound 0-RTT SSHSIG data: {e}")),
    )
}

/// Sign the TLS-exporter-bound 0-RTT challenge proof using an unlocked local OpenSSH
/// [`PrivateKey`], returning compact raw signature bytes.
pub fn sign_zero_rtt_challenge_proof_bound(
    privkey: &PrivateKey,
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    tls_auth_secret: &[u8; 32],
) -> Result<Vec<u8>> {
    let transcript = zero_rtt_challenge_sign_transcript_bound(
        challenge_id,
        handshake_id,
        server_host_key_fp,
        username,
        intent,
        tls_auth_secret,
    )?;
    sign_challenge_proof_with_domain(privkey, ZERO_RTT_PROOF_TLS_BOUND_DOMAIN, &transcript)
}

/// Cryptographically verify the compact TLS-exporter-bound `ssh_signature` bytes inside a v2
/// `GeneralLogin` 0-RTT body against `pubkey` and the live connection's `tls_auth_secret`.
#[allow(clippy::too_many_arguments)]
pub fn verify_zero_rtt_challenge_proof_bound(
    pubkey: &PublicKey,
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    tls_auth_secret: &[u8; 32],
    sig_bytes: &[u8],
) -> Result<()> {
    verified_challenge_algorithm_bound(
        pubkey,
        challenge_id,
        handshake_id,
        server_host_key_fp,
        username,
        intent,
        tls_auth_secret,
        sig_bytes,
    )
    .map(|_| ())
}

/// Verify the compact TLS-exporter-bound proof and return the exact matched signature algorithm.
#[allow(clippy::too_many_arguments)]
pub fn verified_challenge_algorithm_bound(
    pubkey: &PublicKey,
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    tls_auth_secret: &[u8; 32],
    sig_bytes: &[u8],
) -> Result<Algorithm> {
    let transcript = zero_rtt_challenge_sign_transcript_bound(
        challenge_id,
        handshake_id,
        server_host_key_fp,
        username,
        intent,
        tls_auth_secret,
    )?;
    verify_challenge_proof_with_domain(
        pubkey,
        ZERO_RTT_PROOF_TLS_BOUND_DOMAIN,
        &transcript,
        sig_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn verify_general_login_proof(
    pubkey: &PublicKey,
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    tls_auth_secret: Option<[u8; 32]>,
    sig_bytes: &[u8],
) -> bool {
    match tls_auth_secret {
        Some(secret) => verify_zero_rtt_challenge_proof_bound(
            pubkey,
            challenge_id,
            handshake_id,
            server_host_key_fp,
            username,
            intent,
            &secret,
            sig_bytes,
        )
        .is_ok(),
        None => verify_zero_rtt_challenge_proof(
            pubkey,
            challenge_id,
            handshake_id,
            server_host_key_fp,
            username,
            intent,
            sig_bytes,
        )
        .is_ok(),
    }
}

/// Sign with `privkey` over the TLS-exporter-bound v3 transcript and seal a forward-secret
/// [`ForwardSecretZeroRttEnvelope`] for one live connection.
#[allow(clippy::too_many_arguments)]
pub fn seal_forward_secret_zero_rtt_bound(
    challenge: &IssuedChallenge,
    server_host_x25519_pub: &[u8; 32],
    host_key_fingerprint: &str,
    client_device_binding: &[u8; 32],
    handshake_id: HandshakeId,
    attempt_idx: u8,
    username: &str,
    intent: ZeroRttIntent,
    tls_auth_secret: &[u8; 32],
    privkey: &PrivateKey,
) -> Result<Vec<u8>> {
    let sig = sign_zero_rtt_challenge_proof_bound(
        privkey,
        &challenge.challenge_id,
        &handshake_id,
        host_key_fingerprint,
        username,
        &intent,
        tls_auth_secret,
    )?;
    seal_forward_secret_zero_rtt(
        challenge,
        server_host_x25519_pub,
        client_device_binding,
        handshake_id,
        attempt_idx,
        username,
        sig,
        intent,
    )
}

/// Sign with a custom signer closure over the TLS-exporter-bound v3 transcript and seal a
/// forward-secret [`ForwardSecretZeroRttEnvelope`] for one live connection.
#[allow(clippy::too_many_arguments)]
pub fn seal_forward_secret_zero_rtt_with_signer_bound<F>(
    challenge: &IssuedChallenge,
    server_host_x25519_pub: &[u8; 32],
    host_key_fingerprint: &str,
    client_device_binding: &[u8; 32],
    handshake_id: HandshakeId,
    attempt_idx: u8,
    username: &str,
    intent: ZeroRttIntent,
    tls_auth_secret: &[u8; 32],
    sign_proof: F,
) -> Result<Vec<u8>>
where
    F: FnOnce(&[u8; 16], &HandshakeId, &str, &str, &ZeroRttIntent, &[u8; 32]) -> Result<Vec<u8>>,
{
    let sig = sign_proof(
        &challenge.challenge_id,
        &handshake_id,
        host_key_fingerprint,
        username,
        &intent,
        tls_auth_secret,
    )?;
    seal_forward_secret_zero_rtt(
        challenge,
        server_host_x25519_pub,
        client_device_binding,
        handshake_id,
        attempt_idx,
        username,
        sig,
        intent,
    )
}

/// Strict session-scoped intent & keyed-BLAKE3 proof check for `ChallengeScope::SessionReconnect`.
pub(super) fn verify_session_reconnect_intent(
    challenge_id: &[u8; 16],
    body: &ForwardSecretZeroRttBody,
    host_key_fingerprint: &str,
    expected_username: &str,
    expected_sid: SessionId,
    resume_secret_digest: &[u8],
) -> (bool, bool) {
    match &body.intent {
        ZeroRttIntent::ResumeSession {
            session_id: intent_sid,
            resume_secret,
            ..
        } => {
            let sid_ok = verify_slices_are_equal(&intent_sid.0, &expected_sid.0).is_ok();
            let presented_digest = blake3::hash(&resume_secret.0);
            let secret_ok =
                verify_slices_are_equal(presented_digest.as_bytes(), resume_secret_digest).is_ok();
            let expected_session_proof = compute_session_reconnect_proof(
                resume_secret,
                challenge_id,
                &body.handshake_id,
                host_key_fingerprint,
                expected_username,
                &body.intent,
            );
            let proof_match = expected_session_proof
                .as_ref()
                .is_ok_and(|p| verify_slices_are_equal(&body.ssh_signature, p).is_ok());
            (sid_ok, secret_ok & proof_match)
        }
        ZeroRttIntent::FreshConnect { .. } => (false, false),
    }
}
