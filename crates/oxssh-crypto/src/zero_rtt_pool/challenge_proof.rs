use super::*;

/// Sign the 0-RTT challenge proof using an unlocked local OpenSSH [`PrivateKey`], returning
/// compact raw signature bytes (64 B for Ed25519, ~72 B for ECDSA P-256, 256 B for RSA-2048,
/// 512 B for RSA-4096).
pub fn sign_zero_rtt_challenge_proof(
    privkey: &PrivateKey,
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
) -> Result<Vec<u8>> {
    let transcript = zero_rtt_challenge_sign_transcript(
        challenge_id,
        handshake_id,
        server_host_key_fp,
        username,
        intent,
    )?;
    sign_challenge_proof_with_domain(privkey, ZERO_RTT_PROOF_DOMAIN, &transcript)
}

pub(super) fn sign_challenge_proof_with_domain(
    privkey: &PrivateKey,
    domain: &str,
    transcript: &[u8],
) -> Result<Vec<u8>> {
    validate_private_key(privkey)?;
    match privkey.key_data() {
        KeypairData::Ecdsa(ecdsa_kp) => {
            let signed_data = SshSig::signed_data(domain, HashAlg::Sha512, transcript)
                .map_err(|e| OxError::Crypto(format!("SSHSIG envelope failed: {e}")))?;
            let sig = sign_ecdsa_aws_lc(ecdsa_kp, &signed_data)?;
            Ok(sig.as_bytes().to_vec())
        }
        _ => {
            let sshsig = privkey
                .sign(domain, HashAlg::Sha512, transcript)
                .map_err(|e| OxError::Crypto(format!("0-RTT SSH proof signing failed: {e}")))?;
            Ok(sshsig.signature().as_bytes().to_vec())
        }
    }
}

/// Cryptographically verify the compact `ssh_signature` bytes inside a 0-RTT body against the
/// challenge's bound OpenSSH public key (`pubkey`).
///
/// Supports Ed25519, ECDSA P-256/P-384/P-521, RSA >= 2048 (SHA-512 or SHA-256), FIDO2/SK keys,
/// ML-DSA composite keys, and OpenSSH user certificates. Rejects empty signatures, DSA, RSA < 2048,
/// and legacy SHA-1 RSA signatures.
pub fn verify_zero_rtt_challenge_proof(
    pubkey: &PublicKey,
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    sig_bytes: &[u8],
) -> Result<()> {
    verified_challenge_algorithm(
        pubkey,
        challenge_id,
        handshake_id,
        server_host_key_fp,
        username,
        intent,
        sig_bytes,
    )
    .map(|_| ())
}

/// Verify the compact proof and return the signature algorithm that actually
/// matched. RSA public keys do not identify their signature hash.
pub fn verified_challenge_algorithm(
    pubkey: &PublicKey,
    challenge_id: &[u8; 16],
    handshake_id: &HandshakeId,
    server_host_key_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    sig_bytes: &[u8],
) -> Result<Algorithm> {
    let transcript = zero_rtt_challenge_sign_transcript(
        challenge_id,
        handshake_id,
        server_host_key_fp,
        username,
        intent,
    )?;
    verify_challenge_proof_with_domain(pubkey, ZERO_RTT_PROOF_DOMAIN, &transcript, sig_bytes)
}

pub(super) fn verify_challenge_proof_with_domain(
    pubkey: &PublicKey,
    domain: &str,
    transcript: &[u8],
    sig_bytes: &[u8],
) -> Result<Algorithm> {
    validate_public_key(pubkey)?;
    if sig_bytes.is_empty() {
        return Err(OxError::AuthFailed(
            "missing mandatory live SSH signature in 0-RTT payload".into(),
        ));
    }

    let subject_key_data = match pubkey.key_data().certificate() {
        Some(cert) => cert.public_key(),
        None => pubkey.key_data(),
    };

    match subject_key_data {
        KeyData::Ecdsa(ecdsa_pub) => {
            let signed_data = SshSig::signed_data(domain, HashAlg::Sha512, transcript)
                .map_err(|e| OxError::AuthFailed(format!("SSHSIG envelope failed: {e}")))?;
            let sig = Signature::new(ecdsa_pub.algorithm(), sig_bytes.to_vec())
                .map_err(|_| OxError::AuthFailed("malformed ECDSA 0-RTT signature".into()))?;
            verify_ecdsa_aws_lc(ecdsa_pub, &signed_data, &sig)?;
            Ok(ecdsa_pub.algorithm())
        }
        KeyData::Rsa(_) => {
            // Try rsa-sha2-512 first (default), then rsa-sha2-256 (for agents preferring SHA-256).
            // Never accept legacy SHA-1 (`hash: None`).
            let subject_pk = PublicKey::from(subject_key_data.clone());
            for rsa_hash in [HashAlg::Sha512, HashAlg::Sha256] {
                if let Ok(sig) = Signature::new(
                    Algorithm::Rsa {
                        hash: Some(rsa_hash),
                    },
                    sig_bytes.to_vec(),
                ) && let Ok(sshsig) =
                    SshSig::new(subject_key_data.clone(), domain, HashAlg::Sha512, sig)
                    && subject_pk.verify(domain, transcript, &sshsig).is_ok()
                {
                    return Ok(Algorithm::Rsa {
                        hash: Some(rsa_hash),
                    });
                }
            }
            Err(OxError::AuthFailed(
                "RSA 0-RTT SSH signature verification failed".into(),
            ))
        }
        _ => {
            let alg = subject_key_data.algorithm();
            if matches!(alg, Algorithm::Dsa) {
                return Err(OxError::AuthFailed("DSA keys rejected".into()));
            }
            let sig = Signature::new(alg, sig_bytes.to_vec())
                .map_err(|_| OxError::AuthFailed("malformed 0-RTT SSH signature".into()))?;
            let sshsig = SshSig::new(subject_key_data.clone(), domain, HashAlg::Sha512, sig)
                .map_err(|_| OxError::AuthFailed("invalid 0-RTT SSHSIG reconstruction".into()))?;
            let subject_pk = PublicKey::from(subject_key_data.clone());
            subject_pk.verify(domain, transcript, &sshsig).map_err(|_| {
                OxError::AuthFailed("0-RTT SSH signature verification failed".into())
            })?;
            Ok(sshsig.algorithm())
        }
    }
}

// ============================================================================
// 2-Layer Nested Dual-DH Envelope (`ForwardSecretZeroRttEnvelope`)
// ============================================================================

/// Single-use forward-secret challenge issued by the server.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedChallenge {
    pub challenge_id: [u8; 16],
    pub challenge_secret: [u8; 32],
    pub server_eph_x25519_pub: [u8; 32],
}

impl fmt::Debug for IssuedChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedChallenge")
            .field("challenge_id", &hex::encode(self.challenge_id))
            .field("challenge_secret", &"[REDACTED]")
            .field(
                "server_eph_x25519_pub",
                &hex::encode(self.server_eph_x25519_pub),
            )
            .finish()
    }
}

impl Drop for IssuedChallenge {
    fn drop(&mut self) {
        self.challenge_secret.zeroize();
    }
}
