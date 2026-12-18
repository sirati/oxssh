use super::*;

/// Parse unverified claims from a JWT string (bounded by `MAX_WIRE_STRING_BYTES`).
///
/// Useful on the server side solely to determine which user's `authorized_keys` to load
/// before cryptographic signature verification. NEVER trust returned claims before verifying!
pub fn peek_ssh3_jwt_claims(token: &str) -> Result<Ssh3JwtClaims> {
    if token.len() > MAX_WIRE_STRING_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: token.len(),
            max: MAX_WIRE_STRING_BYTES,
        });
    }
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(OxError::AuthFailed(
            "malformed SSH3 JWT: expected 3 dot-separated segments".into(),
        ));
    }
    let claims_bytes = BASE64URL_NO_PAD
        .decode(parts[1])
        .map_err(|_| OxError::AuthFailed("invalid base64url in SSH3 JWT claims".into()))?;
    serde_json::from_slice(&claims_bytes)
        .map_err(|e| OxError::AuthFailed(format!("invalid SSH3 JWT claims JSON: {e}")))
}

/// Verify a conversation-bound SSH3 JWT against `public_key` and `expected_conversation_id`
/// at the current system time.
pub fn verify_ssh3_jwt(
    token: &str,
    public_key: &PublicKey,
    expected_conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    expected_username: Option<&str>,
) -> Result<Ssh3JwtClaims> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    verify_ssh3_jwt_at(
        token,
        public_key,
        expected_conversation_id,
        expected_username,
        now_unix,
        DEFAULT_JWT_CLOCK_SKEW_SECS,
        DEFAULT_JWT_MAX_LIFETIME_SECS,
    )
}

/// Verify a conversation-bound SSH3 JWT against `public_key` and `expected_conversation_id`
/// at an explicit Unix timestamp `now_unix`.
#[allow(clippy::too_many_arguments)]
pub fn verify_ssh3_jwt_at(
    token: &str,
    public_key: &PublicKey,
    expected_conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    expected_username: Option<&str>,
    now_unix: u64,
    clock_skew_secs: u64,
    max_lifetime_secs: u64,
) -> Result<Ssh3JwtClaims> {
    if token.len() > MAX_WIRE_STRING_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: token.len(),
            max: MAX_WIRE_STRING_BYTES,
        });
    }
    validate_public_key(public_key)?;

    let mut parts = token.split('.');
    let Some(header_b64) = parts.next() else {
        return Err(OxError::AuthFailed("empty SSH3 JWT".into()));
    };
    let Some(claims_b64) = parts.next() else {
        return Err(OxError::AuthFailed("truncated SSH3 JWT".into()));
    };
    let Some(sig_b64) = parts.next() else {
        return Err(OxError::AuthFailed("missing signature in SSH3 JWT".into()));
    };
    if parts.next().is_some() {
        return Err(OxError::AuthFailed(
            "malformed SSH3 JWT: extra segments".into(),
        ));
    }

    let header_bytes = BASE64URL_NO_PAD
        .decode(header_b64)
        .map_err(|_| OxError::AuthFailed("invalid base64url in SSH3 JWT header".into()))?;
    let header: Ssh3JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| OxError::AuthFailed(format!("invalid SSH3 JWT header JSON: {e}")))?;

    if let Some(ref typ) = header.typ
        && !typ.eq_ignore_ascii_case("JWT")
    {
        return Err(OxError::AuthFailed(format!(
            "unexpected SSH3 JWT typ: {typ:?}"
        )));
    }
    let alg = Ssh3JwtAlgorithm::parse(&header.alg)?;

    let sig_bytes = BASE64URL_NO_PAD
        .decode(sig_b64)
        .map_err(|_| OxError::AuthFailed("invalid base64url in SSH3 JWT signature".into()))?;

    let signing_input = format!("{header_b64}.{claims_b64}");
    verify_jws_bytes(public_key, alg, signing_input.as_bytes(), &sig_bytes)?;

    let claims_bytes = BASE64URL_NO_PAD
        .decode(claims_b64)
        .map_err(|_| OxError::AuthFailed("invalid base64url in SSH3 JWT claims".into()))?;
    let claims: Ssh3JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|e| OxError::AuthFailed(format!("invalid SSH3 JWT claims JSON: {e}")))?;

    // Verify conversation binding (EXPORTER-SSH3) in constant time.
    let decoded_client_id = decode_conversation_id_claim(&claims.client_id)?;
    if !ct_eq(&decoded_client_id, expected_conversation_id) {
        return Err(OxError::AuthFailed(
            "SSH3 JWT client_id does not match TLS exporter conversation ID".into(),
        ));
    }

    // Verify temporal validity and bounded token lifetime.
    if claims.exp <= claims.iat {
        return Err(OxError::AuthFailed("SSH3 JWT exp must follow iat".into()));
    }
    if claims.exp - claims.iat > max_lifetime_secs {
        return Err(OxError::AuthFailed(format!(
            "SSH3 JWT lifetime {}s exceeds maximum {}s",
            claims.exp - claims.iat,
            max_lifetime_secs
        )));
    }
    if now_unix.saturating_sub(clock_skew_secs) >= claims.exp {
        return Err(OxError::AuthFailed("SSH3 JWT has expired".into()));
    }
    if claims.iat > now_unix.saturating_add(clock_skew_secs) {
        return Err(OxError::AuthFailed(
            "SSH3 JWT iat is too far in the future".into(),
        ));
    }

    let user = claims.effective_username();
    if user.is_empty() {
        return Err(OxError::AuthFailed("SSH3 JWT has empty username".into()));
    }
    if let Some(expected) = expected_username
        && user != expected
    {
        return Err(OxError::AuthFailed(format!(
            "SSH3 JWT username mismatch: expected {expected:?}, got {user:?}"
        )));
    }

    Ok(claims)
}

/// Execute a dummy Ed25519 signature verification via `aws-lc-rs` so rejected/empty-key SSH3 JWT
/// paths perform matching cryptographic work.
pub(crate) fn run_dummy_ed25519_jws_verify(token: &str) {
    let dummy_pk = dummy_ed25519_public_key();
    if let Some(ed) = dummy_pk.key_data().ed25519() {
        let input = if token.is_empty() {
            b"oxssh-ssh3-dummy.payload".as_slice()
        } else {
            token.as_bytes()
        };
        let dummy_sig = [0xA5u8; 64];
        let _ = std::hint::black_box(
            UnparsedPublicKey::new(&ED25519, ed.as_ref()).verify(input, &dummy_sig),
        );
    }
}

/// Verify a conversation-bound SSH3 JWT against an [`AuthorizedKeysVerifier`], enforcing
/// key algorithm policy, revocation (`RevokedKeys` / KRL), `from=`, and `expiry-time=`.
pub fn verify_ssh3_jwt_against_authorized_keys(
    token: &str,
    expected_conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    peer_ip: IpAddr,
    verifier: &AuthorizedKeysVerifier,
    now_unix: u64,
    clock_skew_secs: u64,
    max_lifetime_secs: u64,
) -> Result<VerifiedSsh3Jwt> {
    let mut matched: Option<VerifiedSsh3Jwt> = None;
    let mut last_err: Option<OxError> = None;
    let mut verified_count = 0usize;

    for entry in verifier.entries() {
        if entry.options.cert_authority {
            continue;
        }
        if matched.is_some() && verified_count >= MAX_SSH3_JWT_CT_KEY_SCAN {
            break;
        }
        verified_count += 1;
        match verify_ssh3_jwt_at(
            token,
            &entry.public_key,
            expected_conversation_id,
            None,
            now_unix,
            clock_skew_secs,
            max_lifetime_secs,
        ) {
            Ok(claims) => {
                let username = claims.effective_username().to_owned();
                match verifier.authorize_at(&username, &entry.public_key, peer_ip, now_unix) {
                    Ok(permissions) => {
                        if matched.is_none() {
                            matched = Some(VerifiedSsh3Jwt {
                                username,
                                public_key: entry.public_key.clone(),
                                permissions,
                                claims,
                            });
                        }
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            Err(e) => {
                // Keep trying remaining authorized keys on signature/algorithm mismatch.
                last_err = Some(e);
            }
        }
    }

    if verified_count == 0 {
        run_dummy_ed25519_jws_verify(token);
    }

    if let Some(verified) = matched {
        return Ok(verified);
    }

    Err(last_err.unwrap_or_else(|| {
        OxError::AuthFailed("no authorized key matched SSH3 JWT signature".into())
    }))
}

pub(super) fn decode_conversation_id_claim(encoded: &str) -> Result<Vec<u8>> {
    BASE64_STANDARD
        .decode(encoded)
        .or_else(|_| BASE64_STANDARD_NO_PAD.decode(encoded))
        .or_else(|_| BASE64URL_NO_PAD.decode(encoded))
        .map_err(|_| OxError::AuthFailed("invalid base64 in SSH3 JWT client_id claim".into()))
}

pub(super) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    ct_eq_sha256(a, b)
}

pub(super) fn jwt_algorithm_for_private_key(private_key: &PrivateKey) -> Result<Ssh3JwtAlgorithm> {
    match private_key.key_data() {
        KeypairData::Ed25519(_) => Ok(Ssh3JwtAlgorithm::EdDsa),
        KeypairData::Rsa(_) => Ok(Ssh3JwtAlgorithm::Rs256),
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 { .. }) => Ok(Ssh3JwtAlgorithm::Es256),
        KeypairData::Ecdsa(EcdsaKeypair::NistP384 { .. }) => Ok(Ssh3JwtAlgorithm::Es384),
        KeypairData::Ecdsa(EcdsaKeypair::NistP521 { .. }) => Ok(Ssh3JwtAlgorithm::Es512),
        _ => Err(OxError::Crypto(format!(
            "SSH private key algorithm {} is not supported for SSH3 JWT signing",
            private_key.algorithm()
        ))),
    }
}

pub(super) fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nz = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    &bytes[first_nz..]
}
