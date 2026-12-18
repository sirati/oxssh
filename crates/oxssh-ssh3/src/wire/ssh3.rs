use super::*;

/// Supported JWS signature algorithms for SSH3 conversation-bound public-key JWTs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ssh3JwtAlgorithm {
    EdDsa,
    Rs256,
    Es256,
    Es384,
    Es512,
}

impl Ssh3JwtAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EdDsa => "EdDSA",
            Self::Rs256 => "RS256",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::Es512 => "ES512",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "EdDSA" => Ok(Self::EdDsa),
            "RS256" => Ok(Self::Rs256),
            "ES256" => Ok(Self::Es256),
            "ES384" => Ok(Self::Es384),
            "ES512" => Ok(Self::Es512),
            other => Err(OxError::AuthFailed(format!(
                "unsupported or forbidden SSH3 JWT algorithm: {other:?}"
            ))),
        }
    }
}

/// JWS Protected Header for SSH3 conversation-bound JWTs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ssh3JwtHeader {
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// Claims payload for an SSH3 conversation-bound JWT (`francoismichel/ssh3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ssh3JwtClaims {
    /// Issuer — SSH username (e.g. `"alice"` or `"ssh3-alice"`).
    pub iss: String,
    /// Subject — `"ssh3"` (or `"ssh3-<username>"`).
    pub sub: String,
    /// Optional audience (e.g. `"ssh3"` or target host).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    /// Issued-at Unix timestamp (seconds).
    pub iat: u64,
    /// Expiration Unix timestamp (seconds).
    pub exp: u64,
    /// Optional unique token identifier (nonce).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
    /// Base64-encoded 32-byte TLS 1.3 exporter conversation ID (`EXPORTER-SSH3`).
    pub client_id: String,
}

impl Ssh3JwtClaims {
    /// OxSSH issues a literal username as issuer and `ssh3` as subject.
    /// Legacy user-bearing subjects must agree with the issuer. Return an
    /// empty name on ambiguity so neither lookup nor verification accepts it.
    pub fn effective_username(&self) -> &str {
        let user = if self.sub == "ssh3" {
            self.iss.as_str()
        } else if let Some(user) = self.sub.strip_prefix("ssh3-")
            && (self.iss == user || self.iss == "ssh3" || self.iss == self.sub)
        {
            user
        } else {
            return "";
        };
        if user.chars().any(char::is_control) {
            ""
        } else {
            user
        }
    }
}

/// Successful verification result when authenticating an SSH3 JWT against `authorized_keys`.
#[derive(Debug, Clone)]
pub struct VerifiedSsh3Jwt {
    pub username: String,
    pub public_key: PublicKey,
    pub permissions: AuthorizedPermissions,
    pub claims: Ssh3JwtClaims,
}

/// Sign a conversation-bound SSH3 JWT (`EdDSA`, `RS256`, `ES256`, `ES384`, `ES512`)
/// using `private_key`, bound to `conversation_id` (`EXPORTER-SSH3`), at the current Unix time.
pub fn sign_ssh3_jwt(
    private_key: &PrivateKey,
    username: &str,
    conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    ttl_secs: u64,
) -> Result<String> {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    sign_ssh3_jwt_at(
        private_key,
        username,
        conversation_id,
        now_unix,
        ttl_secs,
        None,
    )
}

/// Sign a conversation-bound SSH3 JWT at an explicit Unix timestamp `now_unix`.
pub fn sign_ssh3_jwt_at(
    private_key: &PrivateKey,
    username: &str,
    conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    now_unix: u64,
    ttl_secs: u64,
    audience: Option<String>,
) -> Result<String> {
    validate_private_key(private_key)?;
    if username.is_empty() {
        return Err(OxError::AuthFailed("SSH3 username cannot be empty".into()));
    }

    let alg = jwt_algorithm_for_private_key(private_key)?;
    let header = Ssh3JwtHeader {
        alg: alg.as_str().to_owned(),
        typ: Some("JWT".to_owned()),
        kid: None,
    };

    let mut jti_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut jti_bytes);
    let claims = Ssh3JwtClaims {
        iss: username.to_owned(),
        sub: "ssh3".to_owned(),
        aud: audience,
        iat: now_unix,
        exp: now_unix.saturating_add(ttl_secs.max(1)),
        jti: Some(hex::encode(jti_bytes)),
        client_id: BASE64_STANDARD.encode(conversation_id),
    };

    let header_json = serde_json::to_vec(&header)
        .map_err(|e| OxError::Crypto(format!("failed to serialize JWT header: {e}")))?;
    let claims_json = serde_json::to_vec(&claims)
        .map_err(|e| OxError::Crypto(format!("failed to serialize JWT claims: {e}")))?;

    let header_b64 = BASE64URL_NO_PAD.encode(header_json);
    let claims_b64 = BASE64URL_NO_PAD.encode(claims_json);
    let signing_input = format!("{header_b64}.{claims_b64}");

    let signature = sign_jws_bytes(private_key, alg, signing_input.as_bytes())?;
    let sig_b64 = BASE64URL_NO_PAD.encode(signature);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Build the JWS signing input (`base64url(header).base64url(claims)`) and expected
/// SSH signature hash algorithm for an external signer such as `ssh-agent`.
pub fn build_ssh3_jwt_signing_input_for_pubkey(
    public_key: &PublicKey,
    username: &str,
    conversation_id: &[u8; SSH3_CONVERSATION_ID_LEN],
    ttl_secs: u64,
) -> Result<(String, Ssh3JwtAlgorithm, Option<ssh_key::HashAlg>)> {
    validate_public_key(public_key)?;
    if username.is_empty() {
        return Err(OxError::AuthFailed("SSH3 username cannot be empty".into()));
    }
    let (alg, ssh_hash) = match public_key.key_data() {
        KeyData::Ed25519(_) => (Ssh3JwtAlgorithm::EdDsa, None),
        KeyData::Rsa(_) => (Ssh3JwtAlgorithm::Rs256, Some(ssh_key::HashAlg::Sha256)),
        KeyData::Ecdsa(ec) => match ec.curve() {
            ssh_key::EcdsaCurve::NistP256 => (Ssh3JwtAlgorithm::Es256, None),
            ssh_key::EcdsaCurve::NistP384 => (Ssh3JwtAlgorithm::Es384, None),
            ssh_key::EcdsaCurve::NistP521 => (Ssh3JwtAlgorithm::Es512, None),
        },
        other => {
            return Err(OxError::Crypto(format!(
                "unsupported public key type for SSH3 JWT: {}",
                other.algorithm()
            )));
        }
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let header = Ssh3JwtHeader {
        alg: alg.as_str().to_owned(),
        typ: Some("JWT".to_owned()),
        kid: None,
    };
    let mut jti_bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut jti_bytes);
    let claims = Ssh3JwtClaims {
        iss: username.to_owned(),
        sub: "ssh3".to_owned(),
        aud: None,
        iat: now_unix,
        exp: now_unix.saturating_add(ttl_secs.max(1)),
        jti: Some(hex::encode(jti_bytes)),
        client_id: BASE64_STANDARD.encode(conversation_id),
    };
    let header_json = serde_json::to_vec(&header)
        .map_err(|e| OxError::Crypto(format!("failed to serialize JWT header: {e}")))?;
    let claims_json = serde_json::to_vec(&claims)
        .map_err(|e| OxError::Crypto(format!("failed to serialize JWT claims: {e}")))?;
    let signing_input = format!(
        "{}.{}",
        BASE64URL_NO_PAD.encode(header_json),
        BASE64URL_NO_PAD.encode(claims_json)
    );
    Ok((signing_input, alg, ssh_hash))
}

/// Convert an OpenSSH agent `ssh_key::Signature` over `signing_input` into a complete SSH3 JWT.
pub fn finish_ssh3_jwt_with_ssh_signature(
    signing_input: &str,
    alg: Ssh3JwtAlgorithm,
    sig: &ssh_key::Signature,
) -> Result<String> {
    let raw_jws_sig = match alg {
        Ssh3JwtAlgorithm::EdDsa | Ssh3JwtAlgorithm::Rs256 => sig.as_bytes().to_vec(),
        Ssh3JwtAlgorithm::Es256 | Ssh3JwtAlgorithm::Es384 | Ssh3JwtAlgorithm::Es512 => {
            let coord_len = match alg {
                Ssh3JwtAlgorithm::Es256 => 32,
                Ssh3JwtAlgorithm::Es384 => 48,
                Ssh3JwtAlgorithm::Es512 => 66,
                _ => unreachable!(),
            };
            // SSH ECDSA signature encodes ssh_string(r) || ssh_string(s); JWS expects fixed-width r || s.
            let blob = sig.as_bytes();
            let read_mpint = |pos: &mut usize| -> Result<&[u8]> {
                if *pos + 4 > blob.len() {
                    return Err(OxError::Crypto("truncated ECDSA mpint length".into()));
                }
                let len = u32::from_be_bytes([
                    blob[*pos],
                    blob[*pos + 1],
                    blob[*pos + 2],
                    blob[*pos + 3],
                ]) as usize;
                *pos += 4;
                if *pos + len > blob.len() {
                    return Err(OxError::Crypto("truncated ECDSA mpint body".into()));
                }
                let raw = &blob[*pos..*pos + len];
                *pos += len;
                let trimmed = raw
                    .iter()
                    .position(|&b| b != 0)
                    .map(|i| &raw[i..])
                    .unwrap_or(&[]);
                Ok(trimmed)
            };
            let mut pos = 0usize;
            let r_pos = read_mpint(&mut pos)?;
            let s_pos = read_mpint(&mut pos)?;
            let mut out = vec![0u8; coord_len * 2];
            if r_pos.len() > coord_len || s_pos.len() > coord_len {
                return Err(OxError::Crypto(
                    "ECDSA signature coordinate overflow".into(),
                ));
            }
            out[coord_len - r_pos.len()..coord_len].copy_from_slice(r_pos);
            out[coord_len * 2 - s_pos.len()..].copy_from_slice(s_pos);
            out
        }
    };
    Ok(format!(
        "{signing_input}.{}",
        BASE64URL_NO_PAD.encode(raw_jws_sig)
    ))
}
