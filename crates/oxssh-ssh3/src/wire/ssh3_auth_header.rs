use super::*;

// ============================================================================
// HTTP Authorization Header (`Bearer` JWT/OIDC & `Basic` Password)
// ============================================================================

/// Parsed HTTP `Authorization` header for SSH3 Extended CONNECT requests.
#[derive(Clone, PartialEq, Eq)]
pub enum Ssh3AuthHeader {
    /// `Authorization: Bearer <token>` (conversation-bound SSH3 JWT or OIDC Bearer JWT).
    Bearer(String),
    /// `Authorization: Basic <base64(username:password)>`.
    Basic { username: String, password: String },
}

impl fmt::Debug for Ssh3AuthHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer(_) => f.write_str("Ssh3AuthHeader::Bearer([REDACTED])"),
            Self::Basic { username, .. } => f
                .debug_struct("Ssh3AuthHeader::Basic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
        }
    }
}

impl Ssh3AuthHeader {
    /// Encode as an HTTP `Authorization` header value.
    pub fn to_header_value(&self) -> String {
        match self {
            Self::Bearer(token) => format!("Bearer {token}"),
            Self::Basic { username, password } => {
                let raw = Zeroizing::new(format!("{username}:{password}"));
                format!("Basic {}", BASE64_STANDARD.encode(raw.as_bytes()))
            }
        }
    }

    /// Parse an HTTP `Authorization` header value (`Bearer ...` or `Basic ...`).
    pub fn parse(header_value: &str) -> Result<Self> {
        if header_value.len() > MAX_WIRE_STRING_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: header_value.len(),
                max: MAX_WIRE_STRING_BYTES,
            });
        }
        let trimmed = header_value.trim();
        let Some((scheme, credential)) = trimmed.split_once(char::is_whitespace) else {
            return Err(OxError::AuthFailed(
                "malformed HTTP Authorization header".into(),
            ));
        };
        let credential = credential.trim();
        if credential.is_empty() {
            return Err(OxError::AuthFailed(
                "empty credentials in HTTP Authorization header".into(),
            ));
        }

        if scheme.eq_ignore_ascii_case("Bearer") {
            Ok(Self::Bearer(credential.to_owned()))
        } else if scheme.eq_ignore_ascii_case("Basic") {
            let decoded =
                Zeroizing::new(BASE64_STANDARD.decode(credential).map_err(|_| {
                    OxError::AuthFailed("invalid base64 in Basic auth header".into())
                })?);
            let text = std::str::from_utf8(&decoded)
                .map_err(|_| OxError::AuthFailed("non-UTF8 Basic auth credentials".into()))?;
            let Some((username, password)) = text.split_once(':') else {
                return Err(OxError::AuthFailed(
                    "malformed Basic auth credentials (missing ':')".into(),
                ));
            };
            if username.is_empty() {
                return Err(OxError::AuthFailed("empty username in Basic auth".into()));
            }
            Ok(Self::Basic {
                username: username.to_owned(),
                password: password.to_owned(),
            })
        } else {
            Err(OxError::AuthFailed(format!(
                "unsupported HTTP Authorization scheme: {scheme:?}"
            )))
        }
    }
}
