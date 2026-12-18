use super::*;

pub(super) fn find_matching_user_cert(
    key_path: &std::path::Path,
    pubkey: &PublicKey,
    explicit: &[Certificate],
) -> Option<Certificate> {
    for c in explicit {
        if c.public_key() == pubkey.key_data() && c.cert_type().is_user() {
            return Some(c.clone());
        }
    }
    let mut cert_os = key_path.as_os_str().to_os_string();
    cert_os.push("-cert.pub");
    if let Ok(txt) = std::fs::read_to_string(PathBuf::from(cert_os))
        && let Ok(c) = parse_openssh_certificate(&txt)
        && c.public_key() == pubkey.key_data()
        && c.cert_type().is_user()
    {
        return Some(c);
    }
    None
}

impl fmt::Display for OxConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "oxquic-{}", self.0)
    }
}

/// Async password verifier callback for [`OxQuicServer`].
pub type OxPasswordVerifier = Arc<
    dyn Fn(
            String,
            Zeroizing<String>,
            IpAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Option<AuthorizedPermissions>>> + Send>>
        + Send
        + Sync,
>;

/// Keyboard-interactive step returned by [`OxKbdInteractiveVerifier`].
#[derive(Debug)]
pub enum OxKbdStep {
    Accept(AuthorizedPermissions),
    Reject,
    Challenge {
        name: String,
        instruction: String,
        prompts: Vec<(String, bool)>,
    },
}

/// Async keyboard-interactive verifier callback for [`OxQuicServer`].
pub type OxKbdInteractiveVerifier = Arc<
    dyn Fn(String, IpAddr, Vec<String>) -> Pin<Box<dyn Future<Output = Result<OxKbdStep>> + Send>>
        + Send
        + Sync,
>;

/// Async verifier for 0-RTT or 1-RTT `ResumeSession` credentials `(username, session_id, resume_secret, last_acked_offset, peer_ip)`.
/// Returns `Ok(Some(permissions))` if the session secret is valid and belongs to `username`.
pub type OxResumeVerifier = Arc<
    dyn Fn(
            String,
            SessionId,
            ResumeSecret,
            u64,
            IpAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Option<AuthorizedPermissions>>> + Send>>
        + Send
        + Sync,
>;

impl fmt::Debug for OxPubkeyAuthSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("OxPubkeyAuthSource::Disabled"),
            Self::Static(_) => f.write_str("OxPubkeyAuthSource::Static"),
            Self::Dynamic(_) => f.write_str("OxPubkeyAuthSource::Dynamic"),
        }
    }
}

/// Authentication backend configuration for [`OxQuicServer`].
#[derive(Clone)]
pub struct OxServerAuth {
    pub pubkey: OxPubkeyAuthSource,
    pub password: Option<OxPasswordVerifier>,
    pub kbd_interactive: Option<OxKbdInteractiveVerifier>,
    pub resume_verifier: Option<OxResumeVerifier>,
    /// Optional final account and authentication-method policy on every primary login.
    pub login_verifier: Option<OxLoginVerifier>,
    /// A new verifier for each interactive exchange. Takes precedence over kbd_interactive.
    pub kbd_interactive_factory: Option<OxKbdInteractiveFactory>,
}

impl fmt::Debug for OxServerAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxServerAuth")
            .field("pubkey", &self.pubkey)
            .field("has_password", &self.password.is_some())
            .field("has_kbd_interactive", &self.kbd_interactive.is_some())
            .field("has_resume_verifier", &self.resume_verifier.is_some())
            .finish()
    }
}

impl OxServerAuth {
    pub fn authorized_keys(verifier: AuthorizedKeysVerifier) -> Self {
        Self {
            pubkey: OxPubkeyAuthSource::Static(Arc::new(verifier)),
            password: None,
            kbd_interactive: None,
            resume_verifier: None,
            login_verifier: None,
            kbd_interactive_factory: None,
        }
    }

    pub fn dynamic_authorized_keys(resolver: OxAuthorizedKeysResolver) -> Self {
        Self {
            pubkey: OxPubkeyAuthSource::Dynamic(resolver),
            password: None,
            kbd_interactive: None,
            resume_verifier: None,
            login_verifier: None,
            kbd_interactive_factory: None,
        }
    }

    pub fn with_password_verifier(mut self, v: OxPasswordVerifier) -> Self {
        self.password = Some(v);
        self
    }

    pub fn with_kbd_interactive_verifier(mut self, v: OxKbdInteractiveVerifier) -> Self {
        self.kbd_interactive = Some(v);
        self
    }

    pub fn with_resume_verifier(mut self, v: OxResumeVerifier) -> Self {
        self.resume_verifier = Some(v);
        self
    }
}
