use super::*;

/// Winning authenticated connection returned by [`HandshakeRacer`].
// One winner per login. Keep the public variants directly usable by callers.
#[allow(clippy::large_enum_variant)]
pub enum RacedConnection {
    OxQuic(OxQuicClient),
    Ssh3(Ssh3Client),
    Ssh2(Ssh2Client),
}

impl fmt::Debug for RacedConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OxQuic(c) => f.debug_tuple("RacedConnection::OxQuic").field(c).finish(),
            Self::Ssh3(c) => f
                .debug_tuple("RacedConnection::Ssh3")
                .field(&c.connection().remote_address())
                .finish(),
            Self::Ssh2(c) => f.debug_tuple("RacedConnection::Ssh2").field(c).finish(),
        }
    }
}

impl RacedConnection {
    pub fn is_ox_quic(&self) -> bool {
        matches!(self, Self::OxQuic(_))
    }

    pub fn is_ssh3(&self) -> bool {
        matches!(self, Self::Ssh3(_))
    }

    pub fn is_ssh2(&self) -> bool {
        matches!(self, Self::Ssh2(_))
    }

    pub fn into_ox_quic(self) -> Option<OxQuicClient> {
        match self {
            Self::OxQuic(c) => Some(c),
            _ => None,
        }
    }

    pub fn into_ssh3(self) -> Option<Ssh3Client> {
        match self {
            Self::Ssh3(c) => Some(c),
            _ => None,
        }
    }

    pub fn into_ssh2(self) -> Option<Ssh2Client> {
        match self {
            Self::Ssh2(c) => Some(c),
            _ => None,
        }
    }
}

/// Unified client authentication configuration usable across `oxssh/1`, `h3` (SSH3), and SSHv2.
#[derive(Clone)]
pub struct UnifiedAuthConfig {
    pub username: String,
    pub pubkey_auth: bool,
    pub try_agent: bool,
    pub agent: AgentConnectSpec,
    pub identities_only: bool,
    pub in_memory_keys: Vec<InMemoryIdentity>,
    pub identity_files: Vec<PathBuf>,
    pub certificate_files: Vec<PathBuf>,
    pub passphrase_provider: Option<PassphraseCallback>,
    pub password_auth: bool,
    pub password: Option<Zeroizing<String>>,
    pub password_provider: Option<PasswordCallback>,
    pub kbd_interactive_auth: bool,
    pub kbd_interactive_handler: Option<KbdInteractiveCallback>,
    pub ssh3_bearer_token: Option<Zeroizing<String>>,
    pub session_resume: Option<(SessionId, ResumeSecret)>,
    /// RAM-only forwarding grant used for `AuthFrame::ForwardResume` forwarding-only reconnects.
    pub forward_grant: Option<(SessionId, ResumeSecret)>,
    /// Additional SSH host identity pin for a live reconnect to the daemon.
    /// A direct holder uses its independently pinned TLS certificate instead.
    pub resume_host_fingerprint: Option<String>,
    pub batch_mode: bool,
}

impl fmt::Debug for UnifiedAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnifiedAuthConfig")
            .field("username", &self.username)
            .field("pubkey_auth", &self.pubkey_auth)
            .field("in_memory_keys", &self.in_memory_keys.len())
            .field("identity_files", &self.identity_files.len())
            .field("password_auth", &self.password_auth)
            .field("kbd_interactive_auth", &self.kbd_interactive_auth)
            .field("has_ssh3_bearer_token", &self.ssh3_bearer_token.is_some())
            .finish()
    }
}
