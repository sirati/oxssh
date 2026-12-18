use super::*;

/// In-memory private key identity with optional OpenSSH user certificate.
#[derive(Clone)]
pub struct InMemoryIdentity {
    pub private_key: PrivateKey,
    pub certificate: Option<Certificate>,
}

impl fmt::Debug for InMemoryIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryIdentity")
            .field("algorithm", &self.private_key.algorithm())
            .field("has_certificate", &self.certificate.is_some())
            .finish()
    }
}

impl InMemoryIdentity {
    pub fn key(private_key: PrivateKey) -> Self {
        Self {
            private_key,
            certificate: None,
        }
    }

    pub fn with_certificate(private_key: PrivateKey, certificate: Certificate) -> Self {
        Self {
            private_key,
            certificate: Some(certificate),
        }
    }
}

/// Full OpenSSH-style client authentication configuration.
#[derive(Clone)]
pub struct Ssh2AuthConfig {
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
    pub kbd_interactive_submethods: Option<String>,
    pub kbd_interactive_handler: Option<KbdInteractiveCallback>,
    pub allow_none_auth: bool,
    pub batch_mode: bool,
}

impl fmt::Debug for Ssh2AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2AuthConfig")
            .field("username", &self.username)
            .field("pubkey_auth", &self.pubkey_auth)
            .field("try_agent", &self.try_agent)
            .field("identities_only", &self.identities_only)
            .field("in_memory_keys", &self.in_memory_keys.len())
            .field("identity_files", &self.identity_files.len())
            .field("password_auth", &self.password_auth)
            .field("kbd_interactive_auth", &self.kbd_interactive_auth)
            .field("batch_mode", &self.batch_mode)
            .finish_non_exhaustive()
    }
}

impl Ssh2AuthConfig {
    /// Minimal auth config for `username` with public key + agent enabled.
    pub fn new(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            pubkey_auth: true,
            try_agent: true,
            agent: AgentConnectSpec::Env,
            identities_only: false,
            in_memory_keys: Vec::new(),
            identity_files: Vec::new(),
            certificate_files: Vec::new(),
            passphrase_provider: None,
            password_auth: true,
            password: None,
            password_provider: None,
            kbd_interactive_auth: true,
            kbd_interactive_submethods: None,
            kbd_interactive_handler: None,
            allow_none_auth: false,
            batch_mode: false,
        }
    }

    /// Auth config using a single in-memory private key (disables agent and password prompts).
    pub fn with_private_key(username: impl Into<String>, private_key: PrivateKey) -> Self {
        let mut cfg = Self::new(username);
        cfg.try_agent = false;
        cfg.password_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.in_memory_keys.push(InMemoryIdentity::key(private_key));
        cfg
    }

    /// Auth config using an in-memory private key + OpenSSH user certificate.
    pub fn with_certificate(
        username: impl Into<String>,
        private_key: PrivateKey,
        certificate: Certificate,
    ) -> Self {
        let mut cfg = Self::new(username);
        cfg.try_agent = false;
        cfg.password_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.in_memory_keys
            .push(InMemoryIdentity::with_certificate(private_key, certificate));
        cfg
    }

    /// Auth config using a password only.
    pub fn with_password(username: impl Into<String>, password: impl Into<String>) -> Self {
        let mut cfg = Self::new(username);
        cfg.pubkey_auth = false;
        cfg.try_agent = false;
        cfg.kbd_interactive_auth = false;
        cfg.password_auth = true;
        cfg.password = Some(Zeroizing::new(password.into()));
        cfg
    }

    /// Construct from a resolved OpenSSH / OxSSH host configuration.
    pub fn from_resolved(resolved: &ResolvedHostConfig) -> Self {
        let (try_agent, agent) = match &resolved.identity_agent {
            IdentityAgent::Disabled => (false, AgentConnectSpec::Env),
            IdentityAgent::Default | IdentityAgent::SshAuthSock => (true, AgentConnectSpec::Env),
            IdentityAgent::Path(p) => (true, AgentConnectSpec::Path(p.clone())),
        };
        let mut cfg = Self::new(resolved.user.clone());
        cfg.pubkey_auth = !matches!(resolved.pubkey_authentication, PubkeyAuthentication::No);
        cfg.try_agent = try_agent && cfg.pubkey_auth;
        cfg.agent = agent;
        cfg.identities_only = resolved.identities_only;
        cfg.identity_files = resolved.identity_files.clone();
        cfg.certificate_files = resolved.certificate_files.clone();
        cfg.password_auth = resolved.password_authentication && !resolved.batch_mode;
        cfg.kbd_interactive_auth = resolved.kbd_interactive_authentication && !resolved.batch_mode;
        cfg.kbd_interactive_submethods = resolved.compat_options.get("kbdinteractivedevices").cloned();
        cfg.batch_mode = resolved.batch_mode;
        cfg
    }
}

/// Outcome of a single authentication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Success,
    PartialSuccess { remaining_methods: Vec<MethodKind> },
    Rejected { remaining_methods: Vec<MethodKind> },
}

impl AuthOutcome {
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success)
    }

    pub(super) fn from_russh(res: client::AuthResult) -> Self {
        match res {
            client::AuthResult::Success => Self::Success,
            client::AuthResult::Failure {
                remaining_methods,
                partial_success: true,
            } => Self::PartialSuccess {
                remaining_methods: remaining_methods.to_vec(),
            },
            client::AuthResult::Failure {
                remaining_methods,
                partial_success: false,
            } => Self::Rejected {
                remaining_methods: remaining_methods.to_vec(),
            },
        }
    }
}

/// Summary returned when [`Ssh2Client::authenticate`] completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSummary {
    pub username: String,
    pub method: String,
    pub key_fingerprint: Option<String>,
}
