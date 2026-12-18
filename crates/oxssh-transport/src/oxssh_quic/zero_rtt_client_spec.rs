use super::*;

impl ZeroRttClientSpec {
    /// Build and AEAD-seal a single-use [`ZeroRttEnvelope`] for `(handshake_id, attempt_idx)`.
    pub fn seal_for_attempt(
        &self,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        username: &str,
        timestamp_ms: u64,
    ) -> Result<ZeroRttEnvelope> {
        let mut client_nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut client_nonce);

        let intent = match &self.intent {
            ZeroRttClientIntent::ResumeSession {
                session_id,
                resume_secret,
                last_acked_offset,
            } => ZeroRttIntent::ResumeSession {
                session_id: *session_id,
                resume_secret: resume_secret.clone(),
                last_acked_offset: *last_acked_offset,
            },
            ZeroRttClientIntent::FreshConnect {
                private_key,
                initial_command,
                pty,
            } => {
                let public_key_openssh = format_openssh_pubkey(private_key.public_key())?;
                let signature_blob = sign_zero_rtt_fresh(
                    private_key,
                    handshake_id,
                    attempt_idx,
                    timestamp_ms,
                    &client_nonce,
                    &self.server_x25519_pub,
                    username,
                )?;
                ZeroRttIntent::FreshConnect {
                    public_key_openssh,
                    signature_blob,
                    initial_command: initial_command.clone(),
                    pty: *pty,
                }
            }
        };

        let plaintext = ZeroRttPlaintext {
            handshake_id,
            attempt_idx,
            timestamp_ms,
            client_nonce,
            username: username.to_owned(),
            intent,
        };
        seal_zero_rtt(&plaintext, &self.server_x25519_pub)
    }
}

/// Client authentication configuration for native `oxssh/1` connections.
#[derive(Clone)]
pub struct OxAuthConfig {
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
    pub session_resume: Option<(SessionId, ResumeSecret)>,
    /// Additional SSH host identity pin for a live reconnect to the daemon.
    /// A direct holder uses its independently pinned TLS certificate instead.
    pub resume_host_fingerprint: Option<String>,
    pub batch_mode: bool,
}

impl fmt::Debug for OxAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxAuthConfig")
            .field("username", &self.username)
            .field("pubkey_auth", &self.pubkey_auth)
            .field("in_memory_keys", &self.in_memory_keys.len())
            .field("identity_files", &self.identity_files.len())
            .field("password_auth", &self.password_auth)
            .field("kbd_interactive_auth", &self.kbd_interactive_auth)
            .field("has_session_resume", &self.session_resume.is_some())
            .finish()
    }
}

impl OxAuthConfig {
    pub fn new(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            pubkey_auth: true,
            try_agent: false,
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
            kbd_interactive_handler: None,
            session_resume: None,
            resume_host_fingerprint: None,
            batch_mode: false,
        }
    }

    pub fn with_private_key(username: impl Into<String>, private_key: PrivateKey) -> Self {
        let mut cfg = Self::new(username);
        cfg.password_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.in_memory_keys.push(InMemoryIdentity::key(private_key));
        cfg
    }

    pub fn with_certificate(
        username: impl Into<String>,
        private_key: PrivateKey,
        certificate: Certificate,
    ) -> Self {
        let mut cfg = Self::new(username);
        cfg.password_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.in_memory_keys
            .push(InMemoryIdentity::with_certificate(private_key, certificate));
        cfg
    }

    pub fn with_password(username: impl Into<String>, password: impl Into<String>) -> Self {
        let mut cfg = Self::new(username);
        cfg.pubkey_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.password_auth = true;
        cfg.password = Some(Zeroizing::new(password.into()));
        cfg
    }
}

/// Handshake options for [`OxQuicClient::handshake_and_auth`].
#[derive(Clone)]
pub struct OxHandshakeOptions {
    pub handshake_id: HandshakeId,
    pub attempt_idx: u8,
    pub capabilities: Capabilities,
    pub multipath_policy: SplitPolicy,
    pub auth: OxAuthConfig,
    pub zero_rtt: Option<ZeroRttClientSpec>,
    /// Optional pre-sealed 0-RTT envelope (primarily for explicit anti-replay tests).
    pub prebuilt_zero_rtt_envelope: Option<ZeroRttEnvelope>,
    /// Optional pre-sealed forward-secret challenge-pool 0-RTT envelopes (`attempt_idx = 0..K`,
    /// each <= 768 B, all sharing one `handshake_id` from [`oxssh_crypto::ClientChallengeVault`]).
    pub forward_secret_zero_rtt_envelopes: Option<Vec<Vec<u8>>>,
    pub timeout: Duration,
}

impl fmt::Debug for OxHandshakeOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxHandshakeOptions")
            .field("handshake_id", &self.handshake_id)
            .field("attempt_idx", &self.attempt_idx)
            .field("capabilities", &self.capabilities)
            .field("multipath_policy", &self.multipath_policy)
            .field("has_zero_rtt", &self.zero_rtt.is_some())
            .field(
                "has_prebuilt_zero_rtt",
                &self.prebuilt_zero_rtt_envelope.is_some(),
            )
            .field(
                "forward_secret_zero_rtt_count",
                &self
                    .forward_secret_zero_rtt_envelopes
                    .as_ref()
                    .map_or(0, Vec::len),
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl OxHandshakeOptions {
    pub fn new(auth: OxAuthConfig) -> Self {
        let mut id = [0u8; 16];
        rand::rng().fill_bytes(&mut id);
        Self {
            handshake_id: HandshakeId(id),
            attempt_idx: 0,
            capabilities: Capabilities::client_default(),
            multipath_policy: SplitPolicy::Auto,
            auth,
            zero_rtt: None,
            prebuilt_zero_rtt_envelope: None,
            forward_secret_zero_rtt_envelopes: None,
            timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}
