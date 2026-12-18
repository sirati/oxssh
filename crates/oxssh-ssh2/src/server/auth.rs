use super::*;

/// Dynamic per-user `authorized_keys` resolver callback (e.g. loading `~user/.ssh/authorized_keys`
/// or invoking `AuthorizedKeysCommand`).
pub type AuthorizedKeysResolver = Arc<
    dyn Fn(
            String,
            IpAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Arc<AuthorizedKeysVerifier>>> + Send>>
        + Send
        + Sync,
>;

/// Async password verification callback.
///
/// Receives `(username, password, peer_ip)` and returns `Ok(Some(permissions))` if the password
/// is valid, or `Ok(None)` to reject authentication.
pub type PasswordVerifier = Arc<
    dyn Fn(
            String,
            Zeroizing<String>,
            IpAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Option<AuthorizedPermissions>>> + Send>>
        + Send
        + Sync,
>;

/// Single challenge-response step returned by a [`KbdInteractiveVerifier`].
#[derive(Debug)]
pub enum KbdInteractiveStep {
    /// Authentication succeeded with the granted permissions.
    Accept(AuthorizedPermissions),
    /// Authentication failed.
    Reject,
    /// Send a prompt batch to the client and await its responses.
    Prompt {
        name: String,
        instructions: String,
        prompts: Vec<(String, bool)>,
    },
}

/// Async keyboard-interactive authentication verifier callback.
///
/// Receives `(username, submethods, peer_ip, optional_responses)` (`None` on initial request,
/// `Some(responses)` on client response) and returns the next [`KbdInteractiveStep`].
pub type KbdInteractiveVerifier = Arc<
    dyn Fn(
            String,
            String,
            IpAddr,
            Option<Vec<String>>,
        ) -> Pin<Box<dyn Future<Output = Result<KbdInteractiveStep>> + Send>>
        + Send
        + Sync,
>;

/// Default unrestricted [`AuthorizedPermissions`] (used for password/none logins when no
/// `authorized_keys` restrictions apply).
pub fn default_authorized_permissions() -> AuthorizedPermissions {
    AuthorizedPermissions {
        force_command: None,
        allow_pty: true,
        allow_port_forwarding: true,
        allow_agent_forwarding: true,
        allow_x11_forwarding: true,
        allow_user_rc: true,
        permit_open: None,
        permit_listen: None,
        environment: Vec::new(),
        no_touch_required: false,
        verify_required: false,
        cert_key_id: None,
        cert_serial: None,
    }
}

/// Source of public key / OpenSSH user certificate authorization for [`Ssh2Server`].
#[derive(Clone)]
pub enum PubkeyAuthSource {
    /// Public key authentication disabled.
    Disabled,
    /// Static in-memory [`AuthorizedKeysVerifier`] shared across connections.
    Static {
        verifier: Arc<AuthorizedKeysVerifier>,
        /// Set `true` when `TrustedUserCAKeys` or `cert-authority` entries may be present so
        /// `auth_publickey_offered` defers certificate authorization to `auth_openssh_certificate`.
        may_have_cas: bool,
    },
    /// Dynamic per-user resolver invoked on login.
    Dynamic {
        resolver: AuthorizedKeysResolver,
        may_have_cas: bool,
    },
}

impl fmt::Debug for PubkeyAuthSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("PubkeyAuthSource::Disabled"),
            Self::Static { may_have_cas, .. } => f
                .debug_struct("PubkeyAuthSource::Static")
                .field("may_have_cas", may_have_cas)
                .finish(),
            Self::Dynamic { may_have_cas, .. } => f
                .debug_struct("PubkeyAuthSource::Dynamic")
                .field("may_have_cas", may_have_cas)
                .finish(),
        }
    }
}

/// Authentication configuration for [`Ssh2Server`].
#[derive(Clone)]
pub struct Ssh2ServerAuth {
    pub pubkey: PubkeyAuthSource,
    pub password: Option<PasswordVerifier>,
    pub kbd_interactive: Option<KbdInteractiveVerifier>,
    pub allow_none: bool,
}

impl fmt::Debug for Ssh2ServerAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2ServerAuth")
            .field("pubkey", &self.pubkey)
            .field("has_password_verifier", &self.password.is_some())
            .field("has_kbd_interactive", &self.kbd_interactive.is_some())
            .field("allow_none", &self.allow_none)
            .finish()
    }
}

impl Default for Ssh2ServerAuth {
    fn default() -> Self {
        Self {
            pubkey: PubkeyAuthSource::Disabled,
            password: None,
            kbd_interactive: None,
            allow_none: false,
        }
    }
}

impl Ssh2ServerAuth {
    /// Configure public key & OpenSSH user certificate authentication backed by a static
    /// [`AuthorizedKeysVerifier`].
    pub fn authorized_keys(verifier: AuthorizedKeysVerifier) -> Self {
        let probe = build_ca_probe_certificate();
        let may_have_cas = verifier_has_user_cas(&verifier, None, probe.as_ref());
        Self {
            pubkey: PubkeyAuthSource::Static {
                verifier: Arc::new(verifier),
                may_have_cas,
            },
            password: None,
            kbd_interactive: None,
            allow_none: false,
        }
    }

    /// Configure public key authentication with an explicit hint about whether CAs exist.
    pub fn authorized_keys_with_ca_hint(
        verifier: AuthorizedKeysVerifier,
        may_have_cas: bool,
    ) -> Self {
        let has_inline_ca = verifier.entries().iter().any(|e| e.options.cert_authority);
        Self {
            pubkey: PubkeyAuthSource::Static {
                verifier: Arc::new(verifier),
                may_have_cas: may_have_cas || has_inline_ca,
            },
            password: None,
            kbd_interactive: None,
            allow_none: false,
        }
    }

    /// Configure dynamic per-user `authorized_keys` resolution.
    pub fn dynamic_authorized_keys(resolver: AuthorizedKeysResolver, may_have_cas: bool) -> Self {
        Self {
            pubkey: PubkeyAuthSource::Dynamic {
                resolver,
                may_have_cas,
            },
            password: None,
            kbd_interactive: None,
            allow_none: false,
        }
    }

    /// Attach a password authentication callback.
    pub fn with_password_verifier(mut self, verifier: PasswordVerifier) -> Self {
        self.password = Some(verifier);
        self
    }

    /// Attach a keyboard-interactive authentication callback.
    pub fn with_kbd_interactive_verifier(mut self, verifier: KbdInteractiveVerifier) -> Self {
        self.kbd_interactive = Some(verifier);
        self
    }

    /// Enable or disable `"none"` authentication (disabled by default).
    pub fn with_allow_none(mut self, allow: bool) -> Self {
        self.allow_none = allow;
        self
    }

    pub(super) fn advertised_methods(&self) -> MethodSet {
        let mut methods = MethodSet::empty();
        if !matches!(self.pubkey, PubkeyAuthSource::Disabled) {
            methods.push(MethodKind::PublicKey);
        }
        if self.password.is_some() {
            methods.push(MethodKind::Password);
        }
        if self.kbd_interactive.is_some() {
            methods.push(MethodKind::KeyboardInteractive);
        }
        if self.allow_none {
            methods.push(MethodKind::None);
        }
        methods
    }
}

/// Invoked exactly at the account boundary, after every factor has succeeded
/// and before sending SSH_MSG_USERAUTH_SUCCESS. Returning false denies access.
pub type AccountVerifier =
    Arc<dyn Fn(String, IpAddr) -> Pin<Box<dyn Future<Output = Result<bool>> + Send>> + Send + Sync>;

/// Per-connection verifiers for stateful challenge conversations and account
/// checks. Captured session leases live until this connection is dropped.
#[derive(Default)]
pub struct ConnectionAuth {
    pub password: Option<PasswordVerifier>,
    pub kbd_interactive: Option<KbdInteractiveVerifier>,
    pub account: Option<AccountVerifier>,
}

pub type ConnectionAuthFactory =
    Arc<dyn Fn(ConnectionId, Option<SocketAddr>) -> ConnectionAuth + Send + Sync>;
