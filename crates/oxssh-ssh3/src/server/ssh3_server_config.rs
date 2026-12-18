use super::*;

impl fmt::Debug for Ssh3ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh3ServerConfig")
            .field("url_path", &"[REDACTED]")
            .field("has_authorized_keys", &self.authorized_keys.is_some())
            .field(
                "has_authorized_keys_for_user",
                &self.authorized_keys_for_user.is_some(),
            )
            .field("has_password_verifier", &self.password_verifier.is_some())
            .field("has_oidc_verifier", &self.oidc_verifier.is_some())
            .field("max_channels_per_conn", &self.max_channels_per_conn)
            .field("login_grace_time", &self.login_grace_time)
            .finish()
    }
}

impl Ssh3ServerConfig {
    /// Create a server config bound to `url_path` using an OpenSSH `authorized_keys` verifier.
    pub fn new(url_path: impl Into<String>, authorized_keys: AuthorizedKeysVerifier) -> Self {
        Self {
            url_path: url_path.into(),
            authorized_keys: Some(authorized_keys),
            authorized_keys_for_user: None,
            password_verifier: None,
            login_verifier: None,
            oidc_verifier: None,
            jwt_clock_skew_secs: DEFAULT_JWT_CLOCK_SKEW_SECS,
            jwt_max_lifetime_secs: DEFAULT_JWT_MAX_LIFETIME_SECS,
            max_channels_per_conn: DEFAULT_MAX_CHANNELS_PER_CONN,
            max_field_section_size: DEFAULT_MAX_FIELD_SECTION_SIZE,
            auth_failure_floor: DEFAULT_SSH3_AUTH_FAILURE_FLOOR,
            login_grace_time: DEFAULT_SSH3_LOGIN_GRACE_TIME,
        }
    }

    /// Create a server config bound to `url_path` without pre-populated verifiers
    /// (attach `authorized_keys_for_user`, `password_verifier`, or `oidc_verifier`).
    pub fn with_url_path(url_path: impl Into<String>) -> Self {
        Self {
            url_path: url_path.into(),
            authorized_keys: None,
            authorized_keys_for_user: None,
            password_verifier: None,
            login_verifier: None,
            oidc_verifier: None,
            jwt_clock_skew_secs: DEFAULT_JWT_CLOCK_SKEW_SECS,
            jwt_max_lifetime_secs: DEFAULT_JWT_MAX_LIFETIME_SECS,
            max_channels_per_conn: DEFAULT_MAX_CHANNELS_PER_CONN,
            max_field_section_size: DEFAULT_MAX_FIELD_SECTION_SIZE,
            auth_failure_floor: DEFAULT_SSH3_AUTH_FAILURE_FLOOR,
            login_grace_time: DEFAULT_SSH3_LOGIN_GRACE_TIME,
        }
    }

    /// Override the uniform pacing floor enforced before returning `401 Unauthorized`.
    pub fn with_auth_failure_floor(mut self, floor: Duration) -> Self {
        self.auth_failure_floor = floor;
        self
    }

    /// Override the pre-authentication login grace deadline.
    pub fn with_login_grace_time(mut self, grace: Duration) -> Self {
        self.login_grace_time = grace;
        self
    }

    pub(super) fn normalized_path(&self) -> String {
        if self.url_path.is_empty() {
            "/ssh3".to_owned()
        } else if self.url_path.starts_with('/') {
            self.url_path.clone()
        } else {
            format!("/{}", self.url_path)
        }
    }
}
