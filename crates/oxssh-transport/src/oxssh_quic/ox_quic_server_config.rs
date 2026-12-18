use super::*;

/// Configuration for [`OxQuicServer`].
#[derive(Clone)]
pub struct OxQuicServerConfig {
    pub host_key: Arc<HostKeyPair>,
    pub auth: OxServerAuth,
    pub capabilities: Capabilities,
    pub banner: Option<String>,
    pub max_auth_tries: usize,
    pub login_grace_time: Duration,
    pub max_channels_per_conn: usize,
    /// Optional shared [`OxMultipathHub`] allowing multiple listeners to share one multipath
    /// group registry and bond coordinator. When `None`, [`OxQuicServer::new`] spawns one.
    pub multipath_hub: Option<OxMultipathHub>,
    /// Optional single-use forward-secret 0-RTT challenge pool actor handle.
    pub challenge_pool: Option<ServerChallengePoolHandle>,
    /// Maximum single-use forward-secret 0-RTT challenges issued per `ZeroRttDeviceRegister`.
    pub zero_rtt_challenge_pool_size: usize,
    /// Optional `/run/nologin` check returning a denial notice for non-root users.
    pub nologin_check: Option<OxNologinCheck>,
    /// Minimum response pacing floor before writing any rejected `AuthResult` or 0-RTT failure
    /// (default `200ms` + `0..=20ms` jitter).
    pub auth_failure_floor: Duration,
}

impl fmt::Debug for OxQuicServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxQuicServerConfig")
            .field("host_key", &self.host_key)
            .field("auth", &self.auth)
            .field("capabilities", &self.capabilities)
            .field("max_auth_tries", &self.max_auth_tries)
            .field("login_grace_time", &self.login_grace_time)
            .field("max_channels_per_conn", &self.max_channels_per_conn)
            .field("has_shared_multipath_hub", &self.multipath_hub.is_some())
            .field("has_challenge_pool", &self.challenge_pool.is_some())
            .field(
                "zero_rtt_challenge_pool_size",
                &self.zero_rtt_challenge_pool_size,
            )
            .field("auth_failure_floor", &self.auth_failure_floor)
            .finish()
    }
}

impl OxQuicServerConfig {
    pub fn new(host_key: Arc<HostKeyPair>, auth: OxServerAuth) -> Self {
        Self {
            host_key,
            auth,
            capabilities: Capabilities::all(),
            banner: None,
            max_auth_tries: 6,
            login_grace_time: Duration::from_secs(120),
            max_channels_per_conn: DEFAULT_MAX_CHANNELS_PER_CONN,
            multipath_hub: None,
            challenge_pool: None,
            zero_rtt_challenge_pool_size: DEFAULT_ZERO_RTT_CHALLENGE_POOL_SIZE,
            nologin_check: None,
            auth_failure_floor: DEFAULT_AUTH_FAILURE_FLOOR,
        }
    }

    /// Attach an optional `/run/nologin` check callback evaluated for connecting users.
    pub fn with_nologin_check(mut self, check: OxNologinCheck) -> Self {
        self.nologin_check = Some(check);
        self
    }

    /// Override the uniform pacing floor enforced before writing any rejected `AuthResult` or
    /// 0-RTT failure.
    pub fn with_auth_failure_floor(mut self, floor: Duration) -> Self {
        self.auth_failure_floor = floor;
        self
    }

    /// Attach a shared [`OxMultipathHub`] so sibling paths arriving on another local listener
    /// bond into the same multipath groups.
    pub fn with_multipath_hub(mut self, hub: OxMultipathHub) -> Self {
        self.multipath_hub = Some(hub);
        self
    }

    /// Attach a lock-free [`ServerChallengePoolHandle`] enabling single-use forward-secret 0-RTT
    /// challenge issuance and verification.
    pub fn with_challenge_pool(mut self, pool: ServerChallengePoolHandle) -> Self {
        self.challenge_pool = Some(pool);
        self
    }

    /// Override the maximum number of challenges issued per `ZeroRttDeviceRegister` request.
    pub fn with_zero_rtt_challenge_pool_size(mut self, pool_size: usize) -> Self {
        self.zero_rtt_challenge_pool_size = pool_size.max(1);
        self
    }
}
