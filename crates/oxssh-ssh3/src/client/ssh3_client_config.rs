use super::*;

impl fmt::Debug for Ssh3ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh3ClientConfig")
            .field("authority", &self.authority)
            .field("url_path", &"[REDACTED]")
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl Ssh3ClientConfig {
    pub fn new(
        authority: impl Into<String>,
        url_path: impl Into<String>,
        username: impl Into<String>,
        auth: Ssh3ClientAuth,
    ) -> Self {
        Self {
            authority: authority.into(),
            url_path: url_path.into(),
            username: username.into(),
            auth,
            user_agent: SSH3_USER_AGENT.to_owned(),
            max_packet_size: SSH3_DEFAULT_MAX_PACKET_SIZE,
            connect_timeout: DEFAULT_SSH3_CONNECT_TIMEOUT,
        }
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
