use super::*;

impl OpenSessionRequest {
    pub fn shell() -> Self {
        Self::default()
    }

    pub fn exec(command: impl Into<String>) -> Self {
        Self {
            command: Some(command.into()),
            ..Self::default()
        }
    }

    pub fn subsystem(name: impl Into<String>) -> Self {
        Self {
            subsystem: Some(name.into()),
            ..Self::default()
        }
    }

    pub fn with_pty(mut self, pty: PtySpec) -> Self {
        self.pty = Some(pty);
        self
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn with_forward_agent(mut self, enabled: bool) -> Self {
        self.forward_agent = enabled;
        self
    }

    pub fn with_subsystem(mut self, subsystem: impl Into<String>) -> Self {
        self.subsystem = Some(subsystem.into());
        self
    }

    pub fn with_app_transport_sock(mut self, sock_path: impl Into<String>) -> Self {
        self.app_transport_sock = Some(sock_path.into());
        self
    }
}
