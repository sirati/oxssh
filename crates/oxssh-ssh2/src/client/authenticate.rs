use super::*;

impl Ssh2Client {
    /// Run the full OpenSSH authentication sequence (explicit identity files & matching
    /// agent keys -> generic agent keys -> kbd-interactive -> password).
    pub async fn authenticate(&self, auth: &Ssh2AuthConfig) -> Result<AuthSummary> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticateSequence {
                config: Box::new(auth.clone()),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped auth reply".into()))?
    }

    /// Attempt `"none"` authentication.
    pub async fn authenticate_none(&self, user: &str) -> Result<AuthOutcome> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticateNone {
                user: user.to_owned(),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Authenticate with a password.
    pub async fn authenticate_password(&self, user: &str, password: &str) -> Result<AuthOutcome> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticatePassword {
                user: user.to_owned(),
                password: Zeroizing::new(password.to_owned()),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Authenticate with an in-memory private key and optional OpenSSH user certificate.
    pub async fn authenticate_private_key(
        &self,
        user: &str,
        private_key: PrivateKey,
        certificate: Option<Certificate>,
    ) -> Result<AuthOutcome> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticatePrivateKey {
                user: user.to_owned(),
                credentials: Box::new((private_key, certificate)),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Authenticate via an SSH agent (with `session-bind@openssh.com` when supported).
    pub async fn authenticate_agent(
        &self,
        user: &str,
        spec: AgentConnectSpec,
        filter_keys: Option<Vec<PublicKey>>,
    ) -> Result<AuthOutcome> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticateAgent {
                user: user.to_owned(),
                spec,
                filter_keys,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Authenticate using `keyboard-interactive`.
    pub async fn authenticate_keyboard_interactive(
        &self,
        user: &str,
        submethods: Option<String>,
        callback: KbdInteractiveCallback,
    ) -> Result<AuthOutcome> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticateKbdInteractive {
                user: user.to_owned(),
                submethods,
                callback,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }
}
