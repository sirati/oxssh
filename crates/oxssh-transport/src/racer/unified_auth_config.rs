use super::*;

impl UnifiedAuthConfig {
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
            ssh3_bearer_token: None,
            session_resume: None,
            forward_grant: None,
            resume_host_fingerprint: None,
            batch_mode: false,
        }
    }

    pub fn with_private_key(username: impl Into<String>, private_key: ssh_key::PrivateKey) -> Self {
        let mut cfg = Self::new(username);
        cfg.password_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.in_memory_keys.push(InMemoryIdentity::key(private_key));
        cfg
    }

    pub fn with_certificate(
        username: impl Into<String>,
        private_key: ssh_key::PrivateKey,
        certificate: ssh_key::Certificate,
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

    pub fn from_resolved(resolved: &ResolvedHostConfig) -> Self {
        let ssh2 = Ssh2AuthConfig::from_resolved(resolved);
        Self {
            username: ssh2.username,
            pubkey_auth: ssh2.pubkey_auth,
            try_agent: ssh2.try_agent,
            agent: ssh2.agent,
            identities_only: ssh2.identities_only,
            in_memory_keys: Vec::new(),
            identity_files: ssh2.identity_files,
            certificate_files: ssh2.certificate_files,
            passphrase_provider: None,
            password_auth: ssh2.password_auth,
            password: None,
            password_provider: None,
            kbd_interactive_auth: ssh2.kbd_interactive_auth,
            kbd_interactive_handler: None,
            ssh3_bearer_token: None,
            session_resume: None,
            forward_grant: None,
            resume_host_fingerprint: None,
            batch_mode: ssh2.batch_mode,
        }
    }

    pub fn to_ox_auth_config(&self) -> OxAuthConfig {
        OxAuthConfig {
            username: self.username.clone(),
            pubkey_auth: self.pubkey_auth,
            try_agent: self.try_agent,
            agent: self.agent.clone(),
            identities_only: self.identities_only,
            in_memory_keys: self.in_memory_keys.clone(),
            identity_files: self.identity_files.clone(),
            certificate_files: self.certificate_files.clone(),
            passphrase_provider: self.passphrase_provider.clone(),
            password_auth: self.password_auth,
            password: self.password.clone(),
            password_provider: self.password_provider.clone(),
            kbd_interactive_auth: self.kbd_interactive_auth,
            kbd_interactive_handler: self.kbd_interactive_handler.clone(),
            session_resume: self.session_resume.clone(),
            forward_grant: self.forward_grant.clone(),
            resume_host_fingerprint: self.resume_host_fingerprint.clone(),
            batch_mode: self.batch_mode,
        }
    }

    pub fn to_ssh2_auth_config(&self) -> Ssh2AuthConfig {
        Ssh2AuthConfig {
            username: self.username.clone(),
            pubkey_auth: self.pubkey_auth,
            try_agent: self.try_agent,
            agent: self.agent.clone(),
            identities_only: self.identities_only,
            in_memory_keys: self.in_memory_keys.clone(),
            identity_files: self.identity_files.clone(),
            certificate_files: self.certificate_files.clone(),
            passphrase_provider: self.passphrase_provider.clone(),
            password_auth: self.password_auth,
            password: self.password.clone(),
            password_provider: self.password_provider.clone(),
            kbd_interactive_auth: self.kbd_interactive_auth,
            kbd_interactive_submethods: None,
            kbd_interactive_handler: self.kbd_interactive_handler.clone(),
            allow_none_auth: false,
            batch_mode: self.batch_mode,
        }
    }

    pub fn to_ssh3_client_auth(&self) -> Result<Ssh3ClientAuth> {
        if let Some(ref token) = self.ssh3_bearer_token {
            return Ok(Ssh3ClientAuth::BearerToken((**token).clone()));
        }
        if self.pubkey_auth {
            if let Some(first) = self.in_memory_keys.first() {
                return Ok(Ssh3ClientAuth::public_key(first.private_key.clone()));
            }
            for path in &self.identity_files {
                if path.exists()
                    && let Ok(key) = load_private_key(path, None)
                {
                    return Ok(Ssh3ClientAuth::public_key(key));
                }
            }
        }
        if self.password_auth
            && let Some(ref pw) = self.password
        {
            return Ok(Ssh3ClientAuth::Password((**pw).clone()));
        }
        Err(OxError::AuthFailed(
            "no compatible SSH3 authentication credential (key, password, or bearer token) available"
                .into(),
        ))
    }
}
