use super::*;

impl ServerConfig {
    /// Loads server configuration from default locations in precedence order:
    /// 1. `/etc/oxssh/oxsshd.toml` (or `%ProgramData%\oxssh\oxsshd.toml`)
    /// 2. `~/.config/oxssh/oxsshd.toml`
    /// 3. `/etc/ssh/sshd_config` (Unix)
    /// 4. Built-in defaults if none of those files exist.
    pub fn load_default() -> Result<Self> {
        Self::load_default_with_algorithms().map(|(cfg, _)| cfg)
    }

    /// Load the default configuration, retaining SSH2 negotiation directives separately.
    pub fn load_default_with_algorithms() -> Result<(Self, BTreeMap<String, String>)> {
        let system_toml = paths::system_server_dir().join("oxsshd.toml");
        if system_toml.is_file() {
            return Self::load_file_with_algorithms(&system_toml);
        }
        let user_toml = paths::config_dir().join("oxsshd.toml");
        if user_toml.is_file() {
            return Self::load_file_with_algorithms(&user_toml);
        }
        #[cfg(unix)]
        {
            let sshd_cfg = Path::new("/etc/ssh/sshd_config");
            if sshd_cfg.is_file() {
                return Self::load_file_with_algorithms(sshd_cfg);
            }
        }
        Ok((Self::default(), BTreeMap::new()))
    }

    /// Loads either a TOML file (`.toml`) or an OpenSSH `sshd_config` file.
    pub fn load_file(path: &Path) -> Result<Self> {
        Self::load_file_with_algorithms(path).map(|(cfg, _)| cfg)
    }

    /// Parse once so the transport policy and login settings see the same Include files.
    pub fn load_file_with_algorithms(path: &Path) -> Result<(Self, BTreeMap<String, String>)> {
        let is_toml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));
        if is_toml {
            Ok((Self::from_toml_file(path)?, BTreeMap::new()))
        } else {
            Self::from_sshd_config_file_with_algorithms(path)
        }
    }

    /// Loads `ServerConfig` from a TOML file.
    pub fn from_toml_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            OxError::Config(format!(
                "failed to read server TOML config '{}': {e}",
                path.display()
            ))
        })?;
        Self::from_toml_str(&content)
    }

    /// Parses `ServerConfig` from a TOML string.
    pub fn from_toml_str(s: &str) -> Result<Self> {
        toml::from_str(s)
            .map_err(|e| OxError::Config(format!("failed to parse oxsshd TOML config: {e}")))
    }

    /// Loads `ServerConfig` from an OpenSSH `sshd_config` file (including `Include` files).
    pub fn from_sshd_config_file(path: &Path) -> Result<Self> {
        Self::from_sshd_config_file_with_algorithms(path).map(|(cfg, _)| cfg)
    }

    /// Load OpenSSH server settings and the SSH2 transport policy, including drop-ins.
    pub fn from_sshd_config_file_with_algorithms(
        path: &Path,
    ) -> Result<(Self, BTreeMap<String, String>)> {
        let mut parser = SshdConfigParser::default();
        let mut include_stack = Vec::new();
        parser.parse_file(path, &mut include_stack, 0)?;
        parser.finish()
    }

    /// Parses `ServerConfig` from an OpenSSH `sshd_config` string.
    pub fn from_sshd_config_str(s: &str) -> Result<Self> {
        Self::from_sshd_config_str_with_algorithms(s).map(|(cfg, _)| cfg)
    }

    /// Parse OpenSSH server settings and the SSH2 transport policy.
    pub fn from_sshd_config_str_with_algorithms(
        s: &str,
    ) -> Result<(Self, BTreeMap<String, String>)> {
        let mut parser = SshdConfigParser::default();
        let mut include_stack = Vec::new();
        parser.parse_text(s, None, &mut include_stack, 0)?;
        parser.finish()
    }
}
