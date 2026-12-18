use super::*;

/// `CanonicalizeHostname` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CanonicalizeHostname {
    #[default]
    No,
    Yes,
    Always,
}

impl fmt::Display for CanonicalizeHostname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::Always => "always",
        })
    }
}

/// `IdentityAgent` setting.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum IdentityAgent {
    #[default]
    Default,
    Disabled,
    SshAuthSock,
    Path(PathBuf),
}

impl fmt::Display for IdentityAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("default"),
            Self::Disabled => f.write_str("none"),
            Self::SshAuthSock => f.write_str("SSH_AUTH_SOCK"),
            Self::Path(p) => write!(f, "{}", p.display()),
        }
    }
}

/// `ForwardAgent` setting (`no`, `yes`, socket path, or `$ENV`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ForwardAgent {
    #[default]
    No,
    Yes,
    Path(PathBuf),
    EnvVar(String),
}

impl fmt::Display for ForwardAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes => f.write_str("yes"),
            Self::Path(p) => write!(f, "{}", p.display()),
            Self::EnvVar(v) => write!(f, "${v}"),
        }
    }
}

/// `RequestTTY` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RequestTty {
    No,
    Yes,
    Force,
    #[default]
    Auto,
}

impl fmt::Display for RequestTty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::Force => "force",
            Self::Auto => "auto",
        })
    }
}

/// `StrictHostKeyChecking` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum StrictHostKeyChecking {
    Yes,
    No,
    #[default]
    Ask,
    AcceptNew,
    Off,
}

impl fmt::Display for StrictHostKeyChecking {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Ask => "ask",
            Self::AcceptNew => "accept-new",
            Self::Off => "off",
        })
    }
}

/// `ControlMaster` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ControlMaster {
    #[default]
    No,
    Yes,
    Ask,
    Auto,
    AutoAsk,
}

impl fmt::Display for ControlMaster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::Ask => "ask",
            Self::Auto => "auto",
            Self::AutoAsk => "autoask",
        })
    }
}

/// `ControlPersist` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ControlPersist {
    #[default]
    No,
    Yes,
    Seconds(u64),
}

impl fmt::Display for ControlPersist {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes => f.write_str("yes"),
            Self::Seconds(s) => write!(f, "{s}"),
        }
    }
}
