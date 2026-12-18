use super::*;

impl FromStr for ShellInitKind {
    type Err = OxError;

    fn from_str(s: &str) -> Result<Self> {
        parse_shell_init_kind(s)
    }
}

impl fmt::Display for ShellInitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
        })
    }
}

/// Parse a `shell-init` shell name (`bash` or `zsh`).
pub fn parse_shell_init_kind(raw: &str) -> Result<ShellInitKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bash" => Ok(ShellInitKind::Bash),
        "zsh" => Ok(ShellInitKind::Zsh),
        other => Err(OxError::Config(format!(
            "unsupported shell '{other}' for shell-init (expected bash|zsh)"
        ))),
    }
}

impl FromStr for CompletionShell {
    type Err = OxError;

    fn from_str(s: &str) -> Result<Self> {
        parse_completion_shell(s)
    }
}

impl fmt::Display for CompletionShell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
        })
    }
}

/// Parse a `--completions` shell name (`bash`, `zsh`, or `fish`).
pub fn parse_completion_shell(raw: &str) -> Result<CompletionShell> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bash" => Ok(CompletionShell::Bash),
        "zsh" => Ok(CompletionShell::Zsh),
        "fish" => Ok(CompletionShell::Fish),
        other => Err(OxError::Config(format!(
            "unsupported shell '{other}' for --completions (expected bash|zsh|fish)"
        ))),
    }
}

impl FromStr for ControlCommand {
    type Err = OxError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "check" => Ok(Self::Check),
            "forward" => Ok(Self::Forward),
            "cancel" => Ok(Self::Cancel),
            "exit" => Ok(Self::Exit),
            "stop" => Ok(Self::Stop),
            other => Err(OxError::Config(format!(
                "unsupported ControlMaster command '-O {other}' (expected check|forward|cancel|exit|stop)"
            ))),
        }
    }
}

impl fmt::Display for ControlCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Check => "check",
            Self::Forward => "forward",
            Self::Cancel => "cancel",
            Self::Exit => "exit",
            Self::Stop => "stop",
        })
    }
}
