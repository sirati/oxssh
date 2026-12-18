use super::*;

impl fmt::Display for TunnelDeviceSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fmt_unit = |u: Option<u32>| match u {
            Some(n) => n.to_string(),
            None => "any".to_string(),
        };
        write!(f, "{}:{}", fmt_unit(self.local), fmt_unit(self.remote))
    }
}

/// `ObscureKeystrokeTiming` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ObscureKeystrokeTiming {
    No,
    #[default]
    Yes,
    IntervalMs(u32),
}

impl fmt::Display for ObscureKeystrokeTiming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes => f.write_str("yes"),
            Self::IntervalMs(ms) => write!(f, "interval:{ms}"),
        }
    }
}

/// `SessionType` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SessionType {
    None,
    Subsystem,
    #[default]
    Default,
}

impl fmt::Display for SessionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Subsystem => "subsystem",
            Self::Default => "default",
        })
    }
}

/// `LogLevel` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LogLevel {
    Quiet,
    Fatal,
    Error,
    #[default]
    Info,
    Verbose,
    Debug,
    Debug1,
    Debug2,
    Debug3,
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Quiet => "QUIET",
            Self::Fatal => "FATAL",
            Self::Error => "ERROR",
            Self::Info => "INFO",
            Self::Verbose => "VERBOSE",
            Self::Debug => "DEBUG",
            Self::Debug1 => "DEBUG1",
            Self::Debug2 => "DEBUG2",
            Self::Debug3 => "DEBUG3",
        })
    }
}

/// `AddKeysToAgent` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AddKeysToAgent {
    #[default]
    No,
    Yes,
    Ask,
    Confirm,
    ConfirmTimeout(u64),
    Timeout(u64),
}

impl fmt::Display for AddKeysToAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes => f.write_str("yes"),
            Self::Ask => f.write_str("ask"),
            Self::Confirm => f.write_str("confirm"),
            Self::ConfirmTimeout(s) => write!(f, "confirm {s}"),
            Self::Timeout(s) => write!(f, "{s}"),
        }
    }
}
