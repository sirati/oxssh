use super::*;

impl fmt::Debug for IssuedChallengeWire {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedChallengeWire")
            .field("challenge_id", &self.challenge_id)
            .field("challenge_secret", &"[REDACTED]")
            .field("server_eph_x25519_pub", &self.server_eph_x25519_pub)
            .finish()
    }
}

impl Drop for IssuedChallengeWire {
    fn drop(&mut self) {
        self.challenge_secret.zeroize();
    }
}

/// Summary metadata for a live detached session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: SessionId,
    pub name: Option<String>,
    pub attached: bool,
    pub idle_secs: u64,
    pub command: String,
}

/// Category of server-originated system broadcast notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SystemNoticeKind {
    Shutdown,
    Reboot,
    Sleep,
    Hibernate,
    Resume,
    Wall,
    NoLogin,
    General,
}

impl SystemNoticeKind {
    /// Short lowercase display label used in client broadcast headers.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::Reboot => "reboot",
            Self::Sleep => "sleep",
            Self::Hibernate => "hibernate",
            Self::Resume => "resume",
            Self::Wall => "wall",
            Self::NoLogin => "nologin",
            Self::General => "notice",
        }
    }
}

impl fmt::Display for SystemNoticeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured system broadcast event produced by OS power/shutdown/wall monitors
/// and delivered over `oxssh/1` and `SSH-2.0` connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemNoticeEvent {
    pub kind: SystemNoticeKind,
    pub message: String,
    pub scheduled_unix_secs: Option<u64>,
}

impl SystemNoticeEvent {
    /// Create an immediate system notice without a scheduled deadline.
    pub fn new(kind: SystemNoticeKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            scheduled_unix_secs: None,
        }
    }

    /// Attach a scheduled Unix timestamp (in seconds since epoch).
    pub fn with_scheduled_unix_secs(mut self, unix_secs: u64) -> Self {
        self.scheduled_unix_secs = Some(unix_secs);
        self
    }
}
