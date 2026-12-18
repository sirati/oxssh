use super::*;

/// Negotiated protocol capabilities bitmap / flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Capabilities {
    pub zstd_compression: bool,
    pub adaptive_redundancy: bool,
    pub udp_forwarding: bool,
    pub session_persistence: bool,
    pub keystroke_chaff: bool,
    pub post_quantum_kex: bool,
    /// Double-sided virtual terminal screen diffs (server ALWAYS supports it; client OFF by default).
    pub screen_diff: bool,
    /// Opt-in Bash/Zsh server-side probing & local readline assist (server ALWAYS supports it; client OFF by default).
    pub shell_assist: bool,
    /// Opt-in nested OxSSH / tmux ANSI extension relay (requires BOTH outer and inner opt-in; client OFF by default).
    pub nested_passthrough: bool,
    /// Dual-stack IPv4+IPv6 / multi-target multipath group bonding & adaptive split-tunneling.
    pub multipath: bool,
}

impl Capabilities {
    /// Server-side capabilities: advertises support for all features including opt-in ones.
    pub fn all() -> Self {
        Self {
            zstd_compression: true,
            adaptive_redundancy: true,
            udp_forwarding: true,
            session_persistence: true,
            keystroke_chaff: true,
            post_quantum_kex: true,
            screen_diff: true,
            shell_assist: true,
            nested_passthrough: true,
            multipath: true,
        }
    }

    /// Client-side default capabilities: opt-in interactive features (`screen_diff`,
    /// `shell_assist`, `nested_passthrough`) are strictly OFF unless explicitly enabled.
    pub fn client_default() -> Self {
        Self {
            zstd_compression: true,
            adaptive_redundancy: true,
            udp_forwarding: true,
            session_persistence: true,
            keystroke_chaff: true,
            post_quantum_kex: true,
            screen_diff: false,
            shell_assist: false,
            nested_passthrough: false,
            multipath: true,
        }
    }

    /// Logical intersection of client and server capabilities.
    pub fn intersect(self, other: Self) -> Self {
        Self {
            zstd_compression: self.zstd_compression && other.zstd_compression,
            adaptive_redundancy: self.adaptive_redundancy && other.adaptive_redundancy,
            udp_forwarding: self.udp_forwarding && other.udp_forwarding,
            session_persistence: self.session_persistence && other.session_persistence,
            keystroke_chaff: self.keystroke_chaff && other.keystroke_chaff,
            post_quantum_kex: self.post_quantum_kex && other.post_quantum_kex,
            screen_diff: self.screen_diff && other.screen_diff,
            shell_assist: self.shell_assist && other.shell_assist,
            nested_passthrough: self.nested_passthrough && other.nested_passthrough,
            multipath: self.multipath && other.multipath,
        }
    }
}

/// Supported authentication methods on `oxssh/1`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMethodPayload {
    /// OpenSSH public key or OpenSSH user certificate signature bound to the TLS exporter secret.
    PublicKey {
        public_key_openssh: String,
        certificate_openssh: Option<String>,
        signature_blob: Vec<u8>,
    },
    /// Probe whether the server would accept a key before prompting FIDO2 touch / passphrase.
    PublicKeyProbe {
        public_key_openssh: String,
        certificate_openssh: Option<String>,
    },
    /// Password authentication (only when enabled on server).
    Password { password: String },
    /// Keyboard-interactive / PAM / TOTP response.
    KeyboardInteractiveResponse { responses: Vec<String> },
    /// Resume an existing persistent session via its 256-bit secret.
    SessionResume {
        session_id: SessionId,
        resume_secret: ResumeSecret,
    },
}

// Protocol error paths may log unexpected frames. Keep all contents private,
// including newly added fields on existing variants.
impl fmt::Debug for AuthMethodPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PublicKey { .. } => "PublicKey",
            Self::PublicKeyProbe { .. } => "PublicKeyProbe",
            Self::Password { .. } => "Password",
            Self::KeyboardInteractiveResponse { .. } => "KeyboardInteractiveResponse",
            Self::SessionResume { .. } => "SessionResume",
        })
    }
}
