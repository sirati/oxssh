use super::*;

/// Default Windows OpenSSH agent named pipe path.
#[cfg(windows)]
pub const DEFAULT_WINDOWS_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Boxed async stream for SSH agent communication.
pub type BoxAgentStream = Box<dyn AgentStream + Send + Unpin + 'static>;

/// Async callback invoked when `HostKeyPolicy::Ask` encounters an unknown host key.
/// Returns `true` if the user approves connecting (and persisting the key).
pub type HostKeyPromptFn =
    Arc<dyn Fn(HostKeyPromptInfo) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Async callback invoked to obtain a passphrase for an encrypted private key file.
pub type PassphraseCallback = Arc<
    dyn Fn(PathBuf) -> Pin<Box<dyn Future<Output = Option<Zeroizing<String>>> + Send>>
        + Send
        + Sync,
>;

/// Async callback invoked to obtain a password for `password` authentication.
pub type PasswordCallback = Arc<
    dyn Fn(String, String) -> Pin<Box<dyn Future<Output = Option<Zeroizing<String>>> + Send>>
        + Send
        + Sync,
>;

/// Async callback invoked for `keyboard-interactive` authentication prompts.
pub type KbdInteractiveCallback = Arc<
    dyn Fn(KbdInteractiveChallenge) -> Pin<Box<dyn Future<Output = Option<Vec<String>>> + Send>>
        + Send
        + Sync,
>;

/// Async factory for custom SSH agent streams (used for testing or embedded agents).
pub type CustomAgentConnector =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<BoxAgentStream>> + Send>> + Send + Sync>;

/// Information presented to the user when prompting for an unknown host key.
#[derive(Debug, Clone)]
pub struct HostKeyPromptInfo {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub public_key: PublicKey,
}

/// Prompt details delivered during `keyboard-interactive` authentication.
#[derive(Debug, Clone)]
pub struct KbdInteractivePrompt {
    pub prompt: String,
    pub echo: bool,
}

/// Challenge batch sent by the server during `keyboard-interactive` authentication.
#[derive(Debug, Clone)]
pub struct KbdInteractiveChallenge {
    pub name: String,
    pub instructions: String,
    pub prompts: Vec<KbdInteractivePrompt>,
}

/// How to connect to the local SSH agent.
#[derive(Clone)]
pub enum AgentConnectSpec {
    /// Use `SSH_AUTH_SOCK` on Unix or the standard OpenSSH named pipe on Windows.
    Env,
    /// Connect to an explicit Unix domain socket path or Windows named pipe path.
    Path(PathBuf),
    /// Use a custom async stream factory (useful for in-memory / embedded agents).
    Custom(CustomAgentConnector),
}

impl fmt::Debug for AgentConnectSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Env => f.write_str("AgentConnectSpec::Env"),
            Self::Path(p) => f.debug_tuple("AgentConnectSpec::Path").field(p).finish(),
            Self::Custom(_) => f.write_str("AgentConnectSpec::Custom(<fn>)"),
        }
    }
}
