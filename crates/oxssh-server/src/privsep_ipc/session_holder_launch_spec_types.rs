use super::*;

// ============================================================================
// Detached `--session-holder` Subprocess Protocol & Spawner
// ============================================================================

/// Launch specification written over stdin to `oxsshd --session-holder`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHolderLaunchSpec {
    pub session_id: SessionId,
    pub resume_secret: ResumeSecret,
    pub name: Option<String>,
    pub username: String,
    pub command: SpawnCommandSpec,
    pub pty: Option<SpawnPtySpec>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
    pub idle_timeout_secs: u64,
    pub ring_capacity: usize,
    pub account: UserAccountSummary,
    pub expected_peer_uid: Option<u32>,
    #[serde(default)]
    pub enable_direct_survival: bool,
    #[serde(default)]
    pub survival_bind_ip: Option<IpAddr>,
    #[serde(default)]
    pub require_post_quantum: bool,
    #[serde(default)]
    pub nested_sock_path: Option<PathBuf>,
    #[serde(default)]
    pub nested_sock_dir: Option<PathBuf>,
}

/// Ready acknowledgment written back on stdout by `oxsshd --session-holder`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHolderReady {
    pub ok: bool,
    pub session_id: SessionId,
    pub ipc_path: Option<PathBuf>,
    #[serde(default)]
    pub direct_endpoint: Option<DirectSurvivalEndpoint>,
    pub error: Option<String>,
}
