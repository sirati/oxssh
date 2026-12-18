use super::*;

/// Output returned by [`execute_control_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlCommandOutput {
    Check(MasterCheckInfo),
    ExitSent,
    StopSent,
    ForwardsAdded(Vec<ActiveForwardInfo>),
    ForwardsCancelled(usize),
}

/// Connectivity & protocol diagnostic report produced by `--doctor`.
#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub host: String,
    pub port: u16,
    pub quic_port: u16,
    pub resolved_addrs: Vec<SocketAddr>,
    pub dns_latency: Option<Duration>,
    pub tcp_reachable: bool,
    pub tcp_rtt: Option<Duration>,
    pub ssh_banner: Option<String>,
    pub udp_bind_ok: bool,
    pub quic_probe_note: String,
    pub agent_available: bool,
    pub identity_checks: Vec<(PathBuf, String)>,
    pub multipath: MultipathMode,
    pub alt_hostnames: Vec<String>,
    pub screen_diff: ScreenDiffMode,
    pub predictive_echo: PredictiveEchoConfigMode,
    pub shell_assist: bool,
    pub nested_terminal_passthrough: bool,
    pub zero_rtt_vault_backend: String,
}
