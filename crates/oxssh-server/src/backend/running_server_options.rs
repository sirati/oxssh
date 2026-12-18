use super::*;

/// Options for starting an in-process or standalone [`RunningServer`].
#[derive(Clone)]
pub struct RunningServerOptions {
    pub config: ServerConfig,
    pub host_keys: Vec<HostKeyPair>,
    pub data_dir: PathBuf,
    pub sessions_dir: PathBuf,
    pub single_user: bool,
    pub strict_modes: bool,
    pub use_subprocess_holders: bool,
    pub holder_executable: Option<PathBuf>,
    pub auth_overrides: ServerAuthOverrides,
    pub system_notice_config: SystemNoticeMonitorConfig,
}

impl RunningServerOptions {
    /// Convenience constructor for a single host key with sensible defaults.
    pub fn new(
        config: ServerConfig,
        host_key: HostKeyPair,
        data_dir: PathBuf,
        sessions_dir: PathBuf,
    ) -> Self {
        Self {
            config,
            host_keys: vec![host_key],
            data_dir,
            sessions_dir,
            single_user: false,
            strict_modes: true,
            use_subprocess_holders: false,
            holder_executable: None,
            auth_overrides: ServerAuthOverrides::default(),
            system_notice_config: SystemNoticeMonitorConfig::default(),
        }
    }
}
