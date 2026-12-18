use super::*;

pub(super) fn format_transport_mode(mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::Auto => "auto",
        TransportMode::Quic => "quic",
        TransportMode::Ssh3 => "ssh3",
        TransportMode::Ssh2Tcp => "ssh2",
        TransportMode::QuicOverUdpMux => "udpmux",
    }
}

pub(super) fn default_system_ssh_config_path() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/etc/ssh/ssh_config")
    }
    #[cfg(windows)]
    {
        std::env::var("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"))
            .join("ssh")
            .join("ssh_config")
    }
}
