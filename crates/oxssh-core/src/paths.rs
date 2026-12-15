//! Cross-platform standard directories for OxSSH client and server state.

use std::path::PathBuf;

/// Current user's home directory (`~` on Unix, `%USERPROFILE%` on Windows).
pub fn home_dir() -> Option<PathBuf> {
    dirs::home_dir()
}

/// User `~/.ssh` directory on Unix and `%USERPROFILE%\.ssh` on Windows.
pub fn ssh_dir() -> PathBuf {
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".ssh")
}

/// User OxSSH config directory (`~/.config/oxssh` or platform equivalent).
pub fn config_dir() -> PathBuf {
    if let Ok(p) = std::env::var("OXSSH_CONFIG_DIR") {
        return PathBuf::from(p);
    }
    dirs::config_dir()
        .unwrap_or_else(|| ssh_dir().join("oxssh"))
        .join("oxssh")
}

/// User OxSSH runtime directory for ControlMaster and session holder IPC sockets.
pub fn runtime_dir() -> PathBuf {
    if let Ok(p) = std::env::var("OXSSH_RUNTIME_DIR") {
        return PathBuf::from(p);
    }
    #[cfg(unix)]
    {
        if let Some(d) = dirs::runtime_dir() {
            return d.join("oxssh");
        }
    }
    dirs::cache_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("oxssh")
}

/// System-wide server configuration directory (`/etc/oxssh` on Unix, `%ProgramData%\oxssh` on Windows).
pub fn system_server_dir() -> PathBuf {
    if let Ok(p) = std::env::var("OXSSHD_CONFIG_DIR") {
        return PathBuf::from(p);
    }
    #[cfg(unix)]
    {
        PathBuf::from("/etc/oxssh")
    }
    #[cfg(windows)]
    {
        std::env::var("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"))
            .join("oxssh")
    }
}

/// Default client `known_hosts` path for OpenSSH compatibility.
pub fn openssh_known_hosts() -> PathBuf {
    ssh_dir().join("known_hosts")
}

/// OxSSH's own `known_hosts` path so we never unexpectedly corrupt OpenSSH's file unless configured.
pub fn oxssh_known_hosts() -> PathBuf {
    config_dir().join("known_hosts")
}
