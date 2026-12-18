use super::*;

impl Default for SystemNoticeMonitorConfig {
    fn default() -> Self {
        #[cfg(target_os = "linux")]
        let dbus_socket_path = Some(PathBuf::from(DEFAULT_DBUS_SYSTEM_SOCKET));
        #[cfg(not(target_os = "linux"))]
        let dbus_socket_path = None;

        #[cfg(target_os = "linux")]
        let scheduled_shutdown_path = Some(PathBuf::from(DEFAULT_SCHEDULED_SHUTDOWN_PATH));
        #[cfg(not(target_os = "linux"))]
        let scheduled_shutdown_path = None;

        #[cfg(unix)]
        let nologin_paths = DEFAULT_NOLOGIN_PATHS.iter().map(PathBuf::from).collect();
        #[cfg(not(unix))]
        let nologin_paths = Vec::new();

        Self {
            dbus_socket_path,
            scheduled_shutdown_path,
            nologin_paths,
            poll_interval: DEFAULT_SYS_NOTICE_POLL_INTERVAL,
            detect_clock_jump: true,
            clock_jump_threshold: DEFAULT_WAKE_JUMP_THRESHOLD,
            channel_capacity: 64,
        }
    }
}

impl SystemNoticeMonitorConfig {
    /// Configuration with all host OS monitors disabled (useful for isolated tests
    /// that inject synthetic notices or configure explicit temp paths).
    pub fn disabled() -> Self {
        Self {
            dbus_socket_path: None,
            scheduled_shutdown_path: None,
            nologin_paths: Vec::new(),
            poll_interval: DEFAULT_SYS_NOTICE_POLL_INTERVAL,
            detect_clock_jump: false,
            clock_jump_threshold: DEFAULT_WAKE_JUMP_THRESHOLD,
            channel_capacity: 64,
        }
    }
}

/// Check whether a nologin file exists and return the message to present to non-root users.
///
/// When `path_override` is `Some(path)`, checks only that file; otherwise checks
/// `/run/nologin` followed by `/etc/nologin` on Unix (returns `None` on Windows).
pub fn check_nologin_message(path_override: Option<&Path>) -> Option<String> {
    if let Some(path) = path_override {
        return read_nologin_file(path);
    }
    #[cfg(unix)]
    {
        for raw in DEFAULT_NOLOGIN_PATHS {
            if let Some(msg) = read_nologin_file(Path::new(raw)) {
                return Some(msg);
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// Check an explicit ordered list of candidate nologin paths, returning the first
/// existing file's message (or [`DEFAULT_NOLOGIN_MESSAGE`] if the file is empty).
pub fn check_nologin_in_paths(paths: &[PathBuf]) -> Option<String> {
    for path in paths {
        if let Some(msg) = read_nologin_file(path) {
            return Some(msg);
        }
    }
    None
}

pub(super) fn read_nologin_file(path: &Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(content) => {
            let trimmed = content.trim();
            if trimmed.is_empty() {
                Some(DEFAULT_NOLOGIN_MESSAGE.to_owned())
            } else {
                Some(trimmed.to_owned())
            }
        }
        Err(_) => None,
    }
}

impl ScheduledShutdown {
    /// Map systemd's `MODE=` string onto [`SystemNoticeKind`].
    pub fn notice_kind(&self) -> SystemNoticeKind {
        match self.mode.trim().to_ascii_lowercase().as_str() {
            "reboot" | "kexec" | "dry-reboot" | "dry-kexec" => SystemNoticeKind::Reboot,
            _ => SystemNoticeKind::Shutdown,
        }
    }

    /// Format a human-readable broadcast message for this scheduled shutdown.
    pub fn to_notice_event(&self, now_unix_secs: u64) -> SystemNoticeEvent {
        let kind = self.notice_kind();
        let mode_lower = self.mode.trim().to_ascii_lowercase();
        let action = match mode_lower.as_str() {
            "reboot" | "dry-reboot" => "reboot",
            "kexec" | "dry-kexec" => "kexec reboot",
            "halt" | "dry-halt" => "halt",
            "poweroff" | "dry-poweroff" | "" => "shutdown",
            other => other,
        };
        let timing = if self.unix_secs > now_unix_secs {
            let rem = self.unix_secs - now_unix_secs;
            if rem >= 60 {
                let mins = rem / 60;
                let secs = rem % 60;
                if secs == 0 {
                    format!("in {mins}m")
                } else {
                    format!("in {mins}m {secs}s")
                }
            } else {
                format!("in {rem}s")
            }
        } else {
            "NOW".to_owned()
        };

        let message = match self.wall_message.as_deref().map(str::trim) {
            Some(wall) if !wall.is_empty() => {
                format!("System {action} scheduled ({timing}): {wall}")
            }
            _ => format!("System {action} scheduled ({timing})."),
        };

        SystemNoticeEvent {
            kind,
            message,
            scheduled_unix_secs: Some(self.unix_secs),
        }
    }
}

/// Parse systemd's `/run/systemd/shutdown/scheduled` key-value content.
pub fn parse_scheduled_shutdown(content: &str) -> Option<ScheduledShutdown> {
    let mut usec: Option<u64> = None;
    let mut mode: Option<String> = None;
    let mut wall_message: Option<String> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        match key.trim() {
            "USEC" => {
                if let Ok(v) = val.trim().parse::<u64>() {
                    usec = Some(v);
                }
            }
            "MODE" => {
                let m = unescape_systemd_env_value(val.trim());
                if !m.is_empty() {
                    mode = Some(m);
                }
            }
            "WALL_MESSAGE" => {
                let w = unescape_systemd_env_value(val.trim());
                if !w.is_empty() {
                    wall_message = Some(w);
                }
            }
            _ => {}
        }
    }

    let unix_secs = usec? / 1_000_000;
    Some(ScheduledShutdown {
        unix_secs,
        mode: mode.unwrap_or_else(|| "poweroff".to_owned()),
        wall_message,
    })
}

pub(super) fn unescape_systemd_env_value(raw: &str) -> String {
    let unquoted = if (raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2)
        || (raw.starts_with('\'') && raw.ends_with('\'') && raw.len() >= 2)
    {
        &raw[1..raw.len() - 1]
    } else {
        raw
    };

    let mut out = String::with_capacity(unquoted.len());
    let mut chars = unquoted.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('\'') => out.push('\''),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

pub(super) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
