//! Cross-platform OS system power, shutdown, nologin, and sleep/wake notice monitor.
//!
//! Pure Rust, zero locks, zero `unsafe` code:
//! - **Linux `systemd-logind` D-Bus monitor**: connects directly to
//!   `/run/dbus/system_bus_socket` with minimal pure-Rust D-Bus SASL + binary wire
//!   framing (`AUTH EXTERNAL`, `BEGIN`, `Hello`, `AddMatch` for
//!   `org.freedesktop.login1.Manager`) and translates `PrepareForShutdown(true)`,
//!   `PrepareForSleep(true)`, and `PrepareForSleep(false)` into [`SystemNoticeEvent`].
//!   Gracefully no-ops when the socket is absent or unavailable.
//! - **Scheduled shutdown watcher**: watches `/run/systemd/shutdown/scheduled`
//!   (or a configured path) for `USEC=`, `MODE=`, and `WALL_MESSAGE=`, emitting
//!   notices on schedule/change and `"Scheduled shutdown has been cancelled."` when
//!   removed before its deadline.
//! - **`/run/nologin` & `/etc/nologin`**: provides [`check_nologin_message`] for
//!   denying non-root logins with the nologin message and emits [`SystemNoticeKind::NoLogin`]
//!   when a nologin file appears or changes.
//! - **Cross-platform wake detection**: detects suspend/hibernate resume via
//!   [`ClockJumpDetector`] monotonic vs wall-clock drift on macOS, Linux, and Windows.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use oxssh_proto::{SystemNoticeEvent, SystemNoticeKind};
use tokio::sync::mpsc;

use crate::netmon::{ClockJumpDetector, DEFAULT_WAKE_JUMP_THRESHOLD};

/// Default systemd system D-Bus Unix domain socket path on Linux.
pub const DEFAULT_DBUS_SYSTEM_SOCKET: &str = "/run/dbus/system_bus_socket";

/// Default systemd scheduled shutdown metadata file on Linux.
pub const DEFAULT_SCHEDULED_SHUTDOWN_PATH: &str = "/run/systemd/shutdown/scheduled";

/// Default Unix nologin file paths checked in order (matching OpenSSH `sshd`).
pub const DEFAULT_NOLOGIN_PATHS: &[&str] = &["/run/nologin", "/etc/nologin"];

/// Fallback message returned when a nologin file exists but is empty.
pub const DEFAULT_NOLOGIN_MESSAGE: &str =
    "System is going down. Unprivileged users are not permitted to log in at this time.";

/// Broadcast message emitted when a scheduled shutdown is cancelled before its deadline.
pub const CANCELLED_SHUTDOWN_MESSAGE: &str = "Scheduled shutdown has been cancelled.";

/// Default polling interval for scheduled shutdown, nologin, and clock-jump checks.
pub const DEFAULT_SYS_NOTICE_POLL_INTERVAL: Duration = Duration::from_secs(1);

#[cfg(unix)]
const DBUS_MATCH_LOGIN1_SIGNALS: &str = "type='signal',interface='org.freedesktop.login1.Manager'";
const DBUS_MAX_FIELDS_BYTES: usize = 64 * 1024;
const DBUS_MAX_BODY_BYTES: usize = 256 * 1024;
const RESUME_DEDUP_WINDOW: Duration = Duration::from_secs(5);

/// Configuration for [`spawn_system_notice_monitor`].
#[derive(Debug, Clone)]
pub struct SystemNoticeMonitorConfig {
    /// Path to the `systemd-logind` D-Bus system socket (`None` disables D-Bus monitoring).
    pub dbus_socket_path: Option<PathBuf>,
    /// Path to systemd's scheduled shutdown file (`None` disables scheduled shutdown watching).
    pub scheduled_shutdown_path: Option<PathBuf>,
    /// Nologin file paths to watch for appearance/changes (checked in priority order).
    pub nologin_paths: Vec<PathBuf>,
    /// Polling interval for file watchers and clock-jump wake detection.
    pub poll_interval: Duration,
    /// Enable monotonic-vs-wall clock-jump wake detection (macOS/Linux/Windows).
    pub detect_clock_jump: bool,
    /// Drift threshold for clock-jump wake detection.
    pub clock_jump_threshold: Duration,
    /// Output channel capacity.
    pub channel_capacity: usize,
}

/// Parsed representation of `/run/systemd/shutdown/scheduled`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduledShutdown {
    /// Scheduled execution time in whole seconds since Unix epoch (`USEC / 1_000_000`).
    pub unix_secs: u64,
    /// Raw shutdown mode (e.g. `"poweroff"`, `"reboot"`, `"halt"`, `"kexec"`).
    pub mode: String,
    /// Optional operator wall message (`WALL_MESSAGE=`).
    pub wall_message: Option<String>,
}

#[cfg(test)]
mod tests;

mod scheduled_shutdown;
pub use scheduled_shutdown::*;
mod system_notice_monitor;
pub use system_notice_monitor::*;
mod dbus;
pub use dbus::*;
#[cfg(unix)]
mod dbus_support;
#[cfg(unix)]
use dbus_support::*;
