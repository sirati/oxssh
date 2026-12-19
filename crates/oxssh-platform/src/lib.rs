//! OS-specific platform abstractions for OxSSH:
//!
//! - [`pty`]: Cross-platform async PTY wrapper (`AsyncPty`) with zero-lock
//!   Tokio actor tasks/channels, process-group signaling, and local terminal
//!   raw-mode / `TIOCGWINSZ` helpers.
//! - [`privsep`]: Unix user lookup, OpenSSH-ordered privilege drop (`setgroups`
//!   -> `setgid` -> `setuid`), `close_range`/FD hygiene, `StrictModes` path
//!   verification, `SO_PEERCRED` verification, `0700` private dirs, and
//!   `setsid()` daemon detachment.
//! - [`agent`]: Cross-platform SSH agent client (`SSH_AUTH_SOCK` / Windows
//!   named pipe) and peer-verified `AgentForwardListener`.
//! - [`tunnel`]: Cross-platform async TUN/TAP adapter (`AsyncTunnel`) built on
//!   `tun-rs`.
//! - [`x11`]: X11 `DISPLAY` parser, 128-bit `MIT-MAGIC-COOKIE-1` generator,
//!   local X11 connector, and stdin-safe `xauth` helper.
//! - [`netmon`]: Lightweight cross-platform network interface/route change
//!   watcher triggering QUIC connection migration.
//! - [`ipc`]: Cross-platform local IPC listener and stream (`0600` Unix domain
//!   sockets + `SO_PEERCRED` on Unix, named pipes on Windows).
//!
//! This is the only crate in the OxSSH workspace containing strictly scoped,
//! documented `unsafe` OS syscall wrappers. Zero mutexes or RwLocks are used
//! anywhere in this crate.

pub mod agent;
pub mod inventory;
pub mod ipc;
pub mod netmon;
#[cfg(target_os = "linux")]
pub mod pam;
pub mod privsep;
pub mod pty;
pub mod sys_notices;
pub mod tunnel;
pub mod x11;

pub use agent::{
    AgentForwardGuard, AgentForwardListener, AgentStream, WINDOWS_DEFAULT_AGENT_PIPE,
    connect_local_agent,
};
pub use ipc::{LocalIpcListener, LocalIpcStream};
#[cfg(unix)]
pub use ipc::{set_fd_cloexec, unix_stream_from_inherited_fd};
pub use netmon::{
    ClockJumpDetector, DEFAULT_NETMON_POLL_INTERVAL, DEFAULT_WAKE_JUMP_THRESHOLD,
    NetworkChangeEvent, current_network_fingerprint, probe_route_local_ip,
    spawn_network_change_watcher, spawn_network_change_watcher_with_interval,
    spawn_network_event_watcher, spawn_network_event_watcher_with_config,
};
pub use privsep::{
    UserIdentity, check_private_key_modes, check_strict_modes, close_extra_fds,
    configure_command_user_drop, create_private_dir, current_euid, current_uid,
    detach_daemon_session, drop_privileges, lookup_group_gid,
};
#[cfg(unix)]
pub use privsep::{verify_peer_uid, verify_peer_uid_or_root};
pub use pty::{
    AsyncPty, ForegroundProcessInfo, PtyCommand, PtyControl, RawModeGuard, StdinPollOutcome,
    local_window_size, poll_stdin_readable, spawn_pty,
};
pub use sys_notices::{
    CANCELLED_SHUTDOWN_MESSAGE, DEFAULT_DBUS_SYSTEM_SOCKET, DEFAULT_NOLOGIN_MESSAGE,
    DEFAULT_NOLOGIN_PATHS, DEFAULT_SCHEDULED_SHUTDOWN_PATH, DEFAULT_SYS_NOTICE_POLL_INTERVAL,
    ScheduledShutdown, SystemNoticeEvent, SystemNoticeKind, SystemNoticeMonitorConfig,
    check_nologin_in_paths, check_nologin_message, encode_dbus_add_match_call,
    encode_dbus_hello_call, encode_dbus_login1_bool_signal, format_dbus_auth_external,
    parse_dbus_login1_signal, parse_scheduled_shutdown, spawn_system_notice_monitor,
};
pub use tunnel::{AsyncTunnel, open_tunnel};
pub use x11::{
    X11_AUTH_PROTOCOL, X11_TCP_BASE_PORT, X11Display, X11Endpoint, X11Stream, connect_local_x11,
    format_xauth_add_script, format_xauth_remove_script, generate_mit_magic_cookie, parse_display,
    parse_env_display, validate_mit_magic_cookie, xauth_add, xauth_remove,
};
