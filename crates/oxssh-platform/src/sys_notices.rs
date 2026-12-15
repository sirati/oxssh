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
        let nologin_paths = DEFAULT_NOLOGIN_PATHS
            .iter()
            .map(PathBuf::from)
            .collect();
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

fn read_nologin_file(path: &Path) -> Option<String> {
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

fn unescape_systemd_env_value(raw: &str) -> String {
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

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Spawn the lock-free system notice monitor actor.
///
/// The background actor exits cleanly as soon as the returned receiver is dropped.
pub fn spawn_system_notice_monitor(
    cfg: SystemNoticeMonitorConfig,
) -> mpsc::Receiver<SystemNoticeEvent> {
    let cap = cfg.channel_capacity.max(8);
    let (out_tx, out_rx) = mpsc::channel::<SystemNoticeEvent>(cap);

    tokio::spawn(async move {
        let mut dbus_rx: Option<mpsc::Receiver<SystemNoticeEvent>> = None;

        #[cfg(unix)]
        if let Some(ref sock_path) = cfg.dbus_socket_path {
            let (d_tx, d_rx) = mpsc::channel::<SystemNoticeEvent>(32);
            let path = sock_path.clone();
            tokio::spawn(async move {
                run_dbus_logind_monitor(path, d_tx).await;
            });
            dbus_rx = Some(d_rx);
        }

        let poll_dur = cfg.poll_interval.max(Duration::from_millis(50));
        let mut ticker = tokio::time::interval(poll_dur);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        let mut last_scheduled: Option<ScheduledShutdown> = None;
        let mut last_nologin: Option<String> = None;
        let mut clock_detector = if cfg.detect_clock_jump {
            Some(ClockJumpDetector::new(cfg.clock_jump_threshold))
        } else {
            None
        };
        let mut last_resume_emitted: Option<Instant> = None;

        loop {
            tokio::select! {
                biased;

                _ = out_tx.closed() => {
                    tracing::debug!("system notice monitor stopping (receiver dropped)");
                    break;
                }

                maybe_dbus = async {
                    match dbus_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    match maybe_dbus {
                        Some(ev) => {
                            if ev.kind == SystemNoticeKind::Resume {
                                if let Some(prev) = last_resume_emitted
                                    && prev.elapsed() < RESUME_DEDUP_WINDOW
                                {
                                    continue;
                                }
                                last_resume_emitted = Some(Instant::now());
                            }
                            if out_tx.send(ev).await.is_err() {
                                break;
                            }
                        }
                        None => {
                            dbus_rx = None;
                        }
                    }
                }

                _ = ticker.tick() => {
                    // 1. Scheduled shutdown file watcher.
                    if let Some(ref sched_path) = cfg.scheduled_shutdown_path {
                        match std::fs::read_to_string(sched_path) {
                            Ok(content) => {
                                if let Some(parsed) = parse_scheduled_shutdown(&content)
                                    && last_scheduled.as_ref() != Some(&parsed)
                                {
                                    let ev = parsed.to_notice_event(current_unix_secs());
                                    last_scheduled = Some(parsed);
                                    if out_tx.send(ev).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                if let Some(prev) = last_scheduled.take() {
                                    let now = current_unix_secs();
                                    if now < prev.unix_secs {
                                        let ev = SystemNoticeEvent::new(
                                            SystemNoticeKind::General,
                                            CANCELLED_SHUTDOWN_MESSAGE,
                                        );
                                        if out_tx.send(ev).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            Err(_) => {}
                        }
                    }

                    // 2. `/run/nologin` & `/etc/nologin` appearance watcher.
                    if !cfg.nologin_paths.is_empty() {
                        let current = check_nologin_in_paths(&cfg.nologin_paths);
                        if current != last_nologin {
                            if let Some(ref msg) = current {
                                let ev = SystemNoticeEvent::new(
                                    SystemNoticeKind::NoLogin,
                                    msg.clone(),
                                );
                                if out_tx.send(ev).await.is_err() {
                                    break;
                                }
                            }
                            last_nologin = current;
                        }
                    }

                    // 3. Cross-platform monotonic vs wall-clock suspend/wake jump detector.
                    if let Some(ref mut det) = clock_detector
                        && let Some(drift) = det.check()
                    {
                        let dup = last_resume_emitted
                            .is_some_and(|prev| prev.elapsed() < RESUME_DEDUP_WINDOW);
                        if !dup {
                            last_resume_emitted = Some(Instant::now());
                            let ev = SystemNoticeEvent::new(
                                SystemNoticeKind::Resume,
                                format!(
                                    "The system has resumed from sleep / hibernate (elapsed {}s).",
                                    drift.as_secs()
                                ),
                            );
                            if out_tx.send(ev).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });

    out_rx
}

// ============================================================================
// Pure-Rust D-Bus Wire Framing & `org.freedesktop.login1.Manager` Parser
// ============================================================================

#[inline]
const fn align_up(offset: usize, align: usize) -> usize {
    let rem = offset % align;
    if rem == 0 {
        offset
    } else {
        offset + (align - rem)
    }
}

#[inline]
fn pad_to(buf: &mut Vec<u8>, align: usize) {
    let target = align_up(buf.len(), align);
    buf.resize(target, 0);
}

#[inline]
fn read_u32_endian(buf: &[u8], offset: usize, little_endian: bool) -> Option<u32> {
    let slice: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
    Some(if little_endian {
        u32::from_le_bytes(slice)
    } else {
        u32::from_be_bytes(slice)
    })
}

fn push_dbus_header_field(buf: &mut Vec<u8>, code: u8, sig: &str, value: &str, little_endian: bool) {
    pad_to(buf, 8);
    buf.push(code);
    // Variant signature `g`: u8 length + ASCII bytes + NUL.
    buf.push(sig.len() as u8);
    buf.extend_from_slice(sig.as_bytes());
    buf.push(0);

    match sig {
        "s" | "o" => {
            pad_to(buf, 4);
            let len = value.len() as u32;
            if little_endian {
                buf.extend_from_slice(&len.to_le_bytes());
            } else {
                buf.extend_from_slice(&len.to_be_bytes());
            }
            buf.extend_from_slice(value.as_bytes());
            buf.push(0);
        }
        "g" => {
            buf.push(value.len() as u8);
            buf.extend_from_slice(value.as_bytes());
            buf.push(0);
        }
        _ => {}
    }
}

fn encode_dbus_message(
    msg_type: u8,
    serial: u32,
    fields: &[(u8, &str, &str)],
    body: &[u8],
    little_endian: bool,
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(128 + body.len());
    buf.push(if little_endian { b'l' } else { b'B' });
    buf.push(msg_type);
    buf.push(0); // flags
    buf.push(1); // protocol version 1

    let body_len = body.len() as u32;
    if little_endian {
        buf.extend_from_slice(&body_len.to_le_bytes());
        buf.extend_from_slice(&serial.to_le_bytes());
    } else {
        buf.extend_from_slice(&body_len.to_be_bytes());
        buf.extend_from_slice(&serial.to_be_bytes());
    }

    // Placeholder for header fields array length (`a(yv)`).
    buf.extend_from_slice(&0u32.to_le_bytes());
    let fields_start = buf.len();
    for &(code, sig, val) in fields {
        push_dbus_header_field(&mut buf, code, sig, val, little_endian);
    }
    let fields_len = (buf.len() - fields_start) as u32;
    let fields_len_bytes = if little_endian {
        fields_len.to_le_bytes()
    } else {
        fields_len.to_be_bytes()
    };
    buf[12..16].copy_from_slice(&fields_len_bytes);

    pad_to(&mut buf, 8);
    buf.extend_from_slice(body);
    buf
}

/// Encode a D-Bus `org.freedesktop.DBus.Hello` method call (little-endian).
pub fn encode_dbus_hello_call(serial: u32) -> Vec<u8> {
    encode_dbus_message(
        1, // METHOD_CALL
        serial,
        &[
            (1, "o", "/org/freedesktop/DBus"),
            (6, "s", "org.freedesktop.DBus"),
            (2, "s", "org.freedesktop.DBus"),
            (3, "s", "Hello"),
        ],
        &[],
        true,
    )
}

/// Encode a D-Bus `org.freedesktop.DBus.AddMatch(rule)` method call (little-endian).
pub fn encode_dbus_add_match_call(serial: u32, rule: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(5 + rule.len());
    body.extend_from_slice(&(rule.len() as u32).to_le_bytes());
    body.extend_from_slice(rule.as_bytes());
    body.push(0);

    encode_dbus_message(
        1, // METHOD_CALL
        serial,
        &[
            (1, "o", "/org/freedesktop/DBus"),
            (6, "s", "org.freedesktop.DBus"),
            (2, "s", "org.freedesktop.DBus"),
            (3, "s", "AddMatch"),
            (8, "g", "s"),
        ],
        &body,
        true,
    )
}

/// Encode a D-Bus `org.freedesktop.login1.Manager` boolean signal (such as
/// `PrepareForShutdown(true)` or `PrepareForSleep(false)`) in either endianness.
pub fn encode_dbus_login1_bool_signal(
    serial: u32,
    member: &str,
    active: bool,
    little_endian: bool,
) -> Vec<u8> {
    let flag: u32 = u32::from(active);
    let body = if little_endian {
        flag.to_le_bytes()
    } else {
        flag.to_be_bytes()
    };
    encode_dbus_message(
        4, // SIGNAL
        serial,
        &[
            (1, "o", "/org/freedesktop/login1"),
            (2, "s", "org.freedesktop.login1.Manager"),
            (3, "s", member),
            (8, "g", "b"),
        ],
        &body,
        little_endian,
    )
}

/// Parse a raw D-Bus wire message and convert `org.freedesktop.login1.Manager`
/// `PrepareForShutdown` / `PrepareForSleep` signals into [`SystemNoticeEvent`].
///
/// Returns `None` for non-signal messages, unrelated interfaces/members,
/// `PrepareForShutdown(false)`, or malformed frames.
pub fn parse_dbus_login1_signal(raw: &[u8]) -> Option<SystemNoticeEvent> {
    if raw.len() < 16 {
        return None;
    }
    let little_endian = match raw[0] {
        b'l' => true,
        b'B' => false,
        _ => return None,
    };
    let msg_type = raw[1];
    let proto_version = raw[3];
    if proto_version != 1 || msg_type != 4 {
        // Only D-Bus v1 SIGNAL messages (type 4).
        return None;
    }

    let body_len = read_u32_endian(raw, 4, little_endian)? as usize;
    let fields_len = read_u32_endian(raw, 12, little_endian)? as usize;
    if fields_len > DBUS_MAX_FIELDS_BYTES || body_len > DBUS_MAX_BODY_BYTES {
        return None;
    }

    let fields_end = 16usize.checked_add(fields_len)?;
    let body_start = align_up(fields_end, 8);
    let total_len = body_start.checked_add(body_len)?;
    if raw.len() < total_len {
        return None;
    }

    let mut interface: Option<&str> = None;
    let mut member: Option<&str> = None;
    let mut body_sig: Option<&str> = None;

    let mut pos = 16usize;
    while pos < fields_end {
        pos = align_up(pos, 8);
        if pos >= fields_end {
            break;
        }
        let code = raw[pos];
        pos += 1;
        if pos >= fields_end {
            return None;
        }
        let sig_len = raw[pos] as usize;
        pos += 1;
        let sig_end = pos.checked_add(sig_len)?;
        if sig_end >= fields_end || raw[sig_end] != 0 {
            return None;
        }
        let sig = std::str::from_utf8(&raw[pos..sig_end]).ok()?;
        pos = sig_end + 1;

        match sig {
            "s" | "o" => {
                pos = align_up(pos, 4);
                let slen = read_u32_endian(raw, pos, little_endian)? as usize;
                pos = pos.checked_add(4)?;
                let send = pos.checked_add(slen)?;
                if send >= fields_end || raw[send] != 0 {
                    return None;
                }
                let val = std::str::from_utf8(&raw[pos..send]).ok()?;
                pos = send + 1;
                match code {
                    2 => interface = Some(val),
                    3 => member = Some(val),
                    _ => {}
                }
            }
            "g" => {
                if pos >= fields_end {
                    return None;
                }
                let glen = raw[pos] as usize;
                pos += 1;
                let gend = pos.checked_add(glen)?;
                if gend >= fields_end || raw[gend] != 0 {
                    return None;
                }
                let val = std::str::from_utf8(&raw[pos..gend]).ok()?;
                pos = gend + 1;
                if code == 8 {
                    body_sig = Some(val);
                }
            }
            "u" | "i" | "h" | "b" => {
                pos = align_up(pos, 4);
                pos = pos.checked_add(4)?;
            }
            "y" => {
                pos = pos.checked_add(1)?;
            }
            "n" | "q" => {
                pos = align_up(pos, 2);
                pos = pos.checked_add(2)?;
            }
            "x" | "t" | "d" => {
                pos = align_up(pos, 8);
                pos = pos.checked_add(8)?;
            }
            _ => break,
        }
    }

    if interface != Some("org.freedesktop.login1.Manager") {
        return None;
    }

    // Expect boolean (`b`) body encoded as 4-byte unsigned integer (0 or 1).
    if body_sig.is_some_and(|s| s != "b") || body_len < 4 {
        return None;
    }
    let active = read_u32_endian(raw, body_start, little_endian)? != 0;

    match member? {
        "PrepareForShutdown" if active => Some(SystemNoticeEvent::new(
            SystemNoticeKind::Shutdown,
            "The system is going down for shutdown/reboot NOW!",
        )),
        "PrepareForSleep" if active => Some(SystemNoticeEvent::new(
            SystemNoticeKind::Sleep,
            "The system is going to sleep / hibernate NOW!",
        )),
        "PrepareForSleep" => Some(SystemNoticeEvent::new(
            SystemNoticeKind::Resume,
            "The system has resumed from sleep / hibernate.",
        )),
        _ => None,
    }
}

/// Format the D-Bus SASL `AUTH EXTERNAL` initial line for a numeric Unix UID.
pub fn format_dbus_auth_external(uid: u32) -> Vec<u8> {
    let hex_uid = hex::encode(uid.to_string().as_bytes());
    format!("\0AUTH EXTERNAL {hex_uid}\r\n").into_bytes()
}

#[cfg(unix)]
async fn read_dbus_sasl_line(stream: &mut tokio::net::UnixStream) -> std::io::Result<String> {
    use tokio::io::AsyncReadExt;

    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    while line.len() < 512 {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "EOF during D-Bus SASL handshake",
            ));
        }
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            let text = String::from_utf8_lossy(&line[..line.len() - 2]).into_owned();
            return Ok(text);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "D-Bus SASL line exceeded 512 bytes",
    ))
}

#[cfg(unix)]
async fn read_dbus_frame(stream: &mut tokio::net::UnixStream) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    let mut hdr = [0u8; 16];
    stream.read_exact(&mut hdr).await?;
    let little_endian = match hdr[0] {
        b'l' => true,
        b'B' => false,
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid D-Bus endianness byte",
            ));
        }
    };
    if hdr[3] != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsupported D-Bus protocol version",
        ));
    }

    let body_len = read_u32_endian(&hdr, 4, little_endian).unwrap_or(0) as usize;
    let fields_len = read_u32_endian(&hdr, 12, little_endian).unwrap_or(0) as usize;
    if fields_len > DBUS_MAX_FIELDS_BYTES || body_len > DBUS_MAX_BODY_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "D-Bus frame exceeded maximum size",
        ));
    }

    let body_start = align_up(16 + fields_len, 8);
    let total_len = body_start + body_len;
    let mut frame = vec![0u8; total_len];
    frame[..16].copy_from_slice(&hdr);
    if total_len > 16 {
        stream.read_exact(&mut frame[16..]).await?;
    }
    Ok(frame)
}

#[cfg(unix)]
async fn run_dbus_logind_monitor(socket_path: PathBuf, tx: mpsc::Sender<SystemNoticeEvent>) {
    use tokio::io::AsyncWriteExt;

    let mut stream = match tokio::net::UnixStream::connect(&socket_path).await {
        Ok(s) => s,
        Err(err) => {
            tracing::debug!(
                path = %socket_path.display(),
                error = %err,
                "systemd-logind D-Bus socket unavailable; disabling D-Bus notice monitor"
            );
            return;
        }
    };

    let auth_line = format_dbus_auth_external(crate::privsep::current_euid());
    if stream.write_all(&auth_line).await.is_err() || stream.flush().await.is_err() {
        return;
    }

    let Ok(Ok(reply)) =
        tokio::time::timeout(Duration::from_secs(5), read_dbus_sasl_line(&mut stream)).await
    else {
        tracing::debug!("D-Bus SASL authentication timed out or failed");
        return;
    };
    if !reply.starts_with("OK ") {
        tracing::debug!(%reply, "D-Bus SASL EXTERNAL authentication rejected");
        return;
    }

    if stream.write_all(b"BEGIN\r\n").await.is_err() {
        return;
    }
    let hello = encode_dbus_hello_call(1);
    let add_match = encode_dbus_add_match_call(2, DBUS_MATCH_LOGIN1_SIGNALS);
    if stream.write_all(&hello).await.is_err()
        || stream.write_all(&add_match).await.is_err()
        || stream.flush().await.is_err()
    {
        return;
    }

    tracing::debug!(
        path = %socket_path.display(),
        "subscribed to org.freedesktop.login1.Manager D-Bus power/shutdown signals"
    );

    loop {
        tokio::select! {
            biased;
            _ = tx.closed() => break,
            res = read_dbus_frame(&mut stream) => {
                match res {
                    Ok(frame) => {
                        if let Some(ev) = parse_dbus_login1_signal(&frame)
                            && tx.send(ev).await.is_err()
                        {
                            break;
                        }
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "D-Bus notice stream closed");
                        break;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore;
    use tokio::time::timeout;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let mut rnd = [0u8; 8];
            rand::rng().fill_bytes(&mut rnd);
            let path = std::env::temp_dir().join(format!("oxssh-sysnotice-{tag}-{}", hex::encode(rnd)));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn dbus_login1_signal_parser_handles_shutdown_sleep_resume_and_endianness() {
        for little_endian in [true, false] {
            let shutdown_frame =
                encode_dbus_login1_bool_signal(10, "PrepareForShutdown", true, little_endian);
            let ev = parse_dbus_login1_signal(&shutdown_frame).expect("PrepareForShutdown(true)");
            assert_eq!(ev.kind, SystemNoticeKind::Shutdown);
            assert!(ev.message.contains("shutdown/reboot NOW"));
            assert_eq!(ev.scheduled_unix_secs, None);

            // PrepareForShutdown(false) is ignored.
            let shutdown_false =
                encode_dbus_login1_bool_signal(11, "PrepareForShutdown", false, little_endian);
            assert_eq!(parse_dbus_login1_signal(&shutdown_false), None);

            // PrepareForSleep(true) -> Sleep.
            let sleep_frame =
                encode_dbus_login1_bool_signal(12, "PrepareForSleep", true, little_endian);
            let ev = parse_dbus_login1_signal(&sleep_frame).expect("PrepareForSleep(true)");
            assert_eq!(ev.kind, SystemNoticeKind::Sleep);
            assert!(ev.message.contains("sleep / hibernate NOW"));

            // PrepareForSleep(false) -> Resume.
            let resume_frame =
                encode_dbus_login1_bool_signal(13, "PrepareForSleep", false, little_endian);
            let ev = parse_dbus_login1_signal(&resume_frame).expect("PrepareForSleep(false)");
            assert_eq!(ev.kind, SystemNoticeKind::Resume);
            assert!(ev.message.contains("resumed from sleep / hibernate"));
        }

        // Method call (not a signal) is ignored.
        let hello = encode_dbus_hello_call(1);
        assert_eq!(parse_dbus_login1_signal(&hello), None);

        // Truncated/corrupt frame returns None without panicking.
        assert_eq!(parse_dbus_login1_signal(b"short"), None);
        assert_eq!(parse_dbus_login1_signal(&[b'X'; 32]), None);
    }

    #[test]
    fn dbus_auth_external_encodes_uid_ascii_as_hex() {
        assert_eq!(format_dbus_auth_external(0), b"\0AUTH EXTERNAL 30\r\n");
        assert_eq!(
            format_dbus_auth_external(1000),
            b"\0AUTH EXTERNAL 31303030\r\n"
        );
    }

    #[test]
    fn scheduled_shutdown_parser_modes_and_wall_message() {
        let sample = "\
USEC=1800000300500000
WARN_WALL=1
MODE=reboot
WALL_MESSAGE=Kernel upgrade\\nPlease save work
";
        let sched = parse_scheduled_shutdown(sample).expect("parse scheduled shutdown");
        assert_eq!(sched.unix_secs, 1_800_000_300);
        assert_eq!(sched.mode, "reboot");
        assert_eq!(
            sched.wall_message.as_deref(),
            Some("Kernel upgrade\nPlease save work")
        );
        assert_eq!(sched.notice_kind(), SystemNoticeKind::Reboot);

        let ev = sched.to_notice_event(1_800_000_000);
        assert_eq!(ev.kind, SystemNoticeKind::Reboot);
        assert_eq!(ev.scheduled_unix_secs, Some(1_800_000_300));
        assert!(ev.message.contains("in 5m"));
        assert!(ev.message.contains("Kernel upgrade"));

        let poweroff = parse_scheduled_shutdown("USEC=1800000060000000\nMODE=poweroff\n")
            .expect("parse poweroff");
        assert_eq!(poweroff.notice_kind(), SystemNoticeKind::Shutdown);
        let ev2 = poweroff.to_notice_event(1_800_000_000);
        assert_eq!(ev2.kind, SystemNoticeKind::Shutdown);
        assert!(ev2.message.contains("in 1m"));

        // Missing USEC returns None.
        assert_eq!(parse_scheduled_shutdown("MODE=halt\n"), None);
    }

    #[test]
    fn check_nologin_message_reads_custom_default_and_missing() {
        let dir = TempDirGuard::new("nologin-check");
        let nologin = dir.0.join("nologin");
        assert_eq!(check_nologin_message(Some(&nologin)), None);

        // Empty file -> default message.
        std::fs::write(&nologin, "   \n").unwrap();
        assert_eq!(
            check_nologin_message(Some(&nologin)).as_deref(),
            Some(DEFAULT_NOLOGIN_MESSAGE)
        );

        // Custom text -> trimmed content.
        std::fs::write(&nologin, "Maintenance window until 04:00 UTC\n").unwrap();
        assert_eq!(
            check_nologin_message(Some(&nologin)).as_deref(),
            Some("Maintenance window until 04:00 UTC")
        );
    }

    #[tokio::test]
    async fn scheduled_shutdown_watcher_detects_schedule_change_and_cancel() {
        let dir = TempDirGuard::new("sched-watch");
        let sched_path = dir.0.join("scheduled");
        let nologin_path = dir.0.join("nologin");

        let mut cfg = SystemNoticeMonitorConfig::disabled();
        cfg.scheduled_shutdown_path = Some(sched_path.clone());
        cfg.nologin_paths = vec![nologin_path.clone()];
        cfg.poll_interval = Duration::from_millis(50);

        let mut rx = spawn_system_notice_monitor(cfg);

        // 1. Write scheduled reboot 10 minutes in the future.
        let future_secs = current_unix_secs() + 600;
        std::fs::write(
            &sched_path,
            format!(
                "USEC={}000000\nMODE=reboot\nWALL_MESSAGE=Planned reboot\n",
                future_secs
            ),
        )
        .unwrap();

        let ev1 = timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("scheduled timeout")
            .expect("scheduled event");
        assert_eq!(ev1.kind, SystemNoticeKind::Reboot);
        assert_eq!(ev1.scheduled_unix_secs, Some(future_secs));
        assert!(ev1.message.contains("Planned reboot"));

        // 2. Remove file BEFORE deadline -> cancellation notice!
        std::fs::remove_file(&sched_path).unwrap();
        let ev2 = timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("cancel timeout")
            .expect("cancel event");
        assert_eq!(ev2.kind, SystemNoticeKind::General);
        assert_eq!(ev2.message, CANCELLED_SHUTDOWN_MESSAGE);
        assert_eq!(ev2.scheduled_unix_secs, None);

        // 3. Create nologin file -> NoLogin broadcast!
        std::fs::write(&nologin_path, "System going down for maintenance").unwrap();
        let ev3 = timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("nologin timeout")
            .expect("nologin event");
        assert_eq!(ev3.kind, SystemNoticeKind::NoLogin);
        assert_eq!(ev3.message, "System going down for maintenance");

        // 4. Write scheduled shutdown whose deadline is ALREADY in the past, then remove it:
        //    must emit schedule event, then must NOT emit cancellation when removed after deadline.
        let past_secs = current_unix_secs().saturating_sub(10);
        std::fs::write(&sched_path, format!("USEC={}000000\nMODE=poweroff\n", past_secs)).unwrap();
        let ev4 = timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("past sched timeout")
            .expect("past sched event");
        assert_eq!(ev4.kind, SystemNoticeKind::Shutdown);
        std::fs::remove_file(&sched_path).unwrap();
        assert!(
            timeout(Duration::from_millis(200), rx.recv()).await.is_err(),
            "disappearing after deadline must not emit spurious cancellation"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn dbus_logind_monitor_mock_socket_delivers_shutdown_sleep_resume() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::UnixListener;

        let dir = TempDirGuard::new("mock-dbus");
        let sock_path = dir.0.join("system_bus_socket");
        let listener = UnixListener::bind(&sock_path).expect("bind mock dbus socket");

        // Mock systemd-logind D-Bus server task.
        let server_task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept dbus client");

            // Read `\0AUTH EXTERNAL <hex-uid>\r\n`.
            let auth_line = read_dbus_sasl_line(&mut stream).await.expect("read AUTH");
            assert!(
                auth_line.starts_with("\0AUTH EXTERNAL "),
                "unexpected AUTH line: {auth_line:?}"
            );
            stream
                .write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .await
                .unwrap();

            // Read `BEGIN\r\n`.
            let begin_line = read_dbus_sasl_line(&mut stream).await.expect("read BEGIN");
            assert_eq!(begin_line, "BEGIN");

            // Read `Hello` and `AddMatch` method calls.
            let hello = read_dbus_frame(&mut stream).await.expect("read Hello");
            assert_eq!(hello[1], 1); // METHOD_CALL
            let add_match = read_dbus_frame(&mut stream).await.expect("read AddMatch");
            assert_eq!(add_match[1], 1); // METHOD_CALL

            // Push PrepareForSleep(true), PrepareForSleep(false), PrepareForShutdown(true).
            let sig1 = encode_dbus_login1_bool_signal(100, "PrepareForSleep", true, true);
            let sig2 = encode_dbus_login1_bool_signal(101, "PrepareForSleep", false, true);
            let sig3 = encode_dbus_login1_bool_signal(102, "PrepareForShutdown", true, false);
            stream.write_all(&sig1).await.unwrap();
            stream.write_all(&sig2).await.unwrap();
            stream.write_all(&sig3).await.unwrap();
            stream.flush().await.unwrap();
        });

        let mut cfg = SystemNoticeMonitorConfig::disabled();
        cfg.dbus_socket_path = Some(sock_path);
        cfg.poll_interval = Duration::from_secs(60);

        let mut rx = spawn_system_notice_monitor(cfg);

        let e1 = timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("sleep timeout")
            .expect("sleep ev");
        assert_eq!(e1.kind, SystemNoticeKind::Sleep);

        let e2 = timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("resume timeout")
            .expect("resume ev");
        assert_eq!(e2.kind, SystemNoticeKind::Resume);

        let e3 = timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("shutdown timeout")
            .expect("shutdown ev");
        assert_eq!(e3.kind, SystemNoticeKind::Shutdown);

        server_task.await.expect("mock dbus server joined");
    }

    #[tokio::test]
    async fn missing_dbus_socket_gracefully_noops() {
        let mut cfg = SystemNoticeMonitorConfig::disabled();
        cfg.dbus_socket_path = Some(PathBuf::from("/nonexistent/oxssh/dbus/socket"));
        cfg.poll_interval = Duration::from_millis(50);

        let mut rx = spawn_system_notice_monitor(cfg);
        assert!(timeout(Duration::from_millis(150), rx.recv()).await.is_err());
        drop(rx);
    }
}
