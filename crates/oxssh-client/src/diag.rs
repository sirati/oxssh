//! OpenSSH-parity verbose diagnostics (`-v`/`-vv`/`-vvv`, `-o LogLevel=...`, `-E <log_file>`).
//!
//! Architectural invariants:
//! - `#![forbid(unsafe_code)]`: zero unsafe code.
//! - Zero locks: uses ONLY atomics (`AtomicU8`, `AtomicBool`), `OnceLock`, and POSIX
//!   `O_APPEND` file writes (`&std::fs::File: io::Write`). Never uses `Mutex` or `RwLock`.
//!
//! Level mapping:
//! - `-v` / `LogLevel=VERBOSE|DEBUG|DEBUG1`: version banner + `debug1:` lines
//! - `-vv` / `LogLevel=DEBUG2`: version banner + `debug1:` + `debug2:` lines
//! - `-vvv` / `LogLevel=DEBUG3`: version banner + `debug1:` + `debug2:` + `debug3:` lines
//!   (including fine-grained `oxssh_*` crate debug/trace events formatted as `debug3:`)
//! - `-q` / `LogLevel=QUIET`: suppresses warnings and all debug diagnostics
//!
//! Ambient `RUST_LOG` never suppresses explicit `-v`/`-vv`/`-vvv` or `-o LogLevel=DEBUG*`,
//! and noisy third-party tracing (`mio`, `quinn_proto`, `quinn_udp`, `rustls`, `h3`, `tokio`,
//! `russh`) is strictly excluded unless the user explicitly opts in via `RUST_LOG`.

use std::fmt::{self, Write as _};
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Write as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use oxssh_config::{LogLevel, ResolvedHostConfig, expand_tilde};
use oxssh_core::{OxError, Result, TransportMode, paths};
use oxssh_platform::pty::RawModeGuard;
use tracing::field::{Field, Visit};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

use crate::cli::{CliArgs, VERSION_STRING};

/// Tracing target for OpenSSH `debug1:` diagnostic events emitted by library crates.
pub const TARGET_DEBUG1: &str = "oxssh_diag::d1";
/// Tracing target for OpenSSH `debug2:` diagnostic events emitted by library crates.
pub const TARGET_DEBUG2: &str = "oxssh_diag::d2";
/// Tracing target for OpenSSH `debug3:` diagnostic events emitted by library crates.
pub const TARGET_DEBUG3: &str = "oxssh_diag::d3";

/// Ordered internal diagnostic verbosity rank matching OpenSSH `LogLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum DiagLevel {
    Quiet = 0,
    Fatal = 1,
    Error = 2,
    Info = 3,
    Verbose = 4,
    Debug1 = 5,
    Debug2 = 6,
    Debug3 = 7,
}

impl DiagLevel {
    /// Map [`oxssh_config::LogLevel`] into an ordered [`DiagLevel`].
    ///
    /// Note: OpenSSH treats `DEBUG` as a synonym for `DEBUG1`.
    pub const fn from_log_level(level: LogLevel) -> Self {
        match level {
            LogLevel::Quiet => Self::Quiet,
            LogLevel::Fatal => Self::Fatal,
            LogLevel::Error => Self::Error,
            LogLevel::Info => Self::Info,
            LogLevel::Verbose => Self::Verbose,
            LogLevel::Debug | LogLevel::Debug1 => Self::Debug1,
            LogLevel::Debug2 => Self::Debug2,
            LogLevel::Debug3 => Self::Debug3,
        }
    }

    const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Quiet,
            1 => Self::Fatal,
            2 => Self::Error,
            3 => Self::Info,
            4 => Self::Verbose,
            5 => Self::Debug1,
            6 => Self::Debug2,
            _ => Self::Debug3,
        }
    }

    /// True if `debug1:` / version banner diagnostics are enabled.
    pub const fn shows_debug1(self) -> bool {
        (self as u8) >= (Self::Verbose as u8)
    }

    /// True if `debug2:` diagnostics are enabled.
    pub const fn shows_debug2(self) -> bool {
        (self as u8) >= (Self::Debug2 as u8)
    }

    /// True if `debug3:` diagnostics are enabled.
    pub const fn shows_debug3(self) -> bool {
        (self as u8) >= (Self::Debug3 as u8)
    }
}

static EFFECTIVE_LEVEL: AtomicU8 = AtomicU8::new(DiagLevel::Info as u8);
static RAW_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);
static SESSION_ESTABLISHED: AtomicBool = AtomicBool::new(false);
static EXPLICIT_RUST_LOG: AtomicBool = AtomicBool::new(false);
static BANNER_EMITTED: AtomicBool = AtomicBool::new(false);
static LOG_FILE: OnceLock<File> = OnceLock::new();

/// Resolve the effective [`LogLevel`] from CLI flags (`-v`, `-vv`, `-vvv`, `-q`, `-o LogLevel=...`)
/// and optional resolved host config (`~/.ssh/config` / `~/.config/oxssh/config`).
///
/// Precedence (OpenSSH parity):
/// 1. Explicit `-v` / `-vv` / `-vvv` (overrides `-q` and config `LogLevel`)
/// 2. Explicit `-q` -> `LogLevel::Quiet`
/// 3. Resolved config `LogLevel` (which already includes `-o LogLevel=...` > config files)
/// 4. Pre-config fallback parsing `-o LogLevel=...` directly from `args.options`
/// 5. Default `LogLevel::Info`
pub fn resolve_effective_log_level(
    args: &CliArgs,
    resolved: Option<&ResolvedHostConfig>,
) -> LogLevel {
    if args.verbosity >= 3 {
        return LogLevel::Debug3;
    }
    if args.verbosity == 2 {
        return LogLevel::Debug2;
    }
    if args.verbosity == 1 {
        return LogLevel::Debug1;
    }
    if args.quiet {
        return LogLevel::Quiet;
    }
    if let Some(cfg) = resolved {
        return cfg.log_level;
    }
    if let Some(opt_level) = parse_cli_option_log_level(&args.options) {
        return opt_level;
    }
    LogLevel::Info
}

/// Inspect `-o LogLevel=...` options from the CLI before full config resolution runs.
pub fn parse_cli_option_log_level(options: &[String]) -> Option<LogLevel> {
    for raw in options {
        let trimmed = raw.trim();
        let (key, val) = if let Some((k, v)) = trimmed.split_once('=') {
            (k.trim(), v.trim())
        } else if let Some((k, v)) = trimmed.split_once(char::is_whitespace) {
            (k.trim(), v.trim())
        } else {
            continue;
        };
        if key.eq_ignore_ascii_case("loglevel") {
            let unquoted = val.trim_matches('"').trim_matches('\'');
            if let Some(level) = parse_log_level_str(unquoted) {
                return Some(level);
            }
        }
    }
    None
}

fn parse_log_level_str(raw: &str) -> Option<LogLevel> {
    match raw.trim().to_ascii_uppercase().as_str() {
        "QUIET" => Some(LogLevel::Quiet),
        "FATAL" => Some(LogLevel::Fatal),
        "ERROR" => Some(LogLevel::Error),
        "INFO" => Some(LogLevel::Info),
        "VERBOSE" => Some(LogLevel::Verbose),
        "DEBUG" => Some(LogLevel::Debug),
        "DEBUG1" => Some(LogLevel::Debug1),
        "DEBUG2" => Some(LogLevel::Debug2),
        "DEBUG3" => Some(LogLevel::Debug3),
        _ => None,
    }
}

/// Return the current process-wide [`DiagLevel`].
pub fn current_level() -> DiagLevel {
    DiagLevel::from_u8(EFFECTIVE_LEVEL.load(Ordering::Relaxed))
}

/// Update the process-wide [`DiagLevel`] and refresh tracing callsite interest.
pub fn set_log_level(level: LogLevel) {
    let diag_level = DiagLevel::from_log_level(level);
    EFFECTIVE_LEVEL.store(diag_level as u8, Ordering::Release);
    tracing::callsite::rebuild_interest_cache();
}

/// Return `true` when `-E <log_file>` is active.
pub fn has_log_file() -> bool {
    LOG_FILE.get().is_some()
}

/// Return `true` when a valid non-empty `RUST_LOG` filter was active at subscriber install time.
pub fn has_explicit_rust_log() -> bool {
    EXPLICIT_RUST_LOG.load(Ordering::Acquire)
}

/// Return `true` once the remote session or forwarding loop is established and active.
pub fn is_session_established() -> bool {
    SESSION_ESTABLISHED.load(Ordering::Acquire)
}

/// Explicitly set whether the remote session is established.
pub fn set_session_established(established: bool) {
    SESSION_ESTABLISHED.store(established, Ordering::Release);
}

/// RAII guard marking the remote session as established (suppressing unsolicited post-connect
/// stderr tracing diagnostics unless `-v`, `-E <log_file>`, or explicit `RUST_LOG` is active).
pub struct SessionEstablishedGuard {
    prev: bool,
}

impl SessionEstablishedGuard {
    /// Flush stderr and enter the post-connect established state, restoring the previous state
    /// automatically when dropped.
    pub fn enter() -> Self {
        let _ = io::stderr().flush();
        let prev = SESSION_ESTABLISHED.swap(true, Ordering::AcqRel);
        Self { prev }
    }
}

impl Drop for SessionEstablishedGuard {
    fn drop(&mut self) {
        SESSION_ESTABLISHED.store(self.prev, Ordering::Release);
    }
}

/// Open `-E <log_file>` in append mode (idempotent if already opened).
pub fn ensure_log_file(path: Option<&Path>) -> Result<()> {
    let Some(path) = path else {
        return Ok(());
    };
    if LOG_FILE.get().is_some() {
        return Ok(());
    }
    let home = paths::home_dir().unwrap_or_else(|| PathBuf::from("."));
    let expanded = expand_tilde(&path.to_string_lossy(), &home);
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(&expanded)
        .map_err(|e| {
            OxError::Io(io::Error::new(
                e.kind(),
                format!("failed to open log file '{}': {e}", expanded.display()),
            ))
        })?;
    let _ = LOG_FILE.set(file);
    Ok(())
}

/// Early CLI diagnostic initialization called from `main.rs` before Tokio runtime startup.
///
/// Opens `-E <log_file>` if requested, applies initial CLI verbosity / `-o LogLevel=...`,
/// and installs the lock-free [`OpenSshDiagLayer`] tracing subscriber (plus an optional
/// secondary `RUST_LOG` layer ONLY when the user explicitly set `RUST_LOG` in the environment).
pub fn init_for_cli(args: &CliArgs) -> Result<()> {
    ensure_log_file(args.log_file.as_deref())?;
    let level = resolve_effective_log_level(args, None);
    set_log_level(level);
    try_install_subscriber();
    Ok(())
}

/// Apply final resolved config `LogLevel` (e.g. from `~/.ssh/config` or `-o LogLevel=...`)
/// inside `run_cli`, ensuring `-E <log_file>` and the tracing subscriber are active.
pub fn apply_resolved_config(args: &CliArgs, resolved: &ResolvedHostConfig) -> Result<LogLevel> {
    ensure_log_file(args.log_file.as_deref())?;
    let level = resolve_effective_log_level(args, Some(resolved));
    set_log_level(level);
    try_install_subscriber();
    Ok(level)
}

/// Emit the OpenSSH-style first-line version banner once when verbose diagnostics are enabled.
pub fn emit_version_banner_once() {
    if !current_level().shows_debug1() {
        return;
    }
    if !BANNER_EMITTED.swap(true, Ordering::AcqRel) {
        write_diag_line(None, VERSION_STRING);
    }
}

/// Emit a `debug1:` diagnostic line when effective level >= `VERBOSE` (`-v` / `DEBUG1`..`DEBUG3`).
pub fn emit_debug1(args: fmt::Arguments<'_>) {
    if current_level().shows_debug1() {
        write_diag_line(Some("debug1: "), &args.to_string());
    }
}

/// Emit a `debug2:` diagnostic line when effective level >= `DEBUG2` (`-vv` / `DEBUG2`..`DEBUG3`).
pub fn emit_debug2(args: fmt::Arguments<'_>) {
    if current_level().shows_debug2() {
        write_diag_line(Some("debug2: "), &args.to_string());
    }
}

/// Emit a `debug3:` diagnostic line when effective level >= `DEBUG3` (`-vvv` / `DEBUG3`).
pub fn emit_debug3(args: fmt::Arguments<'_>) {
    if current_level().shows_debug3() {
        write_diag_line(Some("debug3: "), &args.to_string());
    }
}

/// Emit a fatal / error message routed to `-E <log_file>` when active, otherwise `stderr`.
pub fn emit_error(msg: &str) {
    write_diag_line(None, msg);
}

/// Toggle raw-mode CRLF formatting awareness (used around temporary `~C` / `~^Z` suspension).
pub fn set_raw_mode_active(active: bool) {
    if active {
        let _ = io::stderr().flush();
    }
    RAW_MODE_ACTIVE.store(active, Ordering::Release);
}

/// RAII wrapper around [`RawModeGuard`] that flushes stderr cleanly before entering raw mode,
/// switches diagnostic line endings to `\r\n` while raw mode is active, and resets to `\n`
/// immediately after raw mode is restored.
pub struct RawModeDiagGuard {
    inner: Option<RawModeGuard>,
}

impl RawModeDiagGuard {
    /// Flush stderr and enter terminal raw mode if supported.
    pub fn enter() -> Option<Self> {
        let _ = io::stderr().flush();
        let guard = RawModeGuard::enter().ok()?;
        RAW_MODE_ACTIVE.store(true, Ordering::Release);
        Some(Self { inner: Some(guard) })
    }
}

impl Drop for RawModeDiagGuard {
    fn drop(&mut self) {
        // Restore cooked terminal mode first, then clear raw-mode CRLF flag.
        drop(self.inner.take());
        RAW_MODE_ACTIVE.store(false, Ordering::Release);
    }
}

/// Format a diagnostic message with optional prefix (`debug1: `, `debug2: `, `debug3: `)
/// and line ending (`\n` or `\r\n`). Splits multi-line messages so every line stays aligned.
pub fn format_diag_line(prefix: Option<&str>, body: &str, crlf: bool) -> String {
    let eol = if crlf { "\r\n" } else { "\n" };
    let pfx = prefix.unwrap_or("");
    let cleaned = body.trim_end_matches(['\r', '\n']);
    let mut out = String::with_capacity(pfx.len() + cleaned.len() + eol.len() + 8);
    let mut any = false;
    for line in cleaned.split('\n') {
        any = true;
        let line = line.trim_end_matches('\r');
        out.push_str(pfx);
        out.push_str(line);
        out.push_str(eol);
    }
    if !any {
        out.push_str(pfx);
        out.push_str(eol);
    }
    out
}

/// Write a formatted diagnostic line atomically to `-E <log_file>` (if configured) or `stderr`.
pub fn write_diag_line(prefix: Option<&str>, body: &str) {
    if let Some(file) = LOG_FILE.get() {
        let line = format_diag_line(prefix, body, false);
        let mut f = file;
        let _ = f.write_all(line.as_bytes());
        return;
    }

    let crlf = RAW_MODE_ACTIVE.load(Ordering::Acquire) && io::stderr().is_terminal();
    let line = format_diag_line(prefix, body, crlf);
    let mut err = io::stderr();
    let _ = err.write_all(line.as_bytes());
    let _ = err.flush();
}

/// Emit `debug1: Reading configuration data ...` (and `debug3:` for skipped default files)
/// matching the exact config search sequence of [`oxssh_config::ClientConfigLoader`].
pub fn log_config_files_read(args: &CliArgs) {
    if !current_level().shows_debug1() {
        return;
    }
    let home = paths::home_dir().unwrap_or_else(|| PathBuf::from("."));
    if let Some(ref custom) = args.config_file {
        if custom == Path::new("none") {
            emit_debug1(format_args!("Skipping configuration files (-F none)."));
            return;
        }
        let expanded = expand_tilde(&custom.to_string_lossy(), &home);
        emit_debug1(format_args!(
            "Reading configuration data {}",
            expanded.display()
        ));
        return;
    }

    let candidates = [
        paths::config_dir().join("config"),
        home.join(".ssh").join("config"),
        PathBuf::from("/etc/ssh/ssh_config"),
    ];
    let mut found_any = false;
    for candidate in candidates {
        if candidate.is_file() {
            found_any = true;
            emit_debug1(format_args!(
                "Reading configuration data {}",
                candidate.display()
            ));
        } else {
            emit_debug3(format_args!(
                "Configuration file {} not present; skipping.",
                candidate.display()
            ));
        }
    }
    if !found_any {
        emit_debug2(format_args!(
            "No client configuration files found; using built-in defaults."
        ));
    }
}

/// Emit `debug2:` resolved host configuration details and `debug3:` known_hosts/compat metadata.
pub fn log_resolved_config(resolved: &ResolvedHostConfig) {
    if !current_level().shows_debug2() {
        return;
    }
    let yn = |b: bool| if b { "yes" } else { "no" };
    emit_debug2(format_args!(
        "Resolved config: target={} hostname={} user={} port={} quic_port={} transport={} family={}",
        resolved.original_host,
        resolved.hostname,
        resolved.user,
        resolved.port,
        resolved.effective_quic_port(),
        transport_mode_name(resolved.transport_mode),
        resolved.address_family,
    ));
    if !resolved.alt_hostnames.is_empty() {
        emit_debug2(format_args!(
            "Config alt-hosts: {}",
            resolved.alt_hostnames.join(", ")
        ));
    }
    let ids: Vec<String> = resolved
        .identity_files
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    emit_debug2(format_args!(
        "Config auth: pubkey={} agent={} identities_only={} password={} kbd_interactive={} batch={} strict_host_key={}",
        resolved.pubkey_authentication,
        resolved.identity_agent,
        yn(resolved.identities_only),
        yn(resolved.password_authentication),
        yn(resolved.kbd_interactive_authentication),
        yn(resolved.batch_mode),
        resolved.strict_host_key_checking,
    ));
    if !ids.is_empty() {
        emit_debug2(format_args!("Config identity files: {}", ids.join(", ")));
    }
    if !resolved.certificate_files.is_empty() {
        let certs: Vec<String> = resolved
            .certificate_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        emit_debug2(format_args!("Config certificate files: {}", certs.join(", ")));
    }
    let timeout_str = resolved
        .connect_timeout_secs
        .map(|s| format!("{s}s"))
        .unwrap_or_else(|| "default(30s)".into());
    emit_debug2(format_args!(
        "Config link: timeout={} attempts={} keepalive={}sx{} redundancy={} multipath={} tcp_companion={} udpmux_links={} zero_rtt={} persist={} require_pq={}",
        timeout_str,
        resolved.connection_attempts,
        resolved.server_alive_interval_secs,
        resolved.server_alive_count_max,
        resolved.redundancy_mode,
        resolved.multipath,
        resolved.tcp_companion,
        resolved.udpmux_links,
        yn(resolved.zero_rtt),
        yn(resolved.persist_session),
        yn(resolved.require_post_quantum),
    ));
    if let Some(ref ctl) = resolved.control_path {
        emit_debug2(format_args!(
            "Config control: master={} path={} persist={}",
            resolved.control_master,
            ctl.display(),
            resolved.control_persist,
        ));
    }
    if !resolved.local_forwards.is_empty()
        || !resolved.remote_forwards.is_empty()
        || !resolved.dynamic_forwards.is_empty()
        || !matches!(resolved.forward_agent, oxssh_config::ForwardAgent::No)
        || resolved.forward_x11
        || resolved.tunnel != oxssh_config::TunnelOption::No
    {
        emit_debug2(format_args!(
            "Config forwards: local={} remote={} dynamic={} agent={} x11={} (trusted={}) tunnel={}",
            resolved.local_forwards.len(),
            resolved.remote_forwards.len(),
            resolved.dynamic_forwards.len(),
            resolved.forward_agent,
            yn(resolved.forward_x11),
            yn(resolved.forward_x11_trusted),
            resolved.tunnel,
        ));
    }

    if current_level().shows_debug3() {
        let user_kh: Vec<String> = resolved
            .user_known_hosts_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        let global_kh: Vec<String> = resolved
            .global_known_hosts_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        emit_debug3(format_args!(
            "Known hosts files: user=[{}] global=[{}] oxssh={}",
            user_kh.join(", "),
            global_kh.join(", "),
            paths::oxssh_known_hosts().display(),
        ));
        if !resolved.compat_options.is_empty() {
            let pairs: Vec<String> = resolved
                .compat_options
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            emit_debug3(format_args!("Compat options: {}", pairs.join(", ")));
        }
    }
}

fn transport_mode_name(mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::Auto => "auto",
        TransportMode::Quic => "quic",
        TransportMode::Ssh3 => "ssh3",
        TransportMode::Ssh2Tcp => "ssh2",
        TransportMode::QuicOverUdpMux => "udpmux",
    }
}

/// Keep the executable name when it is a simple word. Command arguments
/// and shell assignments can contain credentials even in verbose mode.
pub(crate) fn command_label(command: &str) -> &str {
    command.split_ascii_whitespace().next().filter(|name| {
        name.len() <= 256 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
    }).unwrap_or("[REDACTED]")
}

/// Environment names cannot reliably indicate sensitivity. Only expose
/// simple locale and terminal identifiers in verbose authentication logs.
pub fn format_env_for_diag(key: &str, val: &str) -> String {
    let public = matches!(key, "LANG" | "TERM" | "COLORTERM" | "LC_ALL" | "LC_CTYPE")
        && val.len() <= 128 && val.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b));
    let value = if public { val } else { "[REDACTED]" };
    format!("{}={value}", crate::auth_prompt::visible(key))
}

/// Returns `true` if `target` belongs to OxSSH's own workspace crates or diagnostic targets.
pub fn is_oxssh_target(target: &str) -> bool {
    target == "oxssh"
        || target.starts_with("oxssh::")
        || target.starts_with("oxssh_")
}

/// Pure event filter predicate for [`OpenSshDiagLayer`] with explicit session/output state.
///
/// Guarantees:
/// - **Post-connect silence**: when `session_established` is `true` and neither verbose logging
///   (`-v` / `LogLevel >= VERBOSE`), `-E <log_file>`, nor explicit `RUST_LOG` is active, EVERY
///   tracing event (including `ERROR` and `WARN` on `oxssh_*` targets) is strictly suppressed.
/// - Third-party crates (`mio`, `quinn_proto`, `quinn_udp`, `rustls`, `h3`, `tokio`, `russh`, ...)
///   are ALWAYS rejected (`false`) by the OpenSSH layer.
/// - `oxssh_diag::d1` is emitted at `>= Verbose` (`-v`, `-vv`, `-vvv`).
/// - `oxssh_diag::d2` is emitted at `>= Debug2` (`-vv`, `-vvv`).
/// - `oxssh_diag::d3` is emitted at `>= Debug3` (`-vvv`).
/// - Fine-grained `oxssh_*` crate `INFO`/`DEBUG` (and `oxssh_client` `TRACE`) events are emitted
///   ONLY at `>= Debug3` (`-vvv`), formatted cleanly as `debug3: ...`.
/// - `oxssh_*` `WARN` events are emitted at `>= Info` (suppressed by `-q` / `QUIET`).
/// - `oxssh_*` `ERROR` events are emitted at `>= Error` (suppressed by `-q` / `QUIET` / `FATAL`).
pub fn should_emit_tracing_event_with_state(
    target: &str,
    level: Level,
    diag_level: DiagLevel,
    session_established: bool,
    has_log_file: bool,
    explicit_rust_log: bool,
) -> bool {
    if session_established
        && !diag_level.shows_debug1()
        && !has_log_file
        && !explicit_rust_log
    {
        return false;
    }

    match target {
        TARGET_DEBUG1 => diag_level.shows_debug1(),
        TARGET_DEBUG2 => diag_level.shows_debug2(),
        TARGET_DEBUG3 => diag_level.shows_debug3(),
        _ if is_oxssh_target(target) => match level {
            Level::ERROR => diag_level >= DiagLevel::Error,
            Level::WARN => diag_level >= DiagLevel::Info,
            Level::INFO | Level::DEBUG => diag_level.shows_debug3(),
            Level::TRACE => {
                diag_level.shows_debug3()
                    && (target == "oxssh"
                        || target.starts_with("oxssh::")
                        || target.starts_with("oxssh_client"))
            }
        },
        _ => false,
    }
}

/// Pre-session pure event filter predicate for [`OpenSshDiagLayer`].
pub fn should_emit_tracing_event(target: &str, level: Level, diag_level: DiagLevel) -> bool {
    should_emit_tracing_event_with_state(target, level, diag_level, false, false, false)
}

fn should_emit_live_tracing_event(target: &str, level: Level) -> bool {
    should_emit_tracing_event_with_state(
        target,
        level,
        current_level(),
        is_session_established(),
        has_log_file(),
        has_explicit_rust_log(),
    )
}

/// Determine the OpenSSH line prefix for a tracing event emitted by [`OpenSshDiagLayer`].
pub fn tracing_event_prefix(target: &str, level: Level) -> &'static str {
    match target {
        TARGET_DEBUG1 => "debug1: ",
        TARGET_DEBUG2 => "debug2: ",
        TARGET_DEBUG3 => "debug3: ",
        _ => match level {
            Level::ERROR => "oxssh: ",
            Level::WARN => "Warning: ",
            Level::INFO | Level::DEBUG | Level::TRACE => "debug3: ",
        },
    }
}

/// Lock-free `tracing` layer formatting OxSSH events cleanly in OpenSSH style.
pub struct OpenSshDiagLayer;

impl<S: Subscriber> Layer<S> for OpenSshDiagLayer {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if is_oxssh_target(metadata.target()) {
            Interest::sometimes()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>, _ctx: Context<'_, S>) -> bool {
        should_emit_live_tracing_event(metadata.target(), *metadata.level())
    }

    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let meta = event.metadata();
        if !should_emit_live_tracing_event(meta.target(), *meta.level()) {
            return;
        }
        let mut visitor = EventFieldVisitor::default();
        event.record(&mut visitor);
        let rendered = visitor.render();
        if rendered.is_empty() {
            return;
        }
        let prefix = tracing_event_prefix(meta.target(), *meta.level());
        let is_explicit_diag = matches!(
            meta.target(),
            TARGET_DEBUG1 | TARGET_DEBUG2 | TARGET_DEBUG3
        );
        if is_explicit_diag || matches!(*meta.level(), Level::ERROR | Level::WARN) {
            write_diag_line(Some(prefix), &rendered);
        } else {
            let line = format!("{}: {rendered}", meta.target());
            write_diag_line(Some(prefix), &line);
        }
    }
}

#[derive(Default)]
struct EventFieldVisitor {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

impl EventFieldVisitor {
    fn render(self) -> String {
        let mut out = self.message.unwrap_or_default();
        if !self.fields.is_empty() {
            let had_message = !out.is_empty();
            if had_message {
                out.push_str(" (");
            }
            for (idx, (k, v)) in self.fields.iter().enumerate() {
                if idx > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "{k}={v}");
            }
            if had_message {
                out.push(')');
            }
        }
        out
    }
}

impl Visit for EventFieldVisitor {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.message = Some(format!("{value:?}"));
        } else {
            self.fields
                .push((field.name().to_owned(), format!("{value:?}")));
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.message = Some(value.to_owned());
        } else {
            self.fields
                .push((field.name().to_owned(), value.to_owned()));
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .push((field.name().to_owned(), value.to_string()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .push((field.name().to_owned(), value.to_string()));
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .push((field.name().to_owned(), value.to_string()));
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.fields
            .push((field.name().to_owned(), value.to_string()));
    }
}

/// Lock-free `MakeWriter` routing optional explicit `RUST_LOG` output to `-E <log_file>` or stderr.
#[derive(Clone, Copy)]
struct DiagMakeWriter;

struct DiagBufferWriter {
    buf: Vec<u8>,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for DiagMakeWriter {
    type Writer = DiagBufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        DiagBufferWriter {
            buf: Vec::with_capacity(128),
        }
    }
}

impl io::Write for DiagBufferWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for DiagBufferWriter {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(&self.buf);
        write_diag_line(None, &text);
    }
}

fn try_install_subscriber() {
    let explicit_rust_log = std::env::var("RUST_LOG")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| EnvFilter::try_new(s).ok());

    EXPLICIT_RUST_LOG.store(explicit_rust_log.is_some(), Ordering::Release);

    let rust_log_layer = explicit_rust_log.map(|env_filter| {
        // Never duplicate explicit `oxssh_diag::*` lines or `oxssh_*` events already handled by OpenSshDiagLayer.
        let dedup_filter = tracing_subscriber::filter::filter_fn(|meta| {
            !meta.target().starts_with("oxssh_diag::")
                && !should_emit_live_tracing_event(meta.target(), *meta.level())
        });
        tracing_subscriber::fmt::layer()
            .with_writer(DiagMakeWriter)
            .with_ansi(false)
            .with_target(true)
            .with_filter(dedup_filter)
            .with_filter(env_filter)
    });

    let _ = tracing_subscriber::registry()
        .with(OpenSshDiagLayer)
        .with(rust_log_layer)
        .try_init();
}

/// Convenience macro for emitting OpenSSH `debug1:` lines in `oxssh-client`.
#[macro_export]
macro_rules! diag_debug1 {
    ($($arg:tt)*) => {
        $crate::diag::emit_debug1(format_args!($($arg)*))
    };
}

/// Convenience macro for emitting OpenSSH `debug2:` lines in `oxssh-client`.
#[macro_export]
macro_rules! diag_debug2 {
    ($($arg:tt)*) => {
        $crate::diag::emit_debug2(format_args!($($arg)*))
    };
}

/// Convenience macro for emitting OpenSSH `debug3:` lines in `oxssh-client`.
#[macro_export]
macro_rules! diag_debug3 {
    ($($arg:tt)*) => {
        $crate::diag::emit_debug3(format_args!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbose_logs_do_not_disclose_command_arguments_or_arbitrary_environment_values() {
        assert_eq!(command_label("tool --key private"), "tool");
        assert_eq!(command_label("CREDENTIAL=private tool"), "[REDACTED]");
        assert_eq!(format_env_for_diag("DATABASE_URL", "private"), "DATABASE_URL=[REDACTED]");
        assert_eq!(format_env_for_diag("LANG", "en_US.UTF-8"), "LANG=en_US.UTF-8");
        assert_eq!(format_env_for_diag("TERM", "bad\nline"), "TERM=[REDACTED]");
    }

    #[test]
    fn post_connect_suppresses_all_tracing_without_verbose() {
        let targets = [
            "oxssh",
            "oxssh_client",
            "oxssh_client::runner",
            "oxssh_transport",
            "oxssh_transport::racer",
            "oxssh_session",
            "oxssh_session::holder",
            TARGET_DEBUG1,
            TARGET_DEBUG2,
            TARGET_DEBUG3,
        ];
        let levels = [
            Level::ERROR,
            Level::WARN,
            Level::INFO,
            Level::DEBUG,
            Level::TRACE,
        ];

        for diag_level in [
            DiagLevel::Quiet,
            DiagLevel::Fatal,
            DiagLevel::Error,
            DiagLevel::Info,
        ] {
            for target in targets {
                for level in levels {
                    assert!(
                        !should_emit_tracing_event_with_state(
                            target, level, diag_level, true, false, false,
                        ),
                        "expected suppression for target={target} level={level} diag={diag_level:?}",
                    );
                }
            }
        }
    }

    #[test]
    fn post_connect_allows_verbose_with_dash_v() {
        assert!(should_emit_tracing_event_with_state(
            TARGET_DEBUG1,
            Level::DEBUG,
            DiagLevel::Debug1,
            true,
            false,
            false,
        ));
        assert!(should_emit_tracing_event_with_state(
            TARGET_DEBUG1,
            Level::DEBUG,
            DiagLevel::Verbose,
            true,
            false,
            false,
        ));
        assert!(should_emit_tracing_event_with_state(
            "oxssh_client::runner",
            Level::WARN,
            DiagLevel::Debug1,
            true,
            false,
            false,
        ));
        assert!(should_emit_tracing_event_with_state(
            "oxssh_transport::racer",
            Level::ERROR,
            DiagLevel::Debug1,
            true,
            false,
            false,
        ));
        // Still respects level gating: debug2/debug3 remain off at `-v` (`Debug1`).
        assert!(!should_emit_tracing_event_with_state(
            TARGET_DEBUG2,
            Level::DEBUG,
            DiagLevel::Debug1,
            true,
            false,
            false,
        ));
    }

    #[test]
    fn post_connect_allows_log_file() {
        assert!(should_emit_tracing_event_with_state(
            "oxssh_client::runner",
            Level::WARN,
            DiagLevel::Info,
            true,
            true,
            false,
        ));
        assert!(should_emit_tracing_event_with_state(
            "oxssh_transport::racer",
            Level::ERROR,
            DiagLevel::Info,
            true,
            true,
            false,
        ));
        // Explicit RUST_LOG also exempts post-connect suppression.
        assert!(should_emit_tracing_event_with_state(
            "oxssh_client::runner",
            Level::WARN,
            DiagLevel::Info,
            true,
            false,
            true,
        ));
    }

    #[test]
    fn session_established_guard_restores_previous_state() {
        let initial = is_session_established();
        set_session_established(false);
        assert!(!is_session_established());

        {
            let outer = SessionEstablishedGuard::enter();
            assert!(is_session_established());
            {
                let inner = SessionEstablishedGuard::enter();
                assert!(is_session_established());
                drop(inner);
            }
            assert!(
                is_session_established(),
                "inner drop must preserve outer established state"
            );
            drop(outer);
        }

        assert!(
            !is_session_established(),
            "outer drop must restore pre-guard state"
        );
        set_session_established(initial);
    }
}
