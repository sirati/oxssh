use super::*;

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

    pub(super) const fn from_u8(v: u8) -> Self {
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

pub(super) fn parse_log_level_str(raw: &str) -> Option<LogLevel> {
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
    let file = options.open(&expanded).map_err(|e| {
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
