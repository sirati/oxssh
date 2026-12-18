use super::*;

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
