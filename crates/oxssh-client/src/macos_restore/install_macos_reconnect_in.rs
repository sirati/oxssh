use super::*;

/// Sanitize a terminal tab session identifier (`TERM_SESSION_ID` / `ITERM_SESSION_ID`)
/// so it is strictly safe as a single filename component with zero path traversal.
#[must_use]
pub fn sanitize_terminal_session_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed == "." || trimmed == ".." {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.' | ':') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.chars().all(|c| c == '.' || c == '_') {
        return None;
    }
    Some(out)
}

/// Detect the current macOS terminal tab's persistent session identifier from environment
/// (`TERM_SESSION_ID` for Apple Terminal.app, `ITERM_SESSION_ID` for iTerm2).
#[must_use]
pub fn current_terminal_session_id() -> Option<String> {
    if let Ok(id) = std::env::var("TERM_SESSION_ID")
        && let Some(clean) = sanitize_terminal_session_id(&id)
    {
        return Some(clean);
    }
    if let Ok(id) = std::env::var("ITERM_SESSION_ID")
        && let Some(clean) = sanitize_terminal_session_id(&id)
    {
        return Some(clean);
    }
    None
}

/// Directory storing per-tab restore manifests (persists across reboots under `config_dir`).
#[must_use]
pub fn terminal_sessions_dir() -> PathBuf {
    paths::config_dir().join("terminal_sessions")
}

/// Path to the generated POSIX/Bash/Zsh reconnect hook script under `config_dir`.
#[must_use]
pub fn macos_reconnect_hook_path() -> PathBuf {
    paths::config_dir().join("macos-terminal-reconnect.sh")
}

/// Path to the JSON restore record for `sanitized_id` inside `dir`.
#[must_use]
pub fn terminal_session_file_in(dir: &Path, sanitized_id: &str) -> PathBuf {
    dir.join(format!("{sanitized_id}.json"))
}

/// Strip transient attach/restore flags from captured user `raw_argv` so re-invoking
/// `oxssh` on reboot injects the current `session_id` cleanly without duplicate flags.
#[must_use]
pub fn strip_restore_args(raw_argv: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw_argv.len());
    let mut i = 0usize;
    let mut after_double_dash = false;
    while i < raw_argv.len() {
        let arg = &raw_argv[i];
        if after_double_dash {
            out.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--" {
            after_double_dash = true;
            out.push(arg.clone());
            i += 1;
            continue;
        }
        if arg == "--attach" {
            i += 2;
            continue;
        }
        if arg.starts_with("--attach=")
            || arg == "--restore-terminal-session"
            || arg == "--wait-for-network"
        {
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    out
}

/// Current UNIX epoch seconds (monotonic-safe fallback to `0`).
#[must_use]
pub fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Persist `record` atomically with `0600` permissions inside `terminal_sessions_dir()`.
pub fn save_terminal_session_record(record: &TerminalSessionRestoreRecord) {
    save_terminal_session_record_in(&terminal_sessions_dir(), record);
}

/// Persist `record` atomically inside an explicit directory (also used in tests).
pub fn save_terminal_session_record_in(dir: &Path, record: &TerminalSessionRestoreRecord) {
    let Some(clean_id) = sanitize_terminal_session_id(&record.term_session_id) else {
        return;
    };
    if oxssh_platform::privsep::create_private_dir(dir).is_err() {
        return;
    }
    let path = terminal_session_file_in(dir, &clean_id);
    if let Ok(bytes) = serde_json::to_vec_pretty(record) {
        let _ = private_state::write(&path, &Zeroizing::new(bytes));
    }
}

/// Load a saved terminal-tab restore record for `term_session_id` from `terminal_sessions_dir()`.
#[must_use]
pub fn load_terminal_session_record(term_session_id: &str) -> Option<TerminalSessionRestoreRecord> {
    load_terminal_session_record_in(&terminal_sessions_dir(), term_session_id)
}

/// Load a saved terminal-tab restore record from an explicit directory.
#[must_use]
pub fn load_terminal_session_record_in(
    dir: &Path,
    term_session_id: &str,
) -> Option<TerminalSessionRestoreRecord> {
    let clean_id = sanitize_terminal_session_id(term_session_id)?;
    let path = terminal_session_file_in(dir, &clean_id);
    let bytes = private_state::read(&path).ok()?;
    let record: TerminalSessionRestoreRecord = serde_json::from_slice(&bytes).ok()?;
    (record.term_session_id == term_session_id).then_some(record)
}

/// Delete the saved terminal-tab restore record for `term_session_id`.
pub fn remove_terminal_session_record(term_session_id: &str) {
    remove_terminal_session_record_in(&terminal_sessions_dir(), term_session_id);
}

/// Delete a saved terminal-tab restore record from an explicit directory.
pub fn remove_terminal_session_record_in(dir: &Path, term_session_id: &str) {
    if let Some(clean_id) = sanitize_terminal_session_id(term_session_id) {
        let _ = std::fs::remove_file(terminal_session_file_in(dir, &clean_id));
    }
}

pub(super) fn shell_single_quote(s: &str) -> String {
    let escaped = s.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

/// Generate the portable Bash + Zsh macOS Terminal.app / iTerm2 auto-reconnect hook script.
#[must_use]
pub fn generate_macos_reconnect_hook(oxssh_bin: &Path, sessions_dir: &Path) -> String {
    let bin_q = shell_single_quote(&oxssh_bin.display().to_string());
    let dir_q = shell_single_quote(&sessions_dir.display().to_string());
    format!(
        r#"# OxSSH automatic macOS Terminal.app / iTerm2 reboot reconnect hook
# Generated by `oxssh --install-macos-reconnect`
_oxssh_macos_try_restore() {{
  [ -n "${{{in_restore}:-}}" ] && return 0
  [ -n "${{{no_restore}:-}}" ] && return 0
  [ -n "${{SSH_CONNECTION:-}}" ] && return 0
  [ -t 0 ] && [ -t 1 ] || return 0

  local _ox_tid="${{TERM_SESSION_ID:-${{ITERM_SESSION_ID:-}}}}"
  [ -n "$_ox_tid" ] || return 0
  # Strip any non-filename characters identically to OxSSH's Rust sanitizer (zero fork).
  local _ox_clean="${{_ox_tid//[!A-Za-z0-9._:-]/_}}"
  local _ox_rec={dir_q}"/${{_ox_clean}}.json"
  [ -f "$_ox_rec" ] || return 0

  local _ox_bin={bin_q}
  if [ ! -x "$_ox_bin" ]; then
    _ox_bin="$(command -v oxssh 2>/dev/null || true)"
  fi
  [ -n "$_ox_bin" ] && [ -x "$_ox_bin" ] || return 0

  {in_restore}=1 "$_ox_bin" --restore-terminal-session
}}

case "$-" in
  *i*) _oxssh_macos_try_restore ;;
esac
"#,
        in_restore = ENV_OXSSH_IN_RESTORE,
        no_restore = ENV_OXSSH_NO_AUTO_RESTORE,
    )
}

/// Install the macOS Terminal.app & iTerm2 automatic reboot reconnect hook for the current user.
pub fn install_macos_reconnect(oxssh_bin: &Path) -> Result<MacosInstallReport> {
    let home = paths::home_dir()
        .ok_or_else(|| OxError::Config("cannot determine user home directory".into()))?;
    let config_dir = paths::config_dir();
    #[allow(unused_mut)]
    let mut report = install_macos_reconnect_in(&home, &config_dir, oxssh_bin)?;

    #[cfg(target_os = "macos")]
    {
        // Ensure macOS Terminal.app preserves open windows/tabs across Quit and Reboot
        // even if System Settings has "Close windows when quitting an application" enabled.
        if let Ok(status) = std::process::Command::new("/usr/bin/defaults")
            .args([
                "write",
                "com.apple.Terminal",
                "NSQuitAlwaysKeepsWindows",
                "-bool",
                "true",
            ])
            .status()
            && status.success()
        {
            report.terminal_defaults_updated = true;
        }
    }

    Ok(report)
}

/// Hermetic implementation of [`install_macos_reconnect`] parameterized on `home` & `config_dir`.
pub fn install_macos_reconnect_in(
    home: &Path,
    config_dir: &Path,
    oxssh_bin: &Path,
) -> Result<MacosInstallReport> {
    oxssh_platform::privsep::create_private_dir(config_dir)?;
    let sessions_dir = config_dir.join("terminal_sessions");
    oxssh_platform::privsep::create_private_dir(&sessions_dir)?;

    let hook_script_path = config_dir.join("macos-terminal-reconnect.sh");
    let script = generate_macos_reconnect_hook(oxssh_bin, &sessions_dir);
    private_state::write(&hook_script_path, script.as_bytes())?;

    let hook_q = shell_single_quote(&hook_script_path.display().to_string());
    let source_block =
        format!("{HOOK_START_MARKER}\n[ -r {hook_q} ] && . {hook_q}\n{HOOK_END_MARKER}\n");

    let mut modified_rc_files = Vec::new();
    let mut manual_snippets = Vec::new();

    // 1. Bash: prefer ~/.bashrc if writable regular file; if ~/.bashrc is a read-only
    //    Nix/Home-Manager symlink that sources ~/.bash_aliases, install cleanly into ~/.bash_aliases!
    let bashrc = home.join(".bashrc");
    let bash_aliases = home.join(".bash_aliases");
    if is_writable_regular_or_missing(&bashrc) {
        upsert_hook_block(&bashrc, &source_block)?;
        modified_rc_files.push(bashrc);
    } else if bashrc_sources_bash_aliases(&bashrc) && is_writable_regular_or_missing(&bash_aliases)
    {
        upsert_hook_block(&bash_aliases, &source_block)?;
        modified_rc_files.push(bash_aliases);
    } else {
        manual_snippets.push(format!(
            "Bash ({} is read-only/managed): add `[ -r {hook_q} ] && . {hook_q}` to your bash config",
            bashrc.display()
        ));
    }

    // 2. Zsh: update ~/.zshrc if writable regular file; if symlinked (e.g. Nix), provide snippet.
    let zshrc = home.join(".zshrc");
    if zshrc.exists() || std::env::var("SHELL").is_ok_and(|s| s.ends_with("zsh")) {
        if is_writable_regular_or_missing(&zshrc) {
            upsert_hook_block(&zshrc, &source_block)?;
            modified_rc_files.push(zshrc);
        } else {
            manual_snippets.push(format!(
                "Zsh ({} is read-only/managed): add `[ -r {hook_q} ] && . {hook_q}` to your zsh config",
                zshrc.display()
            ));
        }
    }

    Ok(MacosInstallReport {
        hook_script_path,
        sessions_dir,
        modified_rc_files,
        manual_snippets,
        terminal_defaults_updated: false,
    })
}
