//! Automatic macOS Terminal.app & iTerm2 tab reconnect across reboots.
//!
//! When macOS reboots or Terminal.app restarts with Resume enabled, macOS
//! preserves each tab's `TERM_SESSION_ID` (Apple Terminal) or `ITERM_SESSION_ID`
//! (iTerm2) and launches a login shell in each restored tab.
//!
//! While an interactive persistent `oxssh` QUIC session is running in a tab with
//! `TERM_SESSION_ID` or `ITERM_SESSION_ID`, OxSSH records a `0600` atomic JSON
//! manifest under `<config_dir>/terminal_sessions/<sanitized-id>.json`:
//! - Removed on clean remote exit (`exit` / `Ctrl-D`) or explicit `~.`.
//! - Preserved on `SIGHUP`, `SIGTERM`, revoked TTY (`EIO`), `SIGKILL`, or reboot.
//!
//! On reboot, the lightweight shell hook checks `[ -f "<dir>/<id>.json" ]` (one
//! stat syscall, zero overhead on normal tabs) and invokes
//! `oxssh --restore-terminal-session`, which waits for Wi-Fi / Tailscale / SSH
//! agent unlock (cancellable via `Ctrl-C`) and reattaches directly into the live
//! remote persistent session with full 0-RTT & screen resync.
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero locks.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use oxssh_core::{OxError, Result, ResumeSecret, SessionId, paths};
use serde::{Deserialize, Serialize};

/// Guard environment variable preventing recursive `--restore-terminal-session` calls.
pub const ENV_OXSSH_IN_RESTORE: &str = "OXSSH_IN_RESTORE";
/// Opt-out environment variable disabling automatic restore for a shell invocation.
pub const ENV_OXSSH_NO_AUTO_RESTORE: &str = "OXSSH_NO_AUTO_RESTORE";

const HOOK_START_MARKER: &str = "# >>> oxssh macos-terminal-reconnect >>>";
const HOOK_END_MARKER: &str = "# <<< oxssh macos-terminal-reconnect <<<";

/// Persistent per-terminal-tab session restore record (`0600` JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalSessionRestoreRecord {
    pub term_session_id: String,
    pub host: String,
    pub quic_port: u16,
    pub session_id: SessionId,
    pub name: Option<String>,
    pub resume_secret: ResumeSecret,
    pub server_x25519_pub: Option<[u8; 32]>,
    #[serde(default)]
    pub host_key_fingerprint: Option<String>,
    pub oxssh_bin: PathBuf,
    /// Original CLI argv (excluding `argv[0]` and transient restore/attach flags).
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub updated_at_secs: u64,
}

/// Summary of files updated by [`install_macos_reconnect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosInstallReport {
    pub hook_script_path: PathBuf,
    pub sessions_dir: PathBuf,
    pub modified_rc_files: Vec<PathBuf>,
    pub manual_snippets: Vec<String>,
    pub terminal_defaults_updated: bool,
}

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
    let _ = oxssh_platform::privsep::create_private_dir(dir);
    let path = terminal_session_file_in(dir, &clean_id);
    if let Ok(bytes) = serde_json::to_vec_pretty(record) {
        let _ = write_private_file_atomic(&path, &bytes);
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
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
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

fn write_private_file_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path)
}

fn shell_single_quote(s: &str) -> String {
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
    write_private_file_atomic(&hook_script_path, script.as_bytes())?;

    let hook_q = shell_single_quote(&hook_script_path.display().to_string());
    let source_block = format!(
        "{HOOK_START_MARKER}\n[ -r {hook_q} ] && . {hook_q}\n{HOOK_END_MARKER}\n"
    );

    let mut modified_rc_files = Vec::new();
    let mut manual_snippets = Vec::new();

    // 1. Bash: prefer ~/.bashrc if writable regular file; if ~/.bashrc is a read-only
    //    Nix/Home-Manager symlink that sources ~/.bash_aliases, install cleanly into ~/.bash_aliases!
    let bashrc = home.join(".bashrc");
    let bash_aliases = home.join(".bash_aliases");
    if is_writable_regular_or_missing(&bashrc) {
        upsert_hook_block(&bashrc, &source_block)?;
        modified_rc_files.push(bashrc);
    } else if bashrc_sources_bash_aliases(&bashrc) && is_writable_regular_or_missing(&bash_aliases) {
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

/// Remove the installed macOS Terminal reconnect hook script and any RC blocks we added.
pub fn uninstall_macos_reconnect() -> Result<Vec<PathBuf>> {
    let home = paths::home_dir()
        .ok_or_else(|| OxError::Config("cannot determine user home directory".into()))?;
    uninstall_macos_reconnect_in(&home, &paths::config_dir())
}

/// Hermetic implementation of [`uninstall_macos_reconnect`].
pub fn uninstall_macos_reconnect_in(home: &Path, config_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut touched = Vec::new();
    let hook = config_dir.join("macos-terminal-reconnect.sh");
    if hook.exists() {
        let _ = std::fs::remove_file(&hook);
        touched.push(hook);
    }
    for name in [".bashrc", ".bash_aliases", ".zshrc"] {
        let p = home.join(name);
        if is_writable_regular_file(&p) && remove_hook_block(&p)? {
            touched.push(p);
        }
    }
    Ok(touched)
}

fn is_writable_regular_or_missing(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
        Ok(meta) => meta.file_type().is_file() && !meta.permissions().readonly(),
    }
}

fn is_writable_regular_file(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type().is_file() && !meta.permissions().readonly(),
        Err(_) => false,
    }
}

fn bashrc_sources_bash_aliases(bashrc: &Path) -> bool {
    std::fs::read_to_string(bashrc)
        .map(|s| s.contains(".bash_aliases"))
        .unwrap_or(false)
}

fn upsert_hook_block(path: &Path, block: &str) -> Result<()> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let stripped = strip_hook_block(&existing);
    let mut updated = stripped;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(block);
    std::fs::write(path, updated)?;
    Ok(())
}

fn remove_hook_block(path: &Path) -> Result<bool> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let stripped = strip_hook_block(&existing);
    if stripped == existing {
        return Ok(false);
    }
    std::fs::write(path, stripped)?;
    Ok(true)
}

fn strip_hook_block(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut inside = false;
    for line in content.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed == HOOK_START_MARKER {
            inside = true;
            continue;
        }
        if inside {
            if trimmed == HOOK_END_MARKER {
                inside = false;
            }
            continue;
        }
        out.push_str(line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_terminal_session_id_blocks_traversal_and_accepts_apple_uuids() {
        assert_eq!(
            sanitize_terminal_session_id("BB9AC8A3-200E-42CA-82BB-FF735827B4AC").as_deref(),
            Some("BB9AC8A3-200E-42CA-82BB-FF735827B4AC")
        );
        assert_eq!(
            sanitize_terminal_session_id("w0t0p0:E621E1F8-C36C-495A-93FC-0C247A3E6E5F").as_deref(),
            Some("w0t0p0:E621E1F8-C36C-495A-93FC-0C247A3E6E5F")
        );
        assert_eq!(sanitize_terminal_session_id(""), None);
        assert_eq!(sanitize_terminal_session_id(".."), None);
        assert_eq!(
            sanitize_terminal_session_id("../etc/passwd").as_deref(),
            Some(".._etc_passwd")
        );
    }

    #[test]
    fn strip_restore_args_removes_transient_flags_and_preserves_user_options() {
        let raw: Vec<String> = [
            "-p",
            "2323",
            "--attach",
            "deadbeef",
            "--screen-diff",
            "yes",
            "--restore-terminal-session",
            "--wait-for-network",
            "--attach=old",
            "--shell-assist",
            "tspapa",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(
            strip_restore_args(&raw),
            vec!["-p", "2323", "--screen-diff", "yes", "--shell-assist", "tspapa"]
        );
    }

    #[test]
    fn terminal_session_record_roundtrip_and_install_uninstall_on_symlinked_bashrc() {
        let tmp = std::env::temp_dir().join(format!(
            "oxssh-macos-restore-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        let home = tmp.join("home");
        let cfg = tmp.join("cfg");
        let nix_store = tmp.join("nix");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&nix_store).unwrap();

        // Simulate Nix Home Manager read-only symlinked ~/.bashrc sourcing ~/.bash_aliases.
        let nix_bashrc = nix_store.join("bashrc");
        std::fs::write(&nix_bashrc, "if [ -f ~/.bash_aliases ]; then . ~/.bash_aliases; fi\n")
            .unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&nix_bashrc, home.join(".bashrc")).unwrap();

        let report = install_macos_reconnect_in(&home, &cfg, Path::new("/Users/sirati/.local/bin/oxssh"))
            .expect("install hook");
        assert!(report.hook_script_path.is_file());
        #[cfg(unix)]
        assert!(report.modified_rc_files.contains(&home.join(".bash_aliases")));

        // Idempotent second install must not duplicate marker block.
        let _ = install_macos_reconnect_in(&home, &cfg, Path::new("/Users/sirati/.local/bin/oxssh"))
            .expect("reinstall hook");
        #[cfg(unix)]
        {
            let aliases = std::fs::read_to_string(home.join(".bash_aliases")).unwrap();
            assert_eq!(aliases.matches(HOOK_START_MARKER).count(), 1);
        }

        // Save, load, and remove a terminal session record.
        let sid = SessionId([0x42; 16]);
        let secret = ResumeSecret([0x99; 32]);
        let rec = TerminalSessionRestoreRecord {
            term_session_id: "BB9AC8A3-200E-42CA-82BB-FF735827B4AC".into(),
            host: "papa-nixos-desktop2026.tailb624ab.ts.net".into(),
            quic_port: 2323,
            session_id: sid,
            name: None,
            resume_secret: secret,
            server_x25519_pub: None,
            host_key_fingerprint: Some("SHA256:test".into()),
            oxssh_bin: PathBuf::from("/Users/sirati/.local/bin/oxssh"),
            args: vec!["-p".into(), "2323".into(), "tspapa".into()],
            cwd: None,
            updated_at_secs: 1_700_000_000,
        };
        save_terminal_session_record_in(&report.sessions_dir, &rec);
        let loaded = load_terminal_session_record_in(
            &report.sessions_dir,
            "BB9AC8A3-200E-42CA-82BB-FF735827B4AC",
        )
        .expect("load saved terminal record");
        assert_eq!(loaded, rec);

        remove_terminal_session_record_in(
            &report.sessions_dir,
            "BB9AC8A3-200E-42CA-82BB-FF735827B4AC",
        );
        assert!(
            load_terminal_session_record_in(
                &report.sessions_dir,
                "BB9AC8A3-200E-42CA-82BB-FF735827B4AC"
            )
            .is_none()
        );

        let removed = uninstall_macos_reconnect_in(&home, &cfg).expect("uninstall");
        assert!(!removed.is_empty());
        assert!(!report.hook_script_path.exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
