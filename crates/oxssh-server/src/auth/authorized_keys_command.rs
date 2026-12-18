use super::*;

/// Load `TrustedUserCAKeys` and `RevokedKeys` / KRL files from `eff`.
pub(super) fn load_ca_and_revoked(
    eff: &EffectiveServerConfig,
) -> Result<(Vec<String>, Option<Vec<u8>>)> {
    let mut ca_lines = Vec::new();
    if let Some(ref ca_path) = eff.trusted_user_ca_keys {
        let content = std::fs::read_to_string(ca_path).map_err(|e| {
            OxError::AuthFailed(format!(
                "failed to read TrustedUserCAKeys '{}': {e}",
                ca_path.display()
            ))
        })?;
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                ca_lines.push(trimmed.to_owned());
            }
        }
    }

    let revoked_bytes = if let Some(ref rev_path) = eff.revoked_keys {
        Some(std::fs::read(rev_path).map_err(|e| {
            OxError::AuthFailed(format!(
                "failed to read RevokedKeys '{}': {e}",
                rev_path.display()
            ))
        })?)
    } else {
        None
    };

    Ok((ca_lines, revoked_bytes))
}

/// Expand OpenSSH `sshd_config(5)` path tokens (`%%`, `%h` home dir, `%u` username,
/// `%U` numeric UID, `%d` home dir, and leading `~`) for `account`.
pub fn expand_server_path_tokens(pattern: &str, account: &UserAccountSummary) -> PathBuf {
    let home_str = account.home_dir.to_string_lossy();
    let uid_str = account.uid.to_string();
    let mut out = String::with_capacity(pattern.len() + 32);
    let mut chars = pattern.chars().peekable();

    if pattern == "~" {
        return account.home_dir.clone();
    }
    if let Some(rest) = pattern.strip_prefix("~/") {
        out.push_str(&home_str);
        out.push('/');
        chars = rest.chars().peekable();
    }

    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('h') | Some('d') => out.push_str(&home_str),
            Some('u') => out.push_str(&account.username),
            Some('U') => out.push_str(&uid_str),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }

    PathBuf::from(out)
}

/// Read all `AuthorizedKeysFile` entries for `account`, enforcing `StrictModes` on Unix.
pub(super) fn read_authorized_keys_files(
    eff: &EffectiveServerConfig,
    account: &UserAccountSummary,
    strict_modes: bool,
) -> String {
    let mut combined = String::new();
    for raw_pattern in &eff.authorized_keys_files {
        let candidate = expand_server_path_tokens(raw_pattern, account);
        let full_path = if candidate.is_absolute() {
            candidate
        } else {
            account.home_dir.join(candidate)
        };

        if !full_path.exists() {
            continue;
        }

        if strict_modes && let Err(err) = check_strict_modes(&full_path, account.uid) {
            tracing::warn!(
                user = %account.username,
                path = %full_path.display(),
                error = %err,
                "ignoring authorized_keys file due to StrictModes failure"
            );
            continue;
        }

        match std::fs::read_to_string(&full_path) {
            Ok(content) => {
                combined.push_str(&content);
                if !combined.ends_with('\n') {
                    combined.push('\n');
                }
            }
            Err(err) => {
                tracing::debug!(
                    user = %account.username,
                    path = %full_path.display(),
                    error = %err,
                    "failed to read authorized_keys file"
                );
            }
        }
    }
    combined
}

/// Execute `AuthorizedKeysCommand` with bounded output and strict timeout.
pub(super) async fn run_authorized_keys_command(
    eff: &EffectiveServerConfig,
    account: &UserAccountSummary,
    strict_modes: bool,
) -> Result<Option<String>> {
    let Some(ref cmd_spec) = eff.authorized_keys_command else {
        return Ok(None);
    };
    let trimmed = cmd_spec.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(None);
    }

    let mut parts = trimmed.split_whitespace();
    let Some(program) = parts.next() else {
        return Ok(None);
    };
    let prog_path = Path::new(program);
    if !prog_path.is_absolute() {
        return Err(OxError::Config(format!(
            "AuthorizedKeysCommand '{program}' must be an absolute path"
        )));
    }
    if strict_modes {
        check_strict_modes(prog_path, 0).or_else(|_| {
            // In unprivileged/single-user test setups, allow command owned by current EUID.
            let euid = oxssh_platform::current_euid();
            if euid != 0 {
                check_strict_modes(prog_path, euid)
            } else {
                Err(OxError::PermissionDenied(format!(
                    "AuthorizedKeysCommand '{}' failed StrictModes (must be root-owned and not group/world writable)",
                    prog_path.display()
                )))
            }
        })?;
    }

    let mut args = Vec::new();
    for raw_arg in parts {
        let replaced = raw_arg
            .replace("%%", "\x00PCT\x00")
            .replace("%u", &account.username)
            .replace("%h", &account.home_dir.to_string_lossy())
            .replace("%U", &account.uid.to_string())
            .replace("\x00PCT\x00", "%");
        args.push(replaced);
    }
    if args.is_empty() {
        // Default OpenSSH behavior: pass username as first arg if no tokens specified.
        args.push(account.username.clone());
    }

    let mut cmd = Command::new(prog_path);
    cmd.args(&args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);

    let mut child = cmd.spawn().map_err(|e| {
        OxError::AuthFailed(format!(
            "failed to spawn AuthorizedKeysCommand '{program}': {e}"
        ))
    })?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| OxError::AuthFailed("AuthorizedKeysCommand stdout missing".into()))?;

    let read_fut = async move {
        let mut buf = Vec::with_capacity(4096);
        let mut limited = stdout_pipe.take((MAX_AUTH_KEYS_CMD_STDOUT + 1) as u64);
        limited.read_to_end(&mut buf).await?;
        if buf.len() > MAX_AUTH_KEYS_CMD_STDOUT {
            return Err(OxError::FrameTooLarge {
                actual: buf.len(),
                max: MAX_AUTH_KEYS_CMD_STDOUT,
            });
        }
        let status = child.wait().await?;
        if !status.success() {
            return Err(OxError::AuthFailed(format!(
                "AuthorizedKeysCommand exited with status {status}"
            )));
        }
        String::from_utf8(buf)
            .map_err(|e| OxError::AuthFailed(format!("AuthorizedKeysCommand non-UTF8 output: {e}")))
    };

    match tokio::time::timeout(AUTH_KEYS_CMD_TIMEOUT, read_fut).await {
        Ok(Ok(text)) => Ok(Some(text)),
        Ok(Err(err)) => {
            tracing::warn!(user = %account.username, error = %err, "AuthorizedKeysCommand failed");
            Err(err)
        }
        Err(_) => Err(OxError::Timeout("AuthorizedKeysCommand timed out".into())),
    }
}
