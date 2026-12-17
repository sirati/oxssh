//! Server-side authentication, user/group resolution, `StrictModes` checking,
//! `authorized_keys` + OpenSSH user certificate + `RevokedKeys`/KRL loading,
//! `AuthorizedKeysCommand` execution, and `/etc/shadow` SHA-256/SHA-512 password verification.
//!
//! Zero locks, zero `unsafe` code.

use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use oxssh_config::{EffectiveServerConfig, PermitRootLogin, ServerConfig};
use oxssh_core::{OxError, Result};
use oxssh_crypto::{
    AuthorizedKeysVerifier, AuthorizedPermissions, RevokedKeys, parse_openssh_pubkey,
};
use oxssh_platform::{UserIdentity, check_strict_modes};
use oxssh_ssh2::default_authorized_permissions;
use oxssh_transport::OxKbdInteractiveVerifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use ssh_key::PublicKey;
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use zeroize::Zeroizing;

/// Maximum bytes accepted from `AuthorizedKeysCommand` stdout (1 MiB).
const MAX_AUTH_KEYS_CMD_STDOUT: usize = 1024 * 1024;
/// Maximum runtime allowed for `AuthorizedKeysCommand`.
const AUTH_KEYS_CMD_TIMEOUT: Duration = Duration::from_secs(5);

/// Async password verification hook `(username, password, peer_ip) -> Result<Option<AuthorizedPermissions>>`.
pub type AsyncPasswordVerifier = Arc<
    dyn Fn(
            String,
            Zeroizing<String>,
            IpAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Option<AuthorizedPermissions>>> + Send>>
        + Send
        + Sync,
>;

/// Sync password verification hook `(username, password) -> bool` (used by SSH3 Basic auth).
pub type SyncPasswordVerifier = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

/// Optional programmatic authentication overrides (for tests and embedded servers).
#[derive(Clone, Default)]
pub struct ServerAuthOverrides {
    /// Static `AuthorizedKeysVerifier` used instead of reading user `~/.ssh/authorized_keys` files.
    pub static_authorized_keys: Option<Arc<AuthorizedKeysVerifier>>,
    /// Async password verifier callback.
    pub password_verifier: Option<AsyncPasswordVerifier>,
    /// Sync password verifier callback (for SSH3 Basic auth).
    pub sync_password_verifier: Option<SyncPasswordVerifier>,
    /// Keyboard-interactive verifier callback.
    pub kbd_interactive_verifier: Option<OxKbdInteractiveVerifier>,
    /// Allow usernames that do not exist in `/etc/passwd` to inherit the current process
    /// account (useful for loopback tests like `user = "alice"` without creating OS users).
    pub allow_virtual_users: bool,
}

impl fmt::Debug for ServerAuthOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerAuthOverrides")
            .field("has_static_authorized_keys", &self.static_authorized_keys.is_some())
            .field("has_password_verifier", &self.password_verifier.is_some())
            .field("has_sync_password_verifier", &self.sync_password_verifier.is_some())
            .field("has_kbd_interactive", &self.kbd_interactive_verifier.is_some())
            .field("allow_virtual_users", &self.allow_virtual_users)
            .finish()
    }
}

/// Serializable OS user account summary passed across the privsep IPC boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserAccountSummary {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub supplementary_gids: Vec<u32>,
    pub home_dir: PathBuf,
    pub shell: PathBuf,
    pub groups: Vec<String>,
}

impl UserAccountSummary {
    pub fn to_user_identity(&self) -> UserIdentity {
        UserIdentity {
            username: self.username.clone(),
            uid: self.uid,
            gid: self.gid,
            supplementary_gids: self.supplementary_gids.clone(),
            home_dir: self.home_dir.clone(),
            shell: self.shell.clone(),
        }
    }
}

/// Look up Unix group names for `username` by inspecting `UserIdentity` + `/etc/group`.
pub fn lookup_user_group_names(username: &str) -> Vec<String> {
    #[cfg(unix)]
    {
        let identity = UserIdentity::lookup(username).ok();
        let gids: Vec<u32> = identity
            .as_ref()
            .map(|id| {
                let mut v = id.supplementary_gids.clone();
                if !v.contains(&id.gid) {
                    v.push(id.gid);
                }
                v
            })
            .unwrap_or_default();

        let mut names = Vec::new();
        if let Ok(content) = std::fs::read_to_string("/etc/group") {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let mut parts = trimmed.split(':');
                let Some(group_name) = parts.next() else {
                    continue;
                };
                let _passwd = parts.next();
                let gid = parts.next().and_then(|s| s.parse::<u32>().ok());
                let members = parts.next().unwrap_or("");
                let matched_gid = gid.is_some_and(|g| gids.contains(&g));
                let matched_member = members
                    .split(',')
                    .any(|m| !m.is_empty() && m.trim() == username);
                if (matched_gid || matched_member) && !names.iter().any(|n| n == group_name) {
                    names.push(group_name.to_owned());
                }
            }
        }
        names
    }
    #[cfg(not(unix))]
    {
        let _ = username;
        Vec::new()
    }
}

/// Resolve an OS user account for authentication and session launch.
pub fn resolve_user_account(
    username: &str,
    single_user: bool,
    allow_virtual_users: bool,
) -> Result<UserAccountSummary> {
    if username.is_empty() || username.contains('\0') {
        return Err(OxError::AuthFailed("invalid empty username".into()));
    }

    if single_user {
        let current = UserIdentity::current()?;
        if !allow_virtual_users && current.username != username {
            return Err(OxError::AuthFailed(format!(
                "single-user mode only permits user '{}', rejected '{username}'",
                current.username
            )));
        }
        let groups = lookup_user_group_names(&current.username);
        return Ok(UserAccountSummary {
            username: username.to_owned(),
            uid: current.uid,
            gid: current.gid,
            supplementary_gids: current.supplementary_gids,
            home_dir: current.home_dir,
            shell: current.shell,
            groups,
        });
    }

    match UserIdentity::lookup(username) {
        Ok(id) => {
            let euid = oxssh_platform::current_euid();
            if euid != 0 && euid != id.uid {
                return Err(OxError::PermissionDenied(
                    "unprivileged server cannot assume another user identity".into(),
                ));
            }
            let groups = lookup_user_group_names(&id.username);
            Ok(UserAccountSummary {
                username: id.username,
                uid: id.uid,
                gid: id.gid,
                supplementary_gids: id.supplementary_gids,
                home_dir: id.home_dir,
                shell: id.shell,
                groups,
            })
        }
        Err(err) if allow_virtual_users => {
            let current = UserIdentity::current().map_err(|_| err)?;
            let groups = lookup_user_group_names(&current.username);
            Ok(UserAccountSummary {
                username: username.to_owned(),
                uid: current.uid,
                gid: current.gid,
                supplementary_gids: current.supplementary_gids,
                home_dir: current.home_dir,
                shell: current.shell,
                groups,
            })
        }
        Err(err) => Err(err),
    }
}

/// Resolve effective server configuration and user account for `(username, peer_ip)`.
pub fn resolve_effective_policy(
    config: &ServerConfig,
    username: &str,
    peer_ip: IpAddr,
    single_user: bool,
    allow_virtual_users: bool,
) -> Result<(EffectiveServerConfig, UserAccountSummary)> {
    let account = resolve_user_account(username, single_user, allow_virtual_users)?;
    let group_refs: Vec<&str> = account.groups.iter().map(String::as_str).collect();
    let eff = config.resolve_for_login(username, &group_refs, peer_ip);
    Ok((eff, account))
}

/// Enforce `PermitRootLogin::ForcedCommandsOnly` after key/certificate authorization.
pub fn enforce_root_forced_command_policy(
    username: &str,
    eff: &EffectiveServerConfig,
    perms: &AuthorizedPermissions,
) -> Result<()> {
    if username == "root"
        && eff.permit_root_login == PermitRootLogin::ForcedCommandsOnly
        && eff.force_command.as_deref().is_none_or(|cmd| {
            cmd.trim().is_empty() || cmd.trim().eq_ignore_ascii_case("none")
        })
        && perms.force_command.is_none()
    {
        return Err(OxError::AuthFailed(
            "root login requires a forced command (PermitRootLogin forced-commands-only)".into(),
        ));
    }
    Ok(())
}

/// Raw authorized_keys bundle suitable for crossing the privsep IPC channel or constructing
/// an [`AuthorizedKeysVerifier`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizedKeysBundle {
    pub raw_lines: String,
    pub trusted_ca_lines: Vec<String>,
    pub revoked_bytes: Option<Vec<u8>>,
}

impl AuthorizedKeysBundle {
    /// Materialize a validated [`AuthorizedKeysVerifier`] from this bundle.
    pub fn into_verifier(self) -> Result<AuthorizedKeysVerifier> {
        let mut verifier = AuthorizedKeysVerifier::parse(&self.raw_lines);
        if !self.trusted_ca_lines.is_empty() {
            let mut cas = Vec::with_capacity(self.trusted_ca_lines.len());
            for line in &self.trusted_ca_lines {
                cas.push(parse_openssh_pubkey(line)?);
            }
            verifier = verifier.with_trusted_user_cas(cas)?;
        }
        if let Some(ref bytes) = self.revoked_bytes {
            let revoked = RevokedKeys::parse_bytes(bytes)?;
            verifier = verifier.with_revoked_keys(revoked);
        }
        Ok(verifier)
    }
}

/// Load `TrustedUserCAKeys` and `RevokedKeys` / KRL files from `eff`.
fn load_ca_and_revoked(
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
fn read_authorized_keys_files(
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

        if strict_modes
            && let Err(err) = check_strict_modes(&full_path, account.uid)
        {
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
async fn run_authorized_keys_command(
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

/// Build an [`AuthorizedKeysVerifier`] for `(username, peer_ip)` enforcing policy,
/// `StrictModes`, `TrustedUserCAKeys`, `RevokedKeys`/KRL, and `AuthorizedKeysCommand`.
///
/// Does NOT early-return an error for unknown or disallowed users: returns an empty verifier
/// (zero entries, zero trusted CAs, so authorization always fails closed) paired with a denied
/// `EffectiveServerConfig` so callers still execute key parsing and signature verification work.
pub async fn resolve_authorized_keys_verifier(
    config: &ServerConfig,
    overrides: &ServerAuthOverrides,
    username: &str,
    peer_ip: IpAddr,
    single_user: bool,
    strict_modes: bool,
) -> Result<(Arc<AuthorizedKeysVerifier>, EffectiveServerConfig)> {
    let policy_res = resolve_effective_policy(
        config,
        username,
        peer_ip,
        single_user,
        overrides.allow_virtual_users,
    );

    let (eff, account) = match policy_res {
        Ok((eff, account)) => (eff, Some(account)),
        Err(err) => {
            tracing::debug!(
                user = %username,
                %peer_ip,
                error = %err,
                "user resolution failed during authorized_keys lookup; returning empty verifier"
            );
            let mut denied_eff = config.resolve_for_login(username, &[], peer_ip);
            denied_eff.login_allowed = false;
            return Ok((Arc::new(AuthorizedKeysVerifier::new()), denied_eff));
        }
    };

    if !eff.login_allowed || !eff.pubkey_authentication {
        tracing::debug!(
            user = %username,
            %peer_ip,
            login_allowed = eff.login_allowed,
            pubkey_auth = eff.pubkey_authentication,
            deny_reason = ?eff.deny_reason,
            "policy denied public key auth; returning empty verifier"
        );
        return Ok((Arc::new(AuthorizedKeysVerifier::new()), eff));
    }

    let account = account.expect("account is Some when policy resolution succeeded");

    if let Some(ref static_verifier) = overrides.static_authorized_keys {
        let (ca_lines, revoked_bytes) = load_ca_and_revoked(&eff)?;
        if ca_lines.is_empty() && revoked_bytes.is_none() {
            return Ok((Arc::clone(static_verifier), eff));
        }
        let mut cloned = (**static_verifier).clone();
        if !ca_lines.is_empty() {
            let mut cas = Vec::with_capacity(ca_lines.len());
            for line in &ca_lines {
                cas.push(parse_openssh_pubkey(line)?);
            }
            cloned = cloned.with_trusted_user_cas(cas)?;
        }
        if let Some(ref bytes) = revoked_bytes {
            cloned = cloned.with_revoked_keys(RevokedKeys::parse_bytes(bytes)?);
        }
        return Ok((Arc::new(cloned), eff));
    }

    let mut raw_lines = read_authorized_keys_files(&eff, &account, strict_modes);
    if let Ok(Some(cmd_out)) = run_authorized_keys_command(&eff, &account, strict_modes).await {
        raw_lines.push_str(&cmd_out);
        if !raw_lines.ends_with('\n') {
            raw_lines.push('\n');
        }
    }

    let (trusted_ca_lines, revoked_bytes) = load_ca_and_revoked(&eff)?;
    let bundle = AuthorizedKeysBundle {
        raw_lines,
        trusted_ca_lines,
        revoked_bytes,
    };
    let verifier = bundle.into_verifier()?;
    Ok((Arc::new(verifier), eff))
}

/// Resolve an [`AuthorizedKeysBundle`] (serializable across the privsep IPC channel).
///
/// Returns an empty bundle (zero keys, zero CAs) for unknown or disallowed users instead of
/// early-returning an error so callers execute uniform key/signature verification work.
pub async fn resolve_authorized_keys_bundle(
    config: &ServerConfig,
    overrides: &ServerAuthOverrides,
    username: &str,
    peer_ip: IpAddr,
    single_user: bool,
    strict_modes: bool,
) -> Result<(AuthorizedKeysBundle, EffectiveServerConfig)> {
    let policy_res = resolve_effective_policy(
        config,
        username,
        peer_ip,
        single_user,
        overrides.allow_virtual_users,
    );

    let (eff, account) = match policy_res {
        Ok((eff, account)) => (eff, Some(account)),
        Err(err) => {
            tracing::debug!(
                user = %username,
                %peer_ip,
                error = %err,
                "user resolution failed during authorized_keys bundle lookup; returning empty bundle"
            );
            let mut denied_eff = config.resolve_for_login(username, &[], peer_ip);
            denied_eff.login_allowed = false;
            return Ok((
                AuthorizedKeysBundle {
                    raw_lines: String::new(),
                    trusted_ca_lines: Vec::new(),
                    revoked_bytes: None,
                },
                denied_eff,
            ));
        }
    };

    if !eff.login_allowed || !eff.pubkey_authentication {
        tracing::debug!(
            user = %username,
            %peer_ip,
            login_allowed = eff.login_allowed,
            pubkey_auth = eff.pubkey_authentication,
            "policy denied public key auth; returning empty bundle"
        );
        return Ok((
            AuthorizedKeysBundle {
                raw_lines: String::new(),
                trusted_ca_lines: Vec::new(),
                revoked_bytes: None,
            },
            eff,
        ));
    }

    let account = account.expect("account is Some when policy resolution succeeded");

    let mut raw_lines = if let Some(ref static_v) = overrides.static_authorized_keys {
        // A static verifier has no lossless text export. Never turn restricted
        // entries into bare keys or discard a revocation attached to the verifier.
        let mut out = String::new();
        for entry in static_v.entries() {
            if entry.options != oxssh_crypto::AuthorizedKeyOptions::default() {
                return Err(OxError::Config(
                    "static key options cannot be exported over privsep IPC".into(),
                ));
            }
            if static_v.authorize(username, &entry.public_key, peer_ip).is_ok() {
                out.push_str(&oxssh_crypto::format_openssh_pubkey(&entry.public_key)?);
                out.push('\n');
            }
        }
        out
    } else {
        read_authorized_keys_files(&eff, &account, strict_modes)
    };

    if overrides.static_authorized_keys.is_none()
        && let Ok(Some(cmd_out)) = run_authorized_keys_command(&eff, &account, strict_modes).await
    {
        raw_lines.push_str(&cmd_out);
        if !raw_lines.ends_with('\n') {
            raw_lines.push('\n');
        }
    }

    let (trusted_ca_lines, revoked_bytes) = load_ca_and_revoked(&eff)?;
    Ok((
        AuthorizedKeysBundle {
            raw_lines,
            trusted_ca_lines,
            revoked_bytes,
        },
        eff,
    ))
}

/// Synchronous `authorized_keys` lookup for SSH3's synchronous `AuthorizedKeysLookup` hook.
///
/// Safe to call from both `current_thread` and `multi_thread` Tokio runtimes without locks.
/// Returns an empty `AuthorizedKeysVerifier` for unknown/disallowed users so SSH3 JWT
/// verification still executes dummy Ed25519 signature verification work.
pub fn resolve_authorized_keys_sync(
    config: &ServerConfig,
    overrides: &ServerAuthOverrides,
    username: &str,
    peer_ip: IpAddr,
    single_user: bool,
    strict_modes: bool,
) -> Option<AuthorizedKeysVerifier> {
    let Ok((eff, account)) = resolve_effective_policy(
        config,
        username,
        peer_ip,
        single_user,
        overrides.allow_virtual_users,
    ) else {
        return Some(AuthorizedKeysVerifier::new());
    };
    if !eff.login_allowed || !eff.pubkey_authentication {
        return Some(AuthorizedKeysVerifier::new());
    }

    let (ca_lines, revoked_bytes) = load_ca_and_revoked(&eff).ok()?;
    if let Some(ref static_v) = overrides.static_authorized_keys {
        let mut v = (**static_v).clone();
        if !ca_lines.is_empty() {
            let cas: Vec<PublicKey> = ca_lines
                .iter()
                .filter_map(|l| parse_openssh_pubkey(l).ok())
                .collect();
            v = v.with_trusted_user_cas(cas).ok()?;
        }
        if let Some(ref bytes) = revoked_bytes {
            v = v.with_revoked_keys(RevokedKeys::parse_bytes(bytes).ok()?);
        }
        return Some(v);
    }

    let raw_lines = read_authorized_keys_files(&eff, &account, strict_modes);
    let bundle = AuthorizedKeysBundle {
        raw_lines,
        trusted_ca_lines: ca_lines,
        revoked_bytes,
    };
    bundle.into_verifier().ok()
}

fn password_auth_enabled_in_config(config: &ServerConfig) -> bool {
    config.password_authentication
        || config
            .match_blocks
            .iter()
            .any(|m| m.password_authentication == Some(true))
}

/// Verify a password login against `EffectiveServerConfig`, optional programmatic override,
/// and (on Unix when running privileged) `/etc/shadow` SHA-256 (`$5$`) / SHA-512 (`$6$`).
pub async fn verify_password(
    config: &ServerConfig,
    overrides: &ServerAuthOverrides,
    username: &str,
    password: Zeroizing<String>,
    peer_ip: IpAddr,
    single_user: bool,
) -> Result<Option<(AuthorizedPermissions, EffectiveServerConfig)>> {
    let pw_enabled = password_auth_enabled_in_config(config);

    let (eff, _account) = match resolve_effective_policy(
        config,
        username,
        peer_ip,
        single_user,
        overrides.allow_virtual_users,
    ) {
        Ok(pair) => pair,
        Err(err) => {
            tracing::debug!(
                user = %username,
                %peer_ip,
                error = %err,
                "password auth user lookup failed"
            );
            if pw_enabled {
                let _ = std::hint::black_box(verify_shadow_crypt_hash(
                    password.as_bytes(),
                    DUMMY_SHADOW_SHA512_HASH,
                ));
            }
            return Ok(None);
        }
    };

    if !eff.login_allowed || !eff.allows_password_for(username) {
        tracing::debug!(
            user = %username,
            %peer_ip,
            login_allowed = eff.login_allowed,
            "password auth denied by policy"
        );
        if pw_enabled || eff.password_authentication {
            let _ = std::hint::black_box(verify_shadow_crypt_hash(
                password.as_bytes(),
                DUMMY_SHADOW_SHA512_HASH,
            ));
        }
        return Ok(None);
    }

    if let Some(ref verifier) = overrides.password_verifier {
        return match verifier(username.to_owned(), password, peer_ip).await? {
            Some(perms) => Ok(Some((perms, eff))),
            None => Ok(None),
        };
    }

    if let Some(ref sync_verifier) = overrides.sync_password_verifier {
        if sync_verifier(username, &password) {
            return Ok(Some((default_authorized_permissions(), eff)));
        }
        return Ok(None);
    }

    #[cfg(unix)]
    {
        if verify_unix_shadow_password(username, &password) {
            return Ok(Some((default_authorized_permissions(), eff)));
        }
    }

    Ok(None)
}

/// Synchronous password verification helper for SSH3 HTTP Basic auth.
pub fn verify_password_sync(
    config: &ServerConfig,
    overrides: &ServerAuthOverrides,
    username: &str,
    password: &str,
    peer_ip: IpAddr,
    single_user: bool,
) -> bool {
    let pw_enabled = password_auth_enabled_in_config(config);

    let Ok((eff, _)) = resolve_effective_policy(
        config,
        username,
        peer_ip,
        single_user,
        overrides.allow_virtual_users,
    ) else {
        if pw_enabled {
            let _ = std::hint::black_box(verify_shadow_crypt_hash(
                password.as_bytes(),
                DUMMY_SHADOW_SHA512_HASH,
            ));
        }
        return false;
    };
    if !eff.login_allowed || !eff.allows_password_for(username) {
        if pw_enabled || eff.password_authentication {
            let _ = std::hint::black_box(verify_shadow_crypt_hash(
                password.as_bytes(),
                DUMMY_SHADOW_SHA512_HASH,
            ));
        }
        return false;
    }
    if let Some(ref sync_v) = overrides.sync_password_verifier {
        return sync_v(username, password);
    }
    #[cfg(unix)]
    {
        verify_unix_shadow_password(username, password)
    }
    #[cfg(not(unix))]
    {
        let _ = password;
        false
    }
}

// ============================================================================
// Pure-Rust Unix `/etc/shadow` SHA-256 ($5$) & SHA-512 ($6$) crypt verifier
// (Ulrich Drepper specification — zero unsafe code, constant-time comparison)
// ============================================================================

const CRYPT_B64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Fixed valid 5000-round `$6$` SHA-512 shadow hash executed for unknown, locked, disallowed,
/// or unsupported-scheme accounts so password verification timing matches a real shadow check.
const DUMMY_SHADOW_SHA512_HASH: &str = "$6$oxsshdummysalt01$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1";

fn is_supported_shadow_crypt_hash(hash: &str) -> bool {
    if hash.is_empty() || hash.starts_with('!') || hash.starts_with('*') {
        return false;
    }
    let Some(rest) = hash.strip_prefix('$') else {
        return false;
    };
    let Some((alg, after_alg)) = rest.split_once('$') else {
        return false;
    };
    if alg != "5" && alg != "6" {
        return false;
    }
    let after_rounds = if let Some(r_rest) = after_alg.strip_prefix("rounds=") {
        let Some((r_str, rem)) = r_rest.split_once('$') else {
            return false;
        };
        if r_str.parse::<usize>().is_err() {
            return false;
        }
        rem
    } else {
        after_alg
    };
    after_rounds.contains('$')
}

/// Scan an entire `/etc/shadow` buffer without `break`, selecting either the matching eligible
/// `$5$`/`$6$` hash or [`DUMMY_SHADOW_SHA512_HASH`], always executing `verify_shadow_crypt_hash`,
/// and returning `eligible & hash_ok`.
fn verify_shadow_content(content: Option<&str>, username: &str, password: &str) -> bool {
    let mut selected_hash: &str = DUMMY_SHADOW_SHA512_HASH;
    let mut eligible = false;

    if let Some(text) = content {
        for line in text.lines() {
            let mut parts = line.split(':');
            let user = parts.next().unwrap_or("");
            let hash = parts.next().unwrap_or("");
            let user_matches = ct_eq_bytes(user.as_bytes(), username.as_bytes());
            let hash_supported = is_supported_shadow_crypt_hash(hash);
            if user_matches & hash_supported & !eligible {
                selected_hash = hash;
                eligible = true;
            }
        }
    }

    let hash_ok = verify_shadow_crypt_hash(password.as_bytes(), selected_hash);
    eligible & hash_ok
}

#[cfg(unix)]
fn verify_unix_shadow_password(username: &str, password: &str) -> bool {
    let content = std::fs::read_to_string("/etc/shadow").ok();
    verify_shadow_content(content.as_deref(), username, password)
}

/// Verify `password` against a glibc/Unix `$5$` (SHA-256) or `$6$` (SHA-512) shadow hash string.
pub fn verify_shadow_crypt_hash(password: &[u8], expected_hash: &str) -> bool {
    let Some(rest) = expected_hash.strip_prefix('$') else {
        return false;
    };
    let Some((alg, after_alg)) = rest.split_once('$') else {
        return false;
    };
    let (rounds, after_rounds) = if let Some(r_rest) = after_alg.strip_prefix("rounds=") {
        let Some((r_str, rem)) = r_rest.split_once('$') else {
            return false;
        };
        let Ok(r) = r_str.parse::<usize>() else {
            return false;
        };
        (r.clamp(1000, 999_999_999), rem)
    } else {
        (5000usize, after_alg)
    };
    let Some((salt_str, _digest_str)) = after_rounds.split_once('$') else {
        return false;
    };
    let salt = &salt_str.as_bytes()[..salt_str.len().min(16)];
    let has_explicit_rounds = after_alg.starts_with("rounds=");

    let computed = match alg {
        "5" => sha256_crypt(password, salt, rounds, has_explicit_rounds),
        "6" => sha512_crypt(password, salt, rounds, has_explicit_rounds),
        _ => return false,
    };

    ct_eq_bytes(computed.as_bytes(), expected_hash.as_bytes())
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    aws_lc_rs::constant_time::verify_slices_are_equal(&da, &db).is_ok()
}

fn b64_from_24bit(out: &mut String, b2: u8, b1: u8, b0: u8, n: usize) {
    let mut w = ((b2 as u32) << 16) | ((b1 as u32) << 8) | (b0 as u32);
    for _ in 0..n {
        out.push(CRYPT_B64[(w & 0x3f) as usize] as char);
        w >>= 6;
    }
}

fn repeat_bytes(src: &[u8], target_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(target_len);
    let mut rem = target_len;
    while rem >= src.len() {
        out.extend_from_slice(src);
        rem -= src.len();
    }
    out.extend_from_slice(&src[..rem]);
    out
}

fn sha256_crypt(key: &[u8], salt: &[u8], rounds: usize, include_rounds: bool) -> String {
    let mut b = Sha256::new();
    b.update(key);
    b.update(salt);
    b.update(key);
    let digest_b = b.finalize();

    let mut a = Sha256::new();
    a.update(key);
    a.update(salt);
    let mut cnt = key.len();
    while cnt > 32 {
        a.update(digest_b);
        cnt -= 32;
    }
    a.update(&digest_b[..cnt]);
    let mut klen = key.len();
    while klen > 0 {
        if (klen & 1) != 0 {
            a.update(digest_b);
        } else {
            a.update(key);
        }
        klen >>= 1;
    }
    let mut digest_a: [u8; 32] = a.finalize().into();

    let mut dp = Sha256::new();
    for _ in 0..key.len() {
        dp.update(key);
    }
    let p = repeat_bytes(&dp.finalize(), key.len());

    let mut ds = Sha256::new();
    for _ in 0..(16 + digest_a[0] as usize) {
        ds.update(salt);
    }
    let s = repeat_bytes(&ds.finalize(), salt.len());

    for i in 0..rounds {
        let mut c = Sha256::new();
        if (i & 1) != 0 {
            c.update(&p);
        } else {
            c.update(digest_a);
        }
        if i % 3 != 0 {
            c.update(&s);
        }
        if i % 7 != 0 {
            c.update(&p);
        }
        if (i & 1) != 0 {
            c.update(digest_a);
        } else {
            c.update(&p);
        }
        digest_a = c.finalize().into();
    }

    let mut out = String::with_capacity(80);
    out.push_str("$5$");
    if include_rounds {
        out.push_str(&format!("rounds={rounds}$"));
    }
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');
    b64_from_24bit(&mut out, digest_a[0], digest_a[10], digest_a[20], 4);
    b64_from_24bit(&mut out, digest_a[21], digest_a[1], digest_a[11], 4);
    b64_from_24bit(&mut out, digest_a[12], digest_a[22], digest_a[2], 4);
    b64_from_24bit(&mut out, digest_a[3], digest_a[13], digest_a[23], 4);
    b64_from_24bit(&mut out, digest_a[24], digest_a[4], digest_a[14], 4);
    b64_from_24bit(&mut out, digest_a[15], digest_a[25], digest_a[5], 4);
    b64_from_24bit(&mut out, digest_a[6], digest_a[16], digest_a[26], 4);
    b64_from_24bit(&mut out, digest_a[27], digest_a[7], digest_a[17], 4);
    b64_from_24bit(&mut out, digest_a[18], digest_a[28], digest_a[8], 4);
    b64_from_24bit(&mut out, digest_a[9], digest_a[19], digest_a[29], 4);
    b64_from_24bit(&mut out, 0, digest_a[31], digest_a[30], 3);
    out
}

fn sha512_crypt(key: &[u8], salt: &[u8], rounds: usize, include_rounds: bool) -> String {
    let mut b = Sha512::new();
    b.update(key);
    b.update(salt);
    b.update(key);
    let digest_b = b.finalize();

    let mut a = Sha512::new();
    a.update(key);
    a.update(salt);
    let mut cnt = key.len();
    while cnt > 64 {
        a.update(digest_b);
        cnt -= 64;
    }
    a.update(&digest_b[..cnt]);
    let mut klen = key.len();
    while klen > 0 {
        if (klen & 1) != 0 {
            a.update(digest_b);
        } else {
            a.update(key);
        }
        klen >>= 1;
    }
    let mut digest_a: [u8; 64] = a.finalize().into();

    let mut dp = Sha512::new();
    for _ in 0..key.len() {
        dp.update(key);
    }
    let p = repeat_bytes(&dp.finalize(), key.len());

    let mut ds = Sha512::new();
    for _ in 0..(16 + digest_a[0] as usize) {
        ds.update(salt);
    }
    let s = repeat_bytes(&ds.finalize(), salt.len());

    for i in 0..rounds {
        let mut c = Sha512::new();
        if (i & 1) != 0 {
            c.update(&p);
        } else {
            c.update(digest_a);
        }
        if i % 3 != 0 {
            c.update(&s);
        }
        if i % 7 != 0 {
            c.update(&p);
        }
        if (i & 1) != 0 {
            c.update(digest_a);
        } else {
            c.update(&p);
        }
        digest_a = c.finalize().into();
    }

    let mut out = String::with_capacity(128);
    out.push_str("$6$");
    if include_rounds {
        out.push_str(&format!("rounds={rounds}$"));
    }
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');
    b64_from_24bit(&mut out, digest_a[0], digest_a[21], digest_a[42], 4);
    b64_from_24bit(&mut out, digest_a[22], digest_a[43], digest_a[1], 4);
    b64_from_24bit(&mut out, digest_a[44], digest_a[2], digest_a[23], 4);
    b64_from_24bit(&mut out, digest_a[3], digest_a[24], digest_a[45], 4);
    b64_from_24bit(&mut out, digest_a[25], digest_a[46], digest_a[4], 4);
    b64_from_24bit(&mut out, digest_a[47], digest_a[5], digest_a[26], 4);
    b64_from_24bit(&mut out, digest_a[6], digest_a[27], digest_a[48], 4);
    b64_from_24bit(&mut out, digest_a[28], digest_a[49], digest_a[7], 4);
    b64_from_24bit(&mut out, digest_a[50], digest_a[8], digest_a[29], 4);
    b64_from_24bit(&mut out, digest_a[9], digest_a[30], digest_a[51], 4);
    b64_from_24bit(&mut out, digest_a[31], digest_a[52], digest_a[10], 4);
    b64_from_24bit(&mut out, digest_a[53], digest_a[11], digest_a[32], 4);
    b64_from_24bit(&mut out, digest_a[12], digest_a[33], digest_a[54], 4);
    b64_from_24bit(&mut out, digest_a[34], digest_a[55], digest_a[13], 4);
    b64_from_24bit(&mut out, digest_a[56], digest_a[14], digest_a[35], 4);
    b64_from_24bit(&mut out, digest_a[15], digest_a[36], digest_a[57], 4);
    b64_from_24bit(&mut out, digest_a[37], digest_a[58], digest_a[16], 4);
    b64_from_24bit(&mut out, digest_a[59], digest_a[17], digest_a[38], 4);
    b64_from_24bit(&mut out, digest_a[18], digest_a[39], digest_a[60], 4);
    b64_from_24bit(&mut out, digest_a[40], digest_a[61], digest_a[19], 4);
    b64_from_24bit(&mut out, digest_a[62], digest_a[20], digest_a[41], 4);
    b64_from_24bit(&mut out, 0, 0, digest_a[63], 2);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_sha256_and_sha512_official_test_vectors() {
        // Official Ulrich Drepper SHA-256 crypt test vector:
        let expected_256 = "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5";
        assert!(verify_shadow_crypt_hash(b"Hello world!", expected_256));
        assert!(!verify_shadow_crypt_hash(b"Wrong password", expected_256));

        // Official Ulrich Drepper SHA-512 crypt test vector:
        let expected_512 = "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1";
        assert!(verify_shadow_crypt_hash(b"Hello world!", expected_512));
        assert!(!verify_shadow_crypt_hash(b"Wrong password", expected_512));

        // Explicit rounds=10000 SHA-512 test vector (16-byte truncated salt per Drepper spec):
        let expected_rounds = "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.";
        assert!(verify_shadow_crypt_hash(b"Hello world!", expected_rounds));
    }

    #[test]
    fn shadow_content_scans_full_buffer_and_handles_locked_unknown_and_unsupported() {
        let shadow = "\
root:!:19000:0:99999:7:::
daemon:*:19000:0:99999:7:::
modern:$y$j9T$abcdefghijklmnop$0123456789abcdef:19000:0:99999:7:::
alice:$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1:19000:0:99999:7:::
bob:$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5:19000:0:99999:7:::
";
        assert!(verify_shadow_content(Some(shadow), "alice", "Hello world!"));
        assert!(!verify_shadow_content(Some(shadow), "alice", "Wrong password"));
        assert!(verify_shadow_content(Some(shadow), "bob", "Hello world!"));
        assert!(!verify_shadow_content(Some(shadow), "root", "Hello world!"));
        assert!(!verify_shadow_content(Some(shadow), "daemon", "Hello world!"));
        assert!(!verify_shadow_content(Some(shadow), "modern", "Hello world!"));
        assert!(!verify_shadow_content(Some(shadow), "nonexistent", "Hello world!"));
        assert!(!verify_shadow_content(None, "alice", "Hello world!"));
    }

    #[tokio::test]
    async fn resolve_authorized_keys_does_not_early_error_for_unknown_user() {
        let cfg = ServerConfig::default();
        let overrides = ServerAuthOverrides {
            allow_virtual_users: false,
            ..Default::default()
        };
        let (verifier, eff) = resolve_authorized_keys_verifier(
            &cfg,
            &overrides,
            "oxssh_nonexistent_user_99999",
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            false,
            false,
        )
        .await
        .expect("unknown user must return empty fail-closed verifier rather than short-circuit error");
        assert!(!eff.login_allowed);
        assert!(verifier.entries().is_empty());

        let sync_verifier = resolve_authorized_keys_sync(
            &cfg,
            &overrides,
            "oxssh_nonexistent_user_99999",
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            false,
            false,
        )
        .expect("sync lookup must return empty fail-closed verifier for unknown user");
        assert!(sync_verifier.entries().is_empty());
    }
}
