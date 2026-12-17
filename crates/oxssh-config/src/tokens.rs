//! OpenSSH `%`-token expansion (`%%`, `%h`, `%n`, `%p`, `%r`, `%u`, `%i`, `%L`,
//! `%l`, `%d`, `%C`, plus `%k`, `%j`, `%T`) and tilde (`~`) path expansion.

use oxssh_core::{OxError, Result};
use std::path::{Path, PathBuf};

/// Runtime context used to expand `%`-tokens in OpenSSH client configuration values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenContext {
    /// Target remote hostname (`%h`).
    pub remote_host: String,
    /// Original target hostname as passed on the command line (`%n`).
    pub original_host: String,
    /// Target remote port (`%p`).
    pub remote_port: u16,
    /// Target remote username (`%r`).
    pub remote_user: String,
    /// Local username (`%u`).
    pub local_user: String,
    /// Local numeric user ID (`%i`).
    pub local_uid: u32,
    /// Full local hostname (`%l`).
    pub local_hostname: String,
    /// Local user home directory (`%d`).
    pub home_dir: PathBuf,
    /// Host key alias (`%k`), falls back to `remote_host` if `None`.
    pub host_key_alias: Option<String>,
    /// Jump host specification (`%j`), empty if `None`.
    pub jump_host: Option<String>,
    /// Local tunnel device name (`%T`), `"NONE"` if `None`.
    pub tunnel_device: Option<String>,
}

impl TokenContext {
    /// Returns the first label of the local hostname (`%L`).
    pub fn short_local_hostname(&self) -> &str {
        self.local_hostname
            .split('.')
            .next()
            .unwrap_or(&self.local_hostname)
    }

    /// Keep the OpenSSH-compatible 40 hex character width. Frame each
    /// field so host, port and username boundaries cannot be reinterpreted.
    pub fn connection_hash(&self) -> String {
        let mut hasher = blake3::Hasher::new_derive_key("oxssh control path v2");
        for field in [
            self.local_hostname.as_bytes(),
            self.remote_host.as_bytes(),
            &self.remote_port.to_be_bytes(),
            self.remote_user.as_bytes(),
            self.jump_host.as_deref().unwrap_or_default().as_bytes(),
            self.host_key_alias
                .as_deref()
                .unwrap_or_default()
                .as_bytes(),
        ] {
            hasher.update(&(field.len() as u64).to_be_bytes());
            hasher.update(field);
        }
        hex::encode(&hasher.finalize().as_bytes()[..20])
    }
}

/// Expands OpenSSH `%`-tokens in `input` using `ctx`.
///
/// Supported tokens:
/// - `%%` literal `%`
/// - `%h` remote hostname
/// - `%n` original command-line hostname
/// - `%p` remote port
/// - `%r` remote username
/// - `%u` local username
/// - `%i` local numeric UID
/// - `%L` first component of local hostname
/// - `%l` full local hostname
/// - `%d` local user home directory
/// - `%C` route-specific BLAKE3 hash (40 hex chars)
/// - `%k` host key alias (or remote hostname)
/// - `%j` jump host
/// - `%T` local tunnel device name
pub fn expand_tokens(input: &str, ctx: &TokenContext) -> Result<String> {
    expand(input, ctx, false)
}

/// Only validate substituted fields. Configured shell syntax remains intact.
/// Quoting a value without knowing the surrounding shell grammar is unsafe.
pub(crate) fn expand_command(input: &str, ctx: &TokenContext) -> Result<String> {
    expand(input, ctx, true)
}

fn expand(input: &str, ctx: &TokenContext, command: bool) -> Result<String> {
    if !input.contains('%') {
        return Ok(input.to_string());
    }

    let mut out = String::with_capacity(input.len() + 32);
    let mut chars = input.chars();

    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        let Some(tok) = chars.next() else {
            return Err(OxError::Config(format!(
                "trailing '%' in token string: '{input}'"
            )));
        };
        let start = out.len();
        match tok {
            '%' => out.push('%'),
            'h' => out.push_str(&ctx.remote_host),
            'n' => out.push_str(&ctx.original_host),
            'p' => out.push_str(&ctx.remote_port.to_string()),
            'r' => out.push_str(&ctx.remote_user),
            'u' => out.push_str(&ctx.local_user),
            'i' => out.push_str(&ctx.local_uid.to_string()),
            'L' => out.push_str(ctx.short_local_hostname()),
            'l' => out.push_str(&ctx.local_hostname),
            'd' => out.push_str(&ctx.home_dir.to_string_lossy()),
            'C' => out.push_str(&ctx.connection_hash()),
            'k' => out.push_str(ctx.host_key_alias.as_deref().unwrap_or(&ctx.remote_host)),
            'j' => {
                if let Some(j) = ctx.jump_host.as_deref() {
                    out.push_str(j);
                }
            }
            'T' => out.push_str(ctx.tunnel_device.as_deref().unwrap_or("NONE")),
            other => {
                return Err(OxError::Config(format!(
                    "unsupported percent token '%{other}' in '{input}'"
                )));
            }
        }
        if command && tok != '%' {
            let value = &out[start..];
            if value.starts_with('-')
                || !value.chars().all(|c| {
                    c.is_ascii_alphanumeric()
                        || "._-@,:/+".contains(c)
                        || (cfg!(unix) && c == '%')
                        || (tok == 'j' && matches!(c, '[' | ']'))
                })
            {
                return Err(OxError::Config(format!(
                    "unsafe value for %{tok} in command"
                )));
            }
        }
    }

    Ok(out)
}

/// Expands `%%` and `%h` in `HostName` directives (matching OpenSSH `ssh_config(5)`).
pub fn expand_hostname_tokens(hostname_template: &str, current_host: &str) -> Result<String> {
    if !hostname_template.contains('%') {
        return Ok(hostname_template.to_string());
    }

    let mut out = String::with_capacity(hostname_template.len() + current_host.len());
    let mut chars = hostname_template.chars();

    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('%') => out.push('%'),
            Some('h') => out.push_str(current_host),
            Some(other) => {
                return Err(OxError::Config(format!(
                    "unsupported token '%{other}' in HostName '{hostname_template}'"
                )));
            }
            None => {
                return Err(OxError::Config(format!(
                    "trailing '%' in HostName '{hostname_template}'"
                )));
            }
        }
    }

    Ok(out)
}

/// Expands a leading `~` or `~/` (or `~\` on Windows) relative to `home_dir`.
pub fn expand_tilde(path: &str, home_dir: &Path) -> PathBuf {
    if path == "~" {
        return home_dir.to_path_buf();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return home_dir.join(rest);
    }
    #[cfg(windows)]
    if let Some(rest) = path.strip_prefix("~\\") {
        return home_dir.join(rest);
    }
    PathBuf::from(path)
}

/// Expands both `%`-tokens and a leading `~` for path-valued options.
pub fn expand_path_tokens(raw: &str, ctx: &TokenContext) -> Result<PathBuf> {
    let expanded = expand_tokens(raw, ctx)?;
    Ok(expand_tilde(&expanded, &ctx.home_dir))
}

/// Detects the current local username safely without unsafe FFI calls.
pub fn detect_local_user() -> String {
    for key in ["USER", "LOGNAME", "USERNAME"] {
        if let Ok(val) = std::env::var(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    "unknown".to_string()
}

/// Detects the current local numeric UID safely without unsafe code.
pub fn detect_local_uid() -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            return meta.uid();
        }
        if let Ok(uid_str) = std::env::var("UID")
            && let Ok(uid) = uid_str.trim().parse::<u32>()
        {
            return uid;
        }
        if let Ok(out) = std::process::Command::new("id").arg("-u").output()
            && out.status.success()
            && let Ok(s) = std::str::from_utf8(&out.stdout)
            && let Ok(uid) = s.trim().parse::<u32>()
        {
            return uid;
        }
        0
    }
    #[cfg(not(unix))]
    {
        0
    }
}

/// Detects the current local hostname.
pub fn detect_local_hostname() -> String {
    hostname::get()
        .ok()
        .and_then(|s| s.into_string().ok())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ctx() -> TokenContext {
        TokenContext {
            remote_host: "10.0.0.5".into(),
            original_host: "prod-db".into(),
            remote_port: 2222,
            remote_user: "deploy".into(),
            local_user: "alice".into(),
            local_uid: 1000,
            local_hostname: "workstation.corp.local".into(),
            home_dir: PathBuf::from("/home/alice"),
            host_key_alias: Some("prod-alias".into()),
            jump_host: Some("bastion".into()),
            tunnel_device: Some("tun0".into()),
        }
    }

    #[test]
    fn control_path_separates_routes_and_field_boundaries() {
        let mut a = sample_ctx();
        a.remote_host = "server1".into();
        a.remote_port = 23;
        let mut b = a.clone();
        b.remote_host = "server".into();
        b.remote_port = 123;
        assert_ne!(a.connection_hash(), b.connection_hash());
        let mut c = a.clone();
        c.jump_host = None;
        assert_ne!(a.connection_hash(), c.connection_hash());
        c = a.clone();
        c.host_key_alias = None;
        assert_ne!(a.connection_hash(), c.connection_hash());
    }

    #[test]
    fn only_shell_bound_substitutions_need_command_validation() {
        let mut ctx = sample_ctx();
        ctx.remote_user = "name with spaces".into();
        assert_eq!(expand_tokens("%r", &ctx).unwrap(), ctx.remote_user);
        assert!(expand_command("echo %r", &ctx).is_err());
        assert_eq!(
            expand_command("echo %%r && echo %h", &ctx).unwrap(),
            "echo %r && echo 10.0.0.5"
        );
        for value in [
            "-option",
            "two words",
            "a;b",
            "bad\nline",
            "a'b",
            "a$b",
            "a|b",
        ] {
            ctx.remote_host = value.to_owned();
            assert!(expand_command("helper '%h'", &ctx).is_err());
        }
    }

    #[test]
    fn expands_all_tokens() {
        let ctx = sample_ctx();
        let expanded = expand_tokens("%%|%h|%n|%p|%r|%u|%i|%L|%l|%d|%k|%j|%T", &ctx).unwrap();
        assert_eq!(
            expanded,
            "%|10.0.0.5|prod-db|2222|deploy|alice|1000|workstation|workstation.corp.local|/home/alice|prod-alias|bastion|tun0"
        );

        let hash = expand_tokens("%C", &ctx).unwrap();
        assert_eq!(hash.len(), 40);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
        assert_eq!(hash, ctx.connection_hash());
    }

    #[test]
    fn expands_tilde_and_hostname_tokens() {
        let ctx = sample_ctx();
        assert_eq!(
            expand_path_tokens("~/.ssh/cm-%r@%h:%p", &ctx).unwrap(),
            PathBuf::from("/home/alice/.ssh/cm-deploy@10.0.0.5:2222")
        );
        assert_eq!(
            expand_hostname_tokens("%h.internal.example.com", "app01").unwrap(),
            "app01.internal.example.com"
        );
        assert!(expand_tokens("%Z", &ctx).is_err());
    }
}
