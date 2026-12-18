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

/// Raw authorized_keys bundle suitable for crossing the privsep IPC channel or constructing
/// an [`AuthorizedKeysVerifier`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizedKeysBundle {
    pub raw_lines: String,
    pub trusted_ca_lines: Vec<String>,
    pub revoked_bytes: Option<Vec<u8>>,
}

// ============================================================================
// Pure-Rust Unix `/etc/shadow` SHA-256 ($5$) & SHA-512 ($6$) crypt verifier
// (Ulrich Drepper specification — zero unsafe code, constant-time comparison)
// ============================================================================

const CRYPT_B64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Fixed valid 5000-round `$6$` SHA-512 shadow hash executed for unknown, locked, disallowed,
/// or unsupported-scheme accounts so password verification timing matches a real shadow check.
const DUMMY_SHADOW_SHA512_HASH: &str = "$6$oxsshdummysalt01$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1";

#[cfg(test)]
mod tests;

impl fmt::Debug for ServerAuthOverrides {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerAuthOverrides")
            .field(
                "has_static_authorized_keys",
                &self.static_authorized_keys.is_some(),
            )
            .field("has_password_verifier", &self.password_verifier.is_some())
            .field(
                "has_sync_password_verifier",
                &self.sync_password_verifier.is_some(),
            )
            .field(
                "has_kbd_interactive",
                &self.kbd_interactive_verifier.is_some(),
            )
            .field("allow_virtual_users", &self.allow_virtual_users)
            .finish()
    }
}

mod resolve_user_account;
pub use resolve_user_account::*;
mod lookup_executable;
use lookup_executable::lookup_executable;
mod authorized_keys_command;
pub use authorized_keys_command::*;
mod key_policy;
mod authorized;
pub use authorized::*;
mod verify;
pub use verify::*;

#[cfg(unix)]
fn verify_unix_shadow_password(username: &str, password: &str) -> bool {
    let content = std::fs::read_to_string("/etc/shadow").ok();
    verify_shadow_content(content.as_deref(), username, password)
}

mod sha512_crypt;
pub use sha512_crypt::*;
