//! Privilege separation, user identity lookup, file descriptor hygiene,
//! OpenSSH `StrictModes` path verification, peer credential checks, and
//! daemon session detachment.
//!
//! All `unsafe` OS syscall wrappers in this module are strictly scoped and
//! documented. Zero locks are used anywhere in this module.

use std::path::{Path, PathBuf};

use oxssh_core::{OxError, Result};

/// OS user account identity resolved from the system user database (Unix
/// `passwd` + supplementary groups, or current-user fallback on Windows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserIdentity {
    pub username: String,
    pub uid: u32,
    pub gid: u32,
    pub supplementary_gids: Vec<u32>,
    pub home_dir: PathBuf,
    pub shell: PathBuf,
}

impl UserIdentity {
    /// Look up a user account by username (`getpwnam_r` + `getgrouplist` on
    /// Unix, current-user environment fallback on Windows).
    pub fn lookup(username: &str) -> Result<Self> {
        #[cfg(unix)]
        {
            unix_impl::lookup_by_name(username)
        }
        #[cfg(windows)]
        {
            windows_impl::lookup_by_name(username)
        }
    }

    /// Resolve the current process user identity (`getpwuid_r(geteuid())` on
    /// Unix, current-user environment fallback on Windows).
    pub fn current() -> Result<Self> {
        #[cfg(unix)]
        {
            unix_impl::lookup_current()
        }
        #[cfg(windows)]
        {
            windows_impl::lookup_current()
        }
    }

    // Darwin treats the first setgroups entry as the effective group.
    // Prepare the list before fork, including when callers supply their own groups.
    #[cfg(unix)]
    pub(crate) fn drop_groups(&self) -> Vec<libc::gid_t> {
        let mut groups = self.supplementary_gids.clone();
        groups.retain(|&gid| gid != self.gid);
        groups.insert(0, self.gid);
        groups
    }

    /// Look up a user account by numeric UID on Unix.
    #[cfg(unix)]
    pub fn lookup_by_uid(uid: u32) -> Result<Self> {
        unix_impl::lookup_by_uid(uid)
    }
}

/// Return the real UID of the current process (`0` on Windows).
pub fn current_uid() -> u32 {
    #[cfg(unix)]
    {
        unix_impl::current_uid()
    }
    #[cfg(windows)]
    {
        0
    }
}

/// Return the effective UID of the current process (`0` on Windows).
pub fn current_euid() -> u32 {
    #[cfg(unix)]
    {
        unix_impl::current_euid()
    }
    #[cfg(windows)]
    {
        0
    }
}

/// Permanently drop process privileges to `identity` in the exact OpenSSH
/// security order (`setgroups`, then `setgid`, then `setuid`) and verify
/// `getuid() == uid && geteuid() == uid` and that root cannot be regained.
///
/// Refuse root as a privilege-separation target. Windows has no supported
/// account switch here, so it cannot report a successful privilege drop.
pub fn drop_privileges(identity: &UserIdentity) -> Result<()> {
    #[cfg(unix)]
    {
        if identity.uid == 0 {
            return Err(OxError::PermissionDenied(
                "cannot drop privileges to UID zero".into(),
            ));
        }
        unix_impl::drop_privileges(identity)
    }
    #[cfg(windows)]
    {
        let _ = identity;
        Err(OxError::PermissionDenied(
            "process privilege drop is unsupported on Windows".into(),
        ))
    }
}

/// Close every open file descriptor not listed in `keep_fds` on Unix so child
/// shells never inherit server listener sockets or other sessions' descriptors.
///
/// Uses Linux `close_range` when available, falling back to `/proc/self/fd` (or
/// `/dev/fd`) enumeration and finally `sysconf(_SC_OPEN_MAX)`.
///
/// On Windows this is a no-op.
pub fn close_extra_fds(keep_fds: &[i32]) {
    #[cfg(unix)]
    {
        unix_impl::close_extra_fds(keep_fds);
    }
    #[cfg(windows)]
    {
        let _ = keep_fds;
    }
}

/// OpenSSH `StrictModes` verification along the canonical realpath of `path`.
///
/// Resolves `path` with `std::fs::canonicalize` and checks `path` itself plus
/// every ancestor directory up to `/` to verify that:
/// 1. Each component is owned by `expected_uid` or `root` (UID `0`).
/// 2. No component is group-writable (`0o020`) or world-writable (`0o002`).
///
/// On Windows this verifies that the canonical path exists.
pub fn check_strict_modes(path: &Path, expected_uid: u32) -> Result<()> {
    #[cfg(unix)]
    {
        unix_impl::check_strict_modes(path, expected_uid, false)
    }
    #[cfg(windows)]
    {
        let _ = expected_uid;
        let _ = std::fs::canonicalize(path)?;
        Ok(())
    }
}

/// Strict private key permission check: enforces [`check_strict_modes`] on the
/// entire canonical ancestor chain and additionally requires the target file
/// itself not to be readable, writable, or executable by group or others
/// (`mode & 0o077 == 0`, e.g. `0600` or `0400`).
pub fn check_private_key_modes(path: &Path, expected_uid: u32) -> Result<()> {
    #[cfg(unix)]
    {
        unix_impl::check_strict_modes(path, expected_uid, true)
    }
    #[cfg(windows)]
    {
        let _ = expected_uid;
        let _ = std::fs::canonicalize(path)?;
        Ok(())
    }
}

/// Darwin's getpeereid returns the effective UID without requiring a peer PID.
#[cfg(unix)]
pub(crate) fn peer_uid(stream: &tokio::net::UnixStream) -> Result<u32> {
    #[cfg(target_vendor = "apple")]
    {
        use std::os::fd::AsRawFd;
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: stream owns a live socket and both outputs are writable.
        #[allow(unsafe_code)]
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(uid)
    }
    #[cfg(not(target_vendor = "apple"))]
    Ok(stream.peer_cred()?.uid())
}

/// Verify the effective UID of the connected Unix socket peer.
#[cfg(unix)]
pub fn verify_peer_uid(stream: &tokio::net::UnixStream, expected_uid: u32) -> Result<()> {
    let peer_uid = peer_uid(stream)?;
    if peer_uid != expected_uid {
        return Err(OxError::PermissionDenied(format!(
            "Unix socket peer UID {peer_uid} does not match expected UID {expected_uid}"
        )));
    }
    Ok(())
}

/// Verify that the connected Unix domain socket peer has UID
/// `expected_uid` or is `root` (UID `0`).
#[cfg(unix)]
pub fn verify_peer_uid_or_root(stream: &tokio::net::UnixStream, expected_uid: u32) -> Result<()> {
    let peer_uid = peer_uid(stream)?;
    if peer_uid != expected_uid && peer_uid != 0 {
        return Err(OxError::PermissionDenied(format!(
            "Unix socket peer UID {peer_uid} is neither expected UID {expected_uid} nor root"
        )));
    }
    Ok(())
}

/// Create (or harden) a private directory with mode `0700` on Unix.
///
/// Rejects symlinks and directories owned by another UID on Unix to guard
/// against directory-planting attacks in shared temp directories.
pub fn create_private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        unix_impl::create_private_dir(path)
    }
    #[cfg(windows)]
    {
        std::fs::create_dir_all(path)?;
        Ok(())
    }
}

/// Detach into a new OS session (`setsid()` on Unix, no-op on Windows) so
/// detached session-holder processes survive parent daemon restarts.
pub fn detach_daemon_session() -> Result<()> {
    #[cfg(unix)]
    {
        unix_impl::detach_daemon_session()
    }
    #[cfg(windows)]
    {
        Ok(())
    }
}

/// Look up a Unix group's numeric GID by name (e.g. `"tty"`), returning `None`
/// if the group does not exist or on non-Unix platforms.
pub fn lookup_group_gid(group_name: &str) -> Option<u32> {
    #[cfg(unix)]
    {
        unix_impl::lookup_group_gid(group_name)
    }
    #[cfg(not(unix))]
    {
        let _ = group_name;
        None
    }
}

/// Apply and verify the requested Unix identity before exec. A caller
/// lacking permission to switch accounts must fail the spawn. No-op on Windows.
pub fn configure_command_user_drop(cmd: &mut std::process::Command, identity: &UserIdentity) {
    #[cfg(unix)]
    {
        unix_impl::configure_command_user_drop(cmd, identity);
    }
    #[cfg(not(unix))]
    {
        let _ = (cmd, identity);
    }
}

#[cfg(unix)]
pub(crate) use unix_impl::{
    chown_path, close_extra_fds_pre_exec, drop_privileges_pre_exec, set_mode, set_mode_0600,
};

#[cfg(unix)]
mod unix_impl;

#[cfg(windows)]
mod windows_impl;

#[cfg(test)]
mod tests;
