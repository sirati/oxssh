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
mod unix_impl {
    use std::ffi::{CStr, CString, OsStr};
    use std::fs::{DirBuilder, Permissions};
    use std::io;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::ptr;

    use oxssh_core::{OxError, Result};

    use super::UserIdentity;

    #[allow(unsafe_code)]
    pub(super) fn configure_command_user_drop(
        cmd: &mut std::process::Command,
        identity: &UserIdentity,
    ) {
        use std::os::unix::process::CommandExt;

        let target_uid = identity.uid;
        let target_gid = identity.gid;
        let groups = identity.drop_groups();

        // SAFETY: Runs in the freshly forked child immediately before `exec()`.
        // Performs zero heap allocations and only invokes async-signal-safe POSIX
        // syscalls via `drop_privileges_pre_exec`.
        unsafe {
            cmd.pre_exec(move || drop_privileges_pre_exec(target_uid, target_gid, &groups));
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn current_uid() -> u32 {
        // SAFETY: `getuid` has no preconditions and never fails.
        unsafe { libc::getuid() }
    }

    #[allow(unsafe_code)]
    pub(super) fn current_euid() -> u32 {
        // SAFETY: `geteuid` has no preconditions and never fails.
        unsafe { libc::geteuid() }
    }

    #[allow(unsafe_code)]
    fn initial_pw_buf_size() -> usize {
        // SAFETY: `sysconf(_SC_GETPW_R_SIZE_MAX)` is a read-only OS query.
        let hint = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
        if hint <= 0 {
            4096
        } else {
            (hint as usize).clamp(4096, 65_536)
        }
    }

    #[allow(unsafe_code)]
    fn parse_passwd(pwd: &libc::passwd, fallback_name: Option<&str>) -> Result<UserIdentity> {
        let username = if !pwd.pw_name.is_null() {
            // SAFETY: `pw_name` points into our valid `buf` populated by `getpwnam_r`/`getpwuid_r`.
            let cstr = unsafe { CStr::from_ptr(pwd.pw_name) };
            cstr.to_string_lossy().into_owned()
        } else if let Some(name) = fallback_name {
            name.to_owned()
        } else {
            return Err(OxError::AuthFailed(
                "passwd entry has null username".to_owned(),
            ));
        };

        let home_dir = if !pwd.pw_dir.is_null() {
            // SAFETY: `pw_dir` points into our valid `buf` populated by `getpwnam_r`/`getpwuid_r`.
            let bytes = unsafe { CStr::from_ptr(pwd.pw_dir) }.to_bytes();
            if bytes.is_empty() {
                PathBuf::from("/")
            } else {
                PathBuf::from(OsStr::from_bytes(bytes))
            }
        } else {
            PathBuf::from("/")
        };

        let shell = if !pwd.pw_shell.is_null() {
            // SAFETY: `pw_shell` points into our valid `buf` populated by `getpwnam_r`/`getpwuid_r`.
            let bytes = unsafe { CStr::from_ptr(pwd.pw_shell) }.to_bytes();
            if bytes.is_empty() {
                PathBuf::from("/bin/sh")
            } else {
                PathBuf::from(OsStr::from_bytes(bytes))
            }
        } else {
            PathBuf::from("/bin/sh")
        };

        let supplementary_gids = lookup_supplementary_gids(&username, pwd.pw_gid)?;

        Ok(UserIdentity {
            username,
            uid: pwd.pw_uid,
            gid: pwd.pw_gid,
            supplementary_gids,
            home_dir,
            shell,
        })
    }

    #[allow(unsafe_code)]
    fn lookup_supplementary_gids(username: &str, primary_gid: libc::gid_t) -> Result<Vec<u32>> {
        let c_name = CString::new(username).map_err(|_| {
            OxError::AuthFailed("username contains interior NUL byte".to_owned())
        })?;

        #[cfg(target_os = "macos")]
        type GroupElem = libc::c_int;
        #[cfg(not(target_os = "macos"))]
        type GroupElem = libc::gid_t;

        let mut capacity: usize = 64;
        loop {
            let mut groups: Vec<GroupElem> = vec![0; capacity];
            let mut ngroups: libc::c_int = capacity as libc::c_int;

            // SAFETY: `c_name` is a valid NUL-terminated C string, `groups` has length `ngroups`,
            // and `getgrouplist` writes at most `ngroups` elements.
            let rc = unsafe {
                libc::getgrouplist(
                    c_name.as_ptr(),
                    primary_gid as GroupElem,
                    groups.as_mut_ptr(),
                    &mut ngroups,
                )
            };

            if rc == -1 {
                let needed = if ngroups > 0 && (ngroups as usize) > capacity {
                    ngroups as usize
                } else {
                    capacity.saturating_mul(2)
                };
                if needed > 65_536 {
                    return Err(OxError::PermissionDenied(format!(
                        "user {username} belongs to too many groups ({needed})"
                    )));
                }
                capacity = needed;
                continue;
            }

            let count = (ngroups.max(0) as usize).min(groups.len());
            // getgrouplist writes signed c_int on macOS and unsigned gid_t on Linux.
            #[allow(clippy::unnecessary_cast)]
            let mut out: Vec<u32> = groups[..count].iter().map(|&g| g as u32).collect();
            if !out.contains(&primary_gid) {
                out.insert(0, primary_gid);
            }
            return Ok(out);
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn lookup_by_name(username: &str) -> Result<UserIdentity> {
        let c_name = CString::new(username).map_err(|_| {
            OxError::AuthFailed("username contains interior NUL byte".to_owned())
        })?;

        let mut buf_size = initial_pw_buf_size();
        loop {
            let mut buf = vec![0u8; buf_size];
            // SAFETY: `libc::passwd` is a C POD struct valid when zero-initialized.
            let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::passwd = ptr::null_mut();

            // SAFETY: `c_name` is NUL-terminated, `pwd`, `buf`, and `result` are valid writable
            // pointers of the declared sizes for the duration of `getpwnam_r`.
            let rc = unsafe {
                libc::getpwnam_r(
                    c_name.as_ptr(),
                    &mut pwd,
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &mut result,
                )
            };

            if rc == libc::ERANGE {
                if buf_size >= 1024 * 1024 {
                    return Err(OxError::Io(io::Error::from_raw_os_error(libc::ERANGE)));
                }
                buf_size = buf_size.saturating_mul(2);
                continue;
            }

            if rc != 0 {
                return Err(OxError::Io(io::Error::from_raw_os_error(rc)));
            }

            if result.is_null() {
                return Err(OxError::AuthFailed(format!("unknown user: {username}")));
            }

            return parse_passwd(&pwd, Some(username));
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn lookup_by_uid(uid: u32) -> Result<UserIdentity> {
        let mut buf_size = initial_pw_buf_size();
        loop {
            let mut buf = vec![0u8; buf_size];
            // SAFETY: `libc::passwd` is a C POD struct valid when zero-initialized.
            let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::passwd = ptr::null_mut();

            // SAFETY: `pwd`, `buf`, and `result` are valid writable pointers of the declared
            // sizes for the duration of `getpwuid_r`.
            let rc = unsafe {
                libc::getpwuid_r(
                    uid as libc::uid_t,
                    &mut pwd,
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &mut result,
                )
            };

            if rc == libc::ERANGE {
                if buf_size >= 1024 * 1024 {
                    return Err(OxError::Io(io::Error::from_raw_os_error(libc::ERANGE)));
                }
                buf_size = buf_size.saturating_mul(2);
                continue;
            }

            if rc != 0 {
                return Err(OxError::Io(io::Error::from_raw_os_error(rc)));
            }

            if result.is_null() {
                return Err(OxError::AuthFailed(format!("unknown uid: {uid}")));
            }

            return parse_passwd(&pwd, None);
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn lookup_current() -> Result<UserIdentity> {
        let uid = current_euid();
        match lookup_by_uid(uid) {
            Ok(id) => Ok(id),
            Err(_) => {
                // Container / unmapped UID fallback.
                // SAFETY: `getegid` has no preconditions and never fails.
                let gid = unsafe { libc::getegid() };
                let username = std::env::var("USER")
                    .or_else(|_| std::env::var("LOGNAME"))
                    .unwrap_or_else(|_| uid.to_string());
                let home_dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
                let shell = std::env::var_os("SHELL")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("/bin/sh"));
                Ok(UserIdentity {
                    username,
                    uid,
                    gid,
                    supplementary_gids: vec![gid],
                    home_dir,
                    shell,
                })
            }
        }
    }

    /// Async-signal-safe privilege drop usable both directly and inside
    /// `CommandExt::pre_exec` after `fork()`.
    ///
    /// Performs zero heap allocations and zero formatting.
    ///
    /// # Safety
    /// Must only be invoked when dropping the current process's credentials
    /// (typically as root or in a freshly forked child before `exec`).
    #[allow(unsafe_code)]
    pub(crate) unsafe fn drop_privileges_pre_exec(
        target_uid: u32,
        target_gid: u32,
        groups: &[libc::gid_t],
    ) -> io::Result<()> {
        if target_uid == u32::MAX || target_gid == u32::MAX || groups.contains(&u32::MAX) {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        // SAFETY: these read-only credential queries have no preconditions.
        let cur_uid = unsafe { libc::getuid() };
        let cur_euid = unsafe { libc::geteuid() };
        let cur_gid = unsafe { libc::getgid() };
        let cur_egid = unsafe { libc::getegid() };

        let already_unprivileged_self = cur_euid != 0
            && cur_uid == target_uid
            && cur_euid == target_uid
            && cur_gid == target_gid
            && cur_egid == target_gid;

        if !already_unprivileged_self {
            // 1. Set supplementary groups first while still holding privileges.
            let (grp_ptr, grp_len) = if groups.is_empty() {
                (&target_gid as *const libc::gid_t, 1usize)
            } else {
                (groups.as_ptr(), groups.len())
            };

            #[cfg(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
            ))]
            let ngroups = libc::c_int::try_from(grp_len)
                .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
            #[cfg(not(any(
                target_os = "macos",
                target_os = "freebsd",
                target_os = "openbsd",
                target_os = "netbsd",
            )))]
            let ngroups = grp_len as libc::size_t;

            // SAFETY: `grp_ptr` points to at least `grp_len` valid `gid_t` values.
            if unsafe { libc::setgroups(ngroups, grp_ptr) } != 0 {
                return Err(io::Error::last_os_error());
            }

            // 2. Drop primary GID before dropping UID.
            // SAFETY: `setgid` is an async-signal-safe POSIX syscall.
            if unsafe { libc::setgid(target_gid as libc::gid_t) } != 0 {
                return Err(io::Error::last_os_error());
            }

            // 3. Permanently drop UID last.
            // SAFETY: `setuid` is an async-signal-safe POSIX syscall.
            if unsafe { libc::setuid(target_uid as libc::uid_t) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }

        // 4. Verify real & effective UID/GID match the requested target.
        // SAFETY: `getuid`/`geteuid`/`getgid`/`getegid` are read-only syscalls.
        let final_uid = unsafe { libc::getuid() };
        let final_euid = unsafe { libc::geteuid() };
        let final_gid = unsafe { libc::getgid() };
        let final_egid = unsafe { libc::getegid() };

        if final_uid != target_uid
            || final_euid != target_uid
            || final_gid != target_gid
            || final_egid != target_gid
        {
            return Err(io::Error::from_raw_os_error(libc::EPERM));
        }

        // 5. Verify root cannot be regained when dropping to a non-root UID.
        if target_uid != 0 {
            // SAFETY: Attempting `seteuid(0)` / `setuid(0)` after a permanent
            // drop must fail with EPERM; succeeding indicates a fatal privsep failure.
            if unsafe { libc::seteuid(0) } == 0
                || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
                || unsafe { libc::setuid(0) } == 0
                || io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
        }

        Ok(())
    }

    #[allow(unsafe_code)]
    pub(super) fn drop_privileges(identity: &UserIdentity) -> Result<()> {
        let groups = identity.drop_groups();

        // SAFETY: `groups` is a valid slice of GIDs for `drop_privileges_pre_exec`.
        unsafe { drop_privileges_pre_exec(identity.uid, identity.gid, &groups) }.map_err(|err| {
            OxError::PermissionDenied(format!(
                "failed to drop privileges to {} (uid={}, gid={}): {err}",
                identity.username, identity.uid, identity.gid
            ))
        })
    }

    #[allow(unsafe_code)]
    fn try_close_range_sorted(sorted_keep: &[i32]) -> bool {
        #[cfg(target_os = "linux")]
        {
            let mut next_start: u32 = 0;
            for &keep in sorted_keep {
                if keep < 0 {
                    continue;
                }
                let keep_u = keep as u32;
                if keep_u > next_start {
                    // SAFETY: `SYS_close_range(first, last, 0)` is a direct Linux
                    // syscall that closes all open FDs in `[first, last]`.
                    let rc = unsafe {
                        libc::syscall(
                            libc::SYS_close_range,
                            next_start as libc::c_uint,
                            (keep_u - 1) as libc::c_uint,
                            0 as libc::c_uint,
                        )
                    };
                    if rc != 0 {
                        return false;
                    }
                }
                next_start = keep_u.saturating_add(1);
            }

            // SAFETY: `SYS_close_range(first, u32::MAX, 0)` closes every open
            // descriptor from `next_start` up to the highest open FD.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_close_range,
                    next_start as libc::c_uint,
                    u32::MAX as libc::c_uint,
                    0 as libc::c_uint,
                )
            };
            rc == 0
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = sorted_keep;
            false
        }
    }

    #[allow(unsafe_code)]
    fn open_max_fd() -> i32 {
        // SAFETY: `sysconf(_SC_OPEN_MAX)` is an async-signal-safe query.
        let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
        if limit <= 0 {
            1024
        } else {
            (limit as i64).clamp(1024, 65_536) as i32
        }
    }

    /// Async-signal-safe variant for `CommandExt::pre_exec` (zero heap
    /// allocation). `sorted_keep` must be sorted in ascending order.
    ///
    /// # Safety
    /// Only safe to call in a freshly forked child before `exec`, where closing
    /// inherited descriptors cannot race with other threads.
    #[allow(unsafe_code)]
    pub(crate) unsafe fn close_extra_fds_pre_exec(sorted_keep: &[i32]) {
        if try_close_range_sorted(sorted_keep) {
            return;
        }

        let max_fd = open_max_fd();
        for fd in 0..max_fd {
            if !sorted_keep.contains(&fd) {
                // SAFETY: Best-effort close of non-kept descriptor in child before `exec`.
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }

    #[allow(unsafe_code)]
    pub(super) fn close_extra_fds(keep_fds: &[i32]) {
        let mut sorted: Vec<i32> = keep_fds.iter().copied().filter(|&fd| fd >= 0).collect();
        sorted.sort_unstable();
        sorted.dedup();

        if try_close_range_sorted(&sorted) {
            return;
        }

        // Enumerate open FDs via `/proc/self/fd` (Linux) or `/dev/fd` (macOS/BSD).
        #[cfg(target_os = "linux")]
        const FD_DIR: &str = "/proc/self/fd";
        #[cfg(not(target_os = "linux"))]
        const FD_DIR: &str = "/dev/fd";

        if let Ok(entries) = std::fs::read_dir(FD_DIR) {
            let mut to_close = Vec::new();
            for entry in entries.flatten() {
                if let Some(fd) = entry
                    .file_name()
                    .to_str()
                    .and_then(|s| s.parse::<i32>().ok())
                    && fd >= 0
                    && sorted.binary_search(&fd).is_err()
                {
                    to_close.push(fd);
                }
            }
            // `entries` is dropped here before closing, so its own directory FD
            // is closed cleanly by Rust rather than while iterating.
            for fd in to_close {
                // SAFETY: Closing an open non-kept descriptor requested by caller.
                unsafe {
                    libc::close(fd);
                }
            }
            return;
        }

        let max_fd = open_max_fd();
        for fd in 0..max_fd {
            if sorted.binary_search(&fd).is_err() {
                // SAFETY: Best-effort fallback close of non-kept descriptor.
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }

    pub(super) fn check_strict_modes(
        path: &Path,
        expected_uid: u32,
        require_private_leaf: bool,
    ) -> Result<()> {
        let canonical = std::fs::canonicalize(path)?;

        for (idx, component) in canonical.ancestors().enumerate() {
            let meta = std::fs::symlink_metadata(component)?;
            let owner = meta.uid();
            let mode = meta.mode();

            if owner != expected_uid && owner != 0 {
                return Err(OxError::PermissionDenied(format!(
                    "StrictModes: bad ownership on {} (owned by uid {owner}, expected {expected_uid} or root)",
                    component.display()
                )));
            }

            if idx == 0 && require_private_leaf && !meta.is_file() {
                return Err(OxError::PermissionDenied("private key must be a regular file".into()));
            }
            if idx == 0 && require_private_leaf && (mode & 0o077) != 0 {
                return Err(OxError::PermissionDenied(format!(
                    "StrictModes: private file {} has overly permissive mode {:04o} (must not be group/world accessible)",
                    component.display(),
                    mode & 0o7777
                )));
            }

            if (mode & 0o022) != 0 {
                return Err(OxError::PermissionDenied(format!(
                    "StrictModes: bad modes {:04o} on {} (group or world writable)",
                    mode & 0o7777,
                    component.display()
                )));
            }
        }

        Ok(())
    }

    pub(super) fn create_private_dir(path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }

        match DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(OxError::Io(err)),
        }

        use std::os::unix::fs::OpenOptionsExt;
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(path)?;
        let meta = dir.metadata()?;
        if !meta.is_dir() {
            return Err(OxError::PermissionDenied(format!(
                "private directory path {} is not a real directory",
                path.display()
            )));
        }

        let euid = current_euid();
        if meta.uid() != euid {
            return Err(OxError::PermissionDenied(format!(
                "private directory {} is owned by uid {}, expected {}",
                path.display(),
                meta.uid(),
                euid
            )));
        }

        dir.set_permissions(Permissions::from_mode(0o700))?;
        Ok(())
    }

    pub(crate) fn set_mode(path: &Path, mode: u32) -> Result<()> {
        std::fs::set_permissions(path, Permissions::from_mode(mode))?;
        Ok(())
    }

    pub(crate) fn set_mode_0600(path: &Path) -> Result<()> {
        set_mode(path, 0o600)
    }

    #[allow(unsafe_code)]
    pub(super) fn lookup_group_gid(group_name: &str) -> Option<u32> {
        let c_name = CString::new(group_name).ok()?;
        // SAFETY: `sysconf(_SC_GETGR_R_SIZE_MAX)` is a read-only OS query.
        let hint = unsafe { libc::sysconf(libc::_SC_GETGR_R_SIZE_MAX) };
        let mut buf_size = if hint <= 0 {
            4096
        } else {
            (hint as usize).clamp(4096, 65_536)
        };
        loop {
            let mut buf = vec![0u8; buf_size];
            // SAFETY: `libc::group` is a C POD struct valid when zero-initialized.
            let mut grp: libc::group = unsafe { std::mem::zeroed() };
            let mut result: *mut libc::group = ptr::null_mut();

            // SAFETY: `c_name` is NUL-terminated and `grp`, `buf`, and `result` are valid
            // writable pointers of the declared sizes for the duration of `getgrnam_r`.
            let rc = unsafe {
                libc::getgrnam_r(
                    c_name.as_ptr(),
                    &mut grp,
                    buf.as_mut_ptr().cast::<libc::c_char>(),
                    buf.len(),
                    &mut result,
                )
            };

            if rc == libc::ERANGE {
                if buf_size >= 1024 * 1024 {
                    return None;
                }
                buf_size = buf_size.saturating_mul(2);
                continue;
            }
            if rc != 0 || result.is_null() {
                return None;
            }
            return Some(grp.gr_gid);
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn chown_path(path: &Path, uid: u32, gid: u32) -> Result<()> {
        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
            OxError::Config(format!(
                "path contains interior NUL byte: {}",
                path.display()
            ))
        })?;
        // SAFETY: `c_path` is a valid NUL-terminated path string.
        let rc = unsafe { libc::chown(c_path.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) };
        if rc != 0 {
            return Err(OxError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub(super) fn detach_daemon_session() -> Result<()> {
        // SAFETY: `setsid` takes no arguments and creates a new session if the
        // calling process is not already a process group leader.
        let sid = unsafe { libc::setsid() };
        if sid == -1 {
            return Err(OxError::Io(io::Error::last_os_error()));
        }
        Ok(())
    }
}

#[cfg(windows)]
mod windows_impl {
    use std::path::PathBuf;

    use oxssh_core::{OxError, Result};

    use super::UserIdentity;

    pub(super) fn lookup_current() -> Result<UserIdentity> {
        let username = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_owned());
        let home_dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from(r"C:\"));
        let shell = std::env::var_os("ComSpec")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("cmd.exe"));
        Ok(UserIdentity {
            username,
            uid: 0,
            gid: 0,
            supplementary_gids: Vec::new(),
            home_dir,
            shell,
        })
    }

    pub(super) fn lookup_by_name(username: &str) -> Result<UserIdentity> {
        let mut current = lookup_current()?;
        if !username.is_empty() && !current.username.eq_ignore_ascii_case(username) {
            return Err(OxError::AuthFailed(format!(
                "Windows fallback only supports current user ({}), requested {username}",
                current.username
            )));
        }
        if !username.is_empty() {
            current.username = username.to_owned();
        }
        Ok(current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    struct TempDirGuard(PathBuf);

    #[cfg(unix)]
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn make_strict_modes_safe_temp_dir(tag: &str) -> TempDirGuard {
        use rand::TryRngCore;
        use rand::rngs::OsRng;

        let mut rnd = [0u8; 8];
        OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
        let suffix = hex::encode(rnd);

        // Prefer a base directory whose ancestors up to `/` are NOT world-writable
        // (unlike `/tmp`, which is `1777`). `XDG_RUNTIME_DIR` or workspace `target/`
        // both have safe ancestor chains.
        let base = dirs::runtime_dir()
            .filter(|p| check_strict_modes(p, current_euid()).is_ok())
            .unwrap_or_else(|| {
                PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                    .join("..")
                    .join("..")
                    .join("target")
            });

        let dir = base.join(format!("oxssh-privsep-test-{tag}-{suffix}"));
        create_private_dir(&dir).expect("create_private_dir");
        TempDirGuard(dir)
    }

    #[test]
    fn current_user_identity_lookup() {
        let me = UserIdentity::current().expect("UserIdentity::current");
        assert!(!me.username.is_empty());
        assert!(!me.home_dir.as_os_str().is_empty());

        #[cfg(unix)]
        {
            assert_eq!(me.uid, current_euid());
            let by_name = UserIdentity::lookup(&me.username).expect("UserIdentity::lookup");
            assert_eq!(by_name.uid, me.uid);
            assert_eq!(by_name.gid, me.gid);
            assert!(!by_name.supplementary_gids.is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn strict_modes_accepts_0700_and_rejects_0777() {
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;

        let uid = current_euid();
        let guard = make_strict_modes_safe_temp_dir("strict");
        assert!(check_private_key_modes(&guard.0, uid).is_err());
        let link = guard.0.join("link");
        std::os::unix::fs::symlink(&guard.0, &link).unwrap();
        assert!(create_private_dir(&link).is_err());
        let file = guard.0.join("authorized_keys");
        std::fs::write(&file, b"ssh-ed25519 AAAA test\n").expect("write file");
        std::fs::set_permissions(&file, Permissions::from_mode(0o600)).expect("chmod 0600");

        // 0700 dir + 0600 file must pass both StrictModes and private key check.
        check_strict_modes(&file, uid).expect("0700 dir + 0600 file should pass StrictModes");
        check_private_key_modes(&file, uid).expect("0600 key should pass private key modes");

        // 0644 file passes StrictModes (not writable) but fails private key check.
        std::fs::set_permissions(&file, Permissions::from_mode(0o644)).expect("chmod 0644");
        check_strict_modes(&file, uid).expect("0644 file should pass StrictModes");
        assert!(check_private_key_modes(&file, uid).is_err());

        // Group-writable file (0660) must fail StrictModes.
        std::fs::set_permissions(&file, Permissions::from_mode(0o660)).expect("chmod 0660");
        assert!(check_strict_modes(&file, uid).is_err());

        // Restore file to 0600, then make parent dir 0777 -> must fail StrictModes!
        std::fs::set_permissions(&file, Permissions::from_mode(0o600)).expect("chmod 0600");
        std::fs::set_permissions(&guard.0, Permissions::from_mode(0o777)).expect("chmod 0777");
        let err = check_strict_modes(&file, uid).expect_err("0777 parent dir must fail");
        assert!(matches!(err, OxError::PermissionDenied(_)));

        // Restore 0700 so cleanup and wrong-UID check work cleanly.
        std::fs::set_permissions(&guard.0, Permissions::from_mode(0o700)).expect("chmod 0700");
        if uid != 0 {
            let err = check_strict_modes(&file, uid.wrapping_add(1))
                .expect_err("mismatched expected_uid must fail");
            assert!(matches!(err, OxError::PermissionDenied(_)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn strict_modes_rejects_world_writable_tmp_ancestor() {
        use std::fs::Permissions;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use rand::TryRngCore;
        use rand::rngs::OsRng;

        let tmp = std::env::temp_dir();
        if let Ok(meta) = std::fs::metadata(&tmp)
            && (meta.mode() & 0o022) != 0
        {
            let mut rnd = [0u8; 8];
            OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
            let dir = tmp.join(format!("oxssh-tmp-strict-{}", hex::encode(rnd)));
            create_private_dir(&dir).expect("create_private_dir");
            let _guard = TempDirGuard(dir.clone());
            let file = dir.join("test_file");
            std::fs::write(&file, b"x").expect("write");
            std::fs::set_permissions(&file, Permissions::from_mode(0o600)).expect("chmod");

            // Even though `dir` is 0700 and `file` is 0600, `/tmp` is 1777 so
            // StrictModes walking up to `/` must reject it.
            let err = check_strict_modes(&file, current_euid())
                .expect_err("world-writable /tmp ancestor must fail StrictModes");
            assert!(matches!(err, OxError::PermissionDenied(_)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn drop_groups_puts_primary_first_and_rejects_sentinel_ids() {
        let mut me = UserIdentity::current().unwrap();
        me.supplementary_gids = vec![42, 17, 17, 23];
        me.gid = 17;
        assert_eq!(me.drop_groups(), [17, 42, 23]);
        me.supplementary_gids.clear();
        assert_eq!(me.drop_groups(), [17]);
        me.uid = u32::MAX;
        assert!(drop_privileges(&me).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn command_cannot_silently_run_under_the_wrong_uid() {
        if current_euid() == 0 {
            return;
        }
        let mut other = UserIdentity::current().unwrap();
        other.uid = 0;
        let mut cmd = std::process::Command::new("/bin/sh");
        cmd.args(["-c", "exit 0"]);
        configure_command_user_drop(&mut cmd, &other);
        assert_eq!(
            cmd.status().unwrap_err().kind(),
            std::io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn privilege_drop_refuses_uid_zero_even_when_running_as_root() {
        let mut identity = UserIdentity::current().unwrap();
        identity.uid = 0;
        assert!(matches!(
            drop_privileges(&identity),
            Err(OxError::PermissionDenied(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn unprivileged_drop_to_self_succeeds() {
        let me = UserIdentity::current().unwrap();
        if me.uid != 0 {
            drop_privileges(&me).expect("drop_privileges to self should succeed");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn verify_peer_uid_accepts_self_and_rejects_mismatch() {
        let dir =
            TempDirGuard(std::env::temp_dir().join(format!("ox-{:016x}", rand::random::<u64>())));
        create_private_dir(&dir.0).unwrap();
        let path = dir.0.join("s");
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let client = tokio::net::UnixStream::connect(&path).await.unwrap();
        let (a, _) = listener.accept().await.unwrap();
        verify_peer_uid(&client, current_euid()).unwrap();
        let uid = current_euid();
        verify_peer_uid(&a, uid).expect("self UID should pass");
        verify_peer_uid_or_root(&a, uid).expect("self UID should pass or_root");

        let mismatched = uid.wrapping_add(1);
        let err = verify_peer_uid(&a, mismatched).expect_err("wrong UID must fail");
        assert!(matches!(err, OxError::PermissionDenied(_)));
    }
}
