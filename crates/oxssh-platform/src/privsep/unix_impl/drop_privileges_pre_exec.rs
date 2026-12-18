use super::*;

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
pub(in super::super) fn drop_privileges(identity: &UserIdentity) -> Result<()> {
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
pub(super) fn try_close_range_sorted(sorted_keep: &[i32]) -> bool {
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
pub(super) fn open_max_fd() -> i32 {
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
pub(in super::super) fn close_extra_fds(keep_fds: &[i32]) {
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

pub(in super::super) fn check_strict_modes(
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
            return Err(OxError::PermissionDenied(
                "private key must be a regular file".into(),
            ));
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
