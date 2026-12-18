use super::*;

#[allow(unsafe_code)]
pub(in super::super) fn configure_command_user_drop(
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
pub(in super::super) fn current_uid() -> u32 {
    // SAFETY: `getuid` has no preconditions and never fails.
    unsafe { libc::getuid() }
}

#[allow(unsafe_code)]
pub(in super::super) fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and never fails.
    unsafe { libc::geteuid() }
}

#[allow(unsafe_code)]
pub(super) fn initial_pw_buf_size() -> usize {
    // SAFETY: `sysconf(_SC_GETPW_R_SIZE_MAX)` is a read-only OS query.
    let hint = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    if hint <= 0 {
        4096
    } else {
        (hint as usize).clamp(4096, 65_536)
    }
}

#[allow(unsafe_code)]
pub(super) fn parse_passwd(
    pwd: &libc::passwd,
    fallback_name: Option<&str>,
) -> Result<UserIdentity> {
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
pub(super) fn lookup_supplementary_gids(
    username: &str,
    primary_gid: libc::gid_t,
) -> Result<Vec<u32>> {
    let c_name = CString::new(username)
        .map_err(|_| OxError::AuthFailed("username contains interior NUL byte".to_owned()))?;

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
pub(in super::super) fn lookup_by_name(username: &str) -> Result<UserIdentity> {
    let c_name = CString::new(username)
        .map_err(|_| OxError::AuthFailed("username contains interior NUL byte".to_owned()))?;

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
pub(in super::super) fn lookup_by_uid(uid: u32) -> Result<UserIdentity> {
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
pub(in super::super) fn lookup_current() -> Result<UserIdentity> {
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
