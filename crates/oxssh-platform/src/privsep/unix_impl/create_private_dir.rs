use super::*;

pub(in super::super) fn create_private_dir(path: &Path) -> Result<()> {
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
pub(in super::super) fn lookup_group_gid(group_name: &str) -> Option<u32> {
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
pub(in super::super) fn detach_daemon_session() -> Result<()> {
    // SAFETY: `setsid` takes no arguments and creates a new session if the
    // calling process is not already a process group leader.
    let sid = unsafe { libc::setsid() };
    if sid == -1 {
        return Err(OxError::Io(io::Error::last_os_error()));
    }
    Ok(())
}
