use std::path::Path;

use oxssh_core::{OxError, Result};

/// Returns `true` when the current process can safely serve Unix domain socket forwarding
/// for `uid` (either already running as `uid`, or running as `root` with explicit DAC checks).
#[must_use]
pub fn can_serve_user_streamlocal(uid: u32) -> bool {
    let euid = oxssh_platform::current_euid();
    euid == uid || euid == 0
}

#[cfg(unix)]
fn user_has_mode_bits(meta: &std::fs::Metadata, uid: u32, gid: u32, bits: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mode = meta.mode();
    if meta.uid() == uid {
        ((mode >> 6) & bits) == bits
    } else if meta.gid() == gid {
        ((mode >> 3) & bits) == bits
    } else {
        (mode & bits) == bits
    }
}

#[cfg(unix)]
fn check_ancestors_traverse(parent: &Path, uid: u32, gid: u32) -> Result<()> {
    let mut cur = std::path::PathBuf::new();
    for comp in parent.components() {
        cur.push(comp);
        let meta = std::fs::metadata(&cur).map_err(|e| {
            OxError::PermissionDenied(format!("cannot traverse '{}': {e}", cur.display()))
        })?;
        if !user_has_mode_bits(&meta, uid, gid, 0o1) {
            return Err(OxError::PermissionDenied(format!(
                "user {uid} lacks traverse permission on '{}'",
                cur.display()
            )));
        }
    }
    Ok(())
}

/// Verify that user `(uid, gid)` has Unix DAC permission to connect to `path` (`+x` on all
/// ancestors, socket file type, and `+rw` on the socket itself).
pub fn verify_streamlocal_connect(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let euid = oxssh_platform::current_euid();
    if euid == uid {
        return Ok(());
    }
    if euid != 0 {
        return Err(OxError::PermissionDenied(
            "streamlocal forwarding requires matching user privileges".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if !path.is_absolute() {
            return Err(OxError::PermissionDenied(
                "streamlocal socket path must be absolute".into(),
            ));
        }
        let parent = path
            .parent()
            .ok_or_else(|| OxError::PermissionDenied("invalid streamlocal socket path".into()))?;
        check_ancestors_traverse(parent, uid, gid)?;
        let meta = std::fs::metadata(path).map_err(|e| {
            OxError::PermissionDenied(format!("cannot inspect '{}': {e}", path.display()))
        })?;
        if !meta.file_type().is_socket() {
            return Err(OxError::PermissionDenied(format!(
                "'{}' is not a Unix domain socket",
                path.display()
            )));
        }
        if !user_has_mode_bits(&meta, uid, gid, 0o6) {
            return Err(OxError::PermissionDenied(format!(
                "user {uid} lacks rw permission on socket '{}'",
                path.display()
            )));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, gid);
        Err(OxError::Unsupported(
            "Unix streamlocal forwarding is not supported on this platform".into(),
        ))
    }
}

/// Verify that user `(uid, gid)` has Unix DAC permission to bind (and optionally unlink) `path`.
pub fn verify_streamlocal_bind(path: &Path, uid: u32, gid: u32, unlink: bool) -> Result<()> {
    let euid = oxssh_platform::current_euid();
    if euid == uid {
        return Ok(());
    }
    if euid != 0 {
        return Err(OxError::PermissionDenied(
            "streamlocal forwarding requires matching user privileges".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !path.is_absolute() {
            return Err(OxError::PermissionDenied(
                "streamlocal socket path must be absolute".into(),
            ));
        }
        let parent = path
            .parent()
            .ok_or_else(|| OxError::PermissionDenied("invalid streamlocal socket path".into()))?;
        check_ancestors_traverse(parent, uid, gid)?;
        let pmeta = std::fs::metadata(parent).map_err(|e| {
            OxError::PermissionDenied(format!("cannot inspect '{}': {e}", parent.display()))
        })?;
        if !user_has_mode_bits(&pmeta, uid, gid, 0o3) {
            return Err(OxError::PermissionDenied(format!(
                "user {uid} lacks write/execute permission on '{}'",
                parent.display()
            )));
        }
        if unlink
            && path.exists()
            && (pmeta.mode() & 0o1000) != 0
            && pmeta.uid() != uid
            && let Ok(smeta) = std::fs::symlink_metadata(path)
            && smeta.uid() != uid
        {
            return Err(OxError::PermissionDenied(format!(
                "user {uid} cannot unlink sticky-directory socket '{}'",
                path.display()
            )));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, gid, unlink);
        Err(OxError::Unsupported(
            "Unix streamlocal forwarding is not supported on this platform".into(),
        ))
    }
}

/// Transfer ownership of a newly bound Unix socket to `(uid, gid)` when running as root.
pub fn chown_bound_socket(path: &Path, uid: u32, gid: u32) -> Result<()> {
    #[cfg(unix)]
    if oxssh_platform::current_euid() == 0 && uid != 0 {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid)).map_err(|e| {
            OxError::PermissionDenied(format!("failed chown on '{}': {e}", path.display()))
        })?;
    }
    #[cfg(not(unix))]
    let _ = (path, uid, gid);
    Ok(())
}
