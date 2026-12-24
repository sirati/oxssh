use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use oxssh_core::{OxError, Result};
use oxssh_platform::UserIdentity;

/// Identity `(dev, ino)` of a freshly created private `0700` nested-socket directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct CreatedNestedDir {
    dev: u64,
    ino: u64,
}

/// Atomically create a private `0700` directory without `if !dir.exists()`, failing closed
/// on `AlreadyExists` or symlinks, and enforce `0o700` independent of process `umask`.
pub(super) fn create_nested_sock_dir_strict(dir: &Path) -> Result<CreatedNestedDir> {
    std::fs::DirBuilder::new().mode(0o700).create(dir)?;

    let res = verify_and_chmod_dir(dir);
    if res.is_err() {
        let _ = std::fs::remove_dir(dir);
    }
    res
}

fn verify_and_chmod_dir(dir: &Path) -> Result<CreatedNestedDir> {
    let euid = oxssh_platform::current_euid();
    let meta = std::fs::symlink_metadata(dir)?;
    if !meta.file_type().is_dir() || meta.uid() != euid {
        return Err(OxError::PermissionDenied(format!(
            "unsafe nested socket directory {}",
            dir.display()
        )));
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags, fchmod, fstat, openat, CWD};
        let dir_fd = openat(
            CWD,
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| OxError::Io(std::io::Error::from(e)))?;
        let st = fstat(&dir_fd).map_err(|e| OxError::Io(std::io::Error::from(e)))?;
        if st.st_uid != euid || st.st_dev != meta.dev() || st.st_ino != meta.ino() {
            return Err(OxError::PermissionDenied(format!(
                "nested socket directory replaced {}",
                dir.display()
            )));
        }
        fchmod(&dir_fd, Mode::from_raw_mode(0o700))
            .map_err(|e| OxError::Io(std::io::Error::from(e)))?;
        Ok(CreatedNestedDir {
            dev: st.st_dev,
            ino: st.st_ino,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        let after = std::fs::symlink_metadata(dir)?;
        if !after.file_type().is_dir()
            || after.uid() != euid
            || after.dev() != meta.dev()
            || after.ino() != meta.ino()
        {
            return Err(OxError::PermissionDenied(format!(
                "nested socket directory replaced {}",
                dir.display()
            )));
        }
        Ok(CreatedNestedDir {
            dev: after.dev(),
            ino: after.ino(),
        })
    }
}

/// Transfer ownership of the bound socket (and its private directory, if created) to
/// `(uid, gid)` when `oxsshd` runs as root, using FD-based `openat(O_DIRECTORY|O_NOFOLLOW)` +
/// `chownat`/`fchown` on Linux and verified `symlink_metadata` + `lchown` on other Unixes.
pub(super) fn chown_nested_socket_as_root(
    sock_path: &Path,
    created_dir: Option<(&Path, CreatedNestedDir)>,
    uid: u32,
    gid_opt: Option<u32>,
) -> Result<()> {
    let gid = gid_opt.unwrap_or_else(|| {
        UserIdentity::lookup_by_uid(uid)
            .map(|id| id.gid)
            .unwrap_or(uid)
    });

    #[cfg(target_os = "linux")]
    if let Some((dir, expected)) = created_dir
        && let Some(sock_name) = sock_path.file_name()
    {
        use rustix::fs::{AtFlags, FileType, Gid, Mode, OFlags, Uid, chownat, fchown, fstat, openat, statat, CWD};
        let dir_fd = openat(
            CWD,
            dir,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| OxError::Io(std::io::Error::from(e)))?;
        let dir_st = fstat(&dir_fd).map_err(|e| OxError::Io(std::io::Error::from(e)))?;
        if dir_st.st_uid != 0 || dir_st.st_dev != expected.dev || dir_st.st_ino != expected.ino {
            return Err(OxError::PermissionDenied(format!(
                "nested socket directory replaced before chown: {}",
                dir.display()
            )));
        }
        let sock_st = statat(&dir_fd, sock_name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| OxError::Io(std::io::Error::from(e)))?;
        if FileType::from_raw_mode(sock_st.st_mode) != FileType::Socket || sock_st.st_uid != 0 {
            return Err(OxError::PermissionDenied(format!(
                "nested socket replaced before chown: {}",
                sock_path.display()
            )));
        }
        let target_uid = Some(Uid::from_raw(uid));
        let target_gid = Some(Gid::from_raw(gid));
        chownat(&dir_fd, sock_name, target_uid, target_gid, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|e| OxError::Io(std::io::Error::from(e)))?;
        fchown(&dir_fd, target_uid, target_gid)
            .map_err(|e| OxError::Io(std::io::Error::from(e)))?;
        return Ok(());
    }

    use std::os::unix::fs::lchown;
    let sock_meta = std::fs::symlink_metadata(sock_path)?;
    if !sock_meta.file_type().is_socket() || sock_meta.uid() != 0 {
        return Err(OxError::PermissionDenied(format!(
            "nested socket replaced before chown: {}",
            sock_path.display()
        )));
    }
    lchown(sock_path, Some(uid), Some(gid))?;
    if let Some((dir, expected)) = created_dir {
        let dir_meta = std::fs::symlink_metadata(dir)?;
        if !dir_meta.file_type().is_dir()
            || dir_meta.uid() != 0
            || dir_meta.dev() != expected.dev
            || dir_meta.ino() != expected.ino
        {
            return Err(OxError::PermissionDenied(format!(
                "nested socket directory replaced before chown: {}",
                dir.display()
            )));
        }
        lchown(dir, Some(uid), Some(gid))?;
    }
    Ok(())
}
