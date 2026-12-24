use super::*;

#[cfg(unix)]
pub(crate) fn check_socket_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir()
        || (meta.uid() != privsep::current_euid() && meta.uid() != 0)
        || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
    {
        return Err(OxError::PermissionDenied(format!(
            "unsafe IPC directory {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
impl SocketIdentity {
    pub(super) fn owned(meta: &std::fs::Metadata, path: &Path) -> Result<Self> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if !meta.file_type().is_socket() || meta.uid() != privsep::current_euid() {
            return Err(OxError::PermissionDenied(format!(
                "expected an owned Unix socket at {}",
                path.display()
            )));
        }
        Ok(Self(meta.dev(), meta.ino()))
    }

    pub(crate) fn remove(self, path: &Path) -> io::Result<()> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_socket() || (meta.dev(), meta.ino()) != (self.0, self.1) {
            return Err(io::Error::other("IPC socket replaced"));
        }
        std::fs::remove_file(path)
    }
}
