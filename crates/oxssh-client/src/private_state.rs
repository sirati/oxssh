//! Persistent client credentials. Validate the opened object, not just its name.
use std::io::{self, Read, Write};
use std::path::Path;
use zeroize::Zeroizing;

const MAX_STATE_BYTES: u64 = 8 * 1024 * 1024;

fn parent(path: &Path) -> io::Result<&Path> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let meta = dir.symlink_metadata()?;
    if !meta.is_dir() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != oxssh_platform::current_euid() || meta.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(dir)
}

pub(crate) fn read(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    parent(path)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    if !path.symlink_metadata()?.is_file() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let file = options.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > MAX_STATE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != oxssh_platform::current_euid()
            || meta.mode() & 0o077 != 0
            || meta.nlink() != 1
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

pub(crate) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let dir = parent(path)?;
    // Exclusive creation in the same directory prevents following a stale
    // temporary link. Persist replaces the destination in one rename.
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn rejects_links_unsafe_permissions_and_oversized_state() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session");
        write(&path, b"private").unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let link = dir.path().join("alias");
        symlink(&path, &link).unwrap();
        assert!(read(&link).is_err());
        write(&link, b"new").unwrap();
        assert_eq!(read(&path).unwrap().as_slice(), b"private");
        assert_eq!(read(&link).unwrap().as_slice(), b"new");
        std::fs::hard_link(&path, dir.path().join("second")).unwrap();
        assert!(read(&path).is_err());
        std::fs::set_permissions(&link, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(&link).is_err());
        write(&link, b"private").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&link)
            .unwrap()
            .set_len(MAX_STATE_BYTES + 1)
            .unwrap();
        assert!(read(&link).is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(write(&link, b"new").is_err());
    }
}
