use super::*;

impl DirectoryReader {
    pub(super) async fn next(&mut self) -> std::io::Result<Option<(String, std::fs::Metadata)>> {
        loop {
            match self {
                Self::Ambient(reader) => {
                    let Some(entry) = reader.next_entry().await? else {
                        return Ok(None);
                    };
                    if let Ok(meta) = entry.metadata().await {
                        return Ok(Some((
                            entry.file_name().to_string_lossy().into_owned(),
                            meta,
                        )));
                    }
                }
                #[cfg(target_os = "linux")]
                Self::Jailed(reader) => {
                    use rustix::fs::{Mode, OFlags, openat};
                    let Some(entry) = reader.read().transpose()? else {
                        return Ok(None);
                    };
                    let name = entry.file_name();
                    if matches!(name.to_bytes(), b"." | b"..") {
                        continue;
                    }
                    // The kernel supplies a single component. Never follow a listed symlink.
                    if let Ok(fd) = openat(
                        reader.fd()?,
                        name,
                        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    ) {
                        return Ok(Some((
                            name.to_string_lossy().into_owned(),
                            std::fs::File::from(fd).metadata()?,
                        )));
                    }
                }
            }
        }
    }
}
