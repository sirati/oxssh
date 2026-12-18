use super::*;

impl FileAttrs {
    pub fn from_metadata(meta: &std::fs::Metadata) -> Self {
        let size = Some(meta.len());

        #[cfg(unix)]
        let (uid_gid, permissions) = {
            use std::os::unix::fs::MetadataExt;
            (Some((meta.uid(), meta.gid())), Some(meta.mode()))
        };

        #[cfg(not(unix))]
        let (uid_gid, permissions) = {
            let mode = if meta.is_dir() {
                0o040_755
            } else if meta.file_type().is_symlink() {
                0o120_777
            } else if meta.permissions().readonly() {
                0o100_444
            } else {
                0o100_644
            };
            (Some((0, 0)), Some(mode))
        };

        let atime = meta
            .accessed()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
            .unwrap_or(0);
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
            .unwrap_or(0);

        Self {
            size,
            uid_gid,
            permissions,
            atime_mtime: Some((atime, mtime)),
            extended: Vec::new(),
        }
    }

    pub fn encode(&self, out: &mut BytesMut) {
        let mut flags = 0u32;
        if self.size.is_some() {
            flags |= SSH_FILEXFER_ATTR_SIZE;
        }
        if self.uid_gid.is_some() {
            flags |= SSH_FILEXFER_ATTR_UIDGID;
        }
        if self.permissions.is_some() {
            flags |= SSH_FILEXFER_ATTR_PERMISSIONS;
        }
        if self.atime_mtime.is_some() {
            flags |= SSH_FILEXFER_ATTR_ACMODTIME;
        }
        if !self.extended.is_empty() {
            flags |= SSH_FILEXFER_ATTR_EXTENDED;
        }

        out.put_u32(flags);
        if let Some(size) = self.size {
            out.put_u64(size);
        }
        if let Some((uid, gid)) = self.uid_gid {
            out.put_u32(uid);
            out.put_u32(gid);
        }
        if let Some(perm) = self.permissions {
            out.put_u32(perm);
        }
        if let Some((atime, mtime)) = self.atime_mtime {
            out.put_u32(atime);
            out.put_u32(mtime);
        }
        if !self.extended.is_empty() {
            out.put_u32(self.extended.len() as u32);
            for (k, v) in &self.extended {
                put_bytes(out, k.as_bytes());
                put_bytes(out, v);
            }
        }
    }

    pub fn decode(cur: &mut WireReader<'_>) -> std::result::Result<Self, SftpErr> {
        let flags = cur.read_u32()?;
        let size = if flags & SSH_FILEXFER_ATTR_SIZE != 0 {
            Some(cur.read_u64()?)
        } else {
            None
        };
        let uid_gid = if flags & SSH_FILEXFER_ATTR_UIDGID != 0 {
            let uid = cur.read_u32()?;
            let gid = cur.read_u32()?;
            Some((uid, gid))
        } else {
            None
        };
        let permissions = if flags & SSH_FILEXFER_ATTR_PERMISSIONS != 0 {
            Some(cur.read_u32()?)
        } else {
            None
        };
        let atime_mtime = if flags & SSH_FILEXFER_ATTR_ACMODTIME != 0 {
            let atime = cur.read_u32()?;
            let mtime = cur.read_u32()?;
            Some((atime, mtime))
        } else {
            None
        };
        let mut extended = Vec::new();
        if flags & SSH_FILEXFER_ATTR_EXTENDED != 0 {
            let count = cur.read_u32()? as usize;
            if count > 256 {
                return Err(SftpErr::bad_message("too many extended attributes"));
            }
            for _ in 0..count {
                let k = cur.read_string()?;
                let v = cur.read_bytes()?.to_vec();
                extended.push((k, v));
            }
        }
        Ok(Self {
            size,
            uid_gid,
            permissions,
            atime_mtime,
            extended,
        })
    }
}

/// Configuration for [`InternalSftpServer`].
#[derive(Debug, Clone)]
pub struct SftpConfig {
    /// Initial working directory returned for `REALPATH ""` / `"."`.
    pub start_dir: PathBuf,
    /// Optional descriptor-based confinement. Requires Linux openat2 and
    /// trusted procfs at /proc/self/fd. Other platforms reject this option. Every
    /// path operation is strictly confined inside `root_jail` and any `..` or
    /// symlink escape attempt fails with `SSH_FX_PERMISSION_DENIED`.
    pub root_jail: Option<PathBuf>,
    /// When `true`, rejects all write/create/delete/rename/mkdir/rmdir/setstat/symlink operations.
    pub read_only: bool,
    /// Optional permission mask applied to newly created files and directories (e.g. `Some(0o027)`).
    pub umask: Option<u32>,
    /// Maximum concurrently open file/directory handles per SFTP session.
    pub max_open_handles: usize,
    /// Maximum bytes returned per `SSH_FXP_READ` response.
    pub max_read_len: usize,
    /// Optional lock-free hook invoked when a client requests an `oxssh-bulk@oxssh.dev` handle lease.
    pub bulk_lease_hook: Option<SftpBulkLeaseHook>,
}

impl SftpConfig {
    pub fn new(start_dir: impl Into<PathBuf>) -> Self {
        Self {
            start_dir: start_dir.into(),
            root_jail: None,
            read_only: false,
            umask: None,
            max_open_handles: DEFAULT_MAX_OPEN_HANDLES,
            max_read_len: DEFAULT_MAX_READ_LEN,
            bulk_lease_hook: None,
        }
    }

    pub fn with_root_jail(mut self, jail: impl Into<PathBuf>) -> Self {
        self.root_jail = Some(jail.into());
        self
    }

    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    pub fn with_umask(mut self, umask: u32) -> Self {
        self.umask = Some(umask);
        self
    }

    pub fn with_bulk_lease_hook(mut self, hook: SftpBulkLeaseHook) -> Self {
        self.bulk_lease_hook = Some(hook);
        self
    }
}
