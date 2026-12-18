use super::*;

impl<'a> SftpSessionState<'a> {
    // A new exclusive lease must also exclude existing ordinary handles.
    // Check before OPEN can truncate, including aliases through Unix hard links.
    pub(super) async fn check_lease_conflict(
        &self,
        path: &Path,
        own_handle: Option<&str>,
        acquiring: bool,
    ) -> std::result::Result<(), SftpErr> {
        #[cfg(unix)]
        let mut target = None;
        for (key, entry) in &self.handles {
            let OpenHandle::File {
                canonical_path,
                bulk_lease,
                #[cfg(unix)]
                identity,
                ..
            } = entry
            else {
                continue;
            };
            if Some(key.as_str()) == own_handle || (!acquiring && bulk_lease.is_none()) {
                continue;
            }
            if canonical_path.starts_with(path) {
                return Err(SftpErr::permission_denied("conflicting bulk lease"));
            }
            #[cfg(unix)]
            {
                if target.is_none() {
                    target = Some(match self.server.metadata(path, false).await {
                        Ok(meta) => Some(file_id(&meta)),
                        Err(err) if err.kind() == ErrorKind::NotFound => None,
                        Err(err) => return Err(SftpErr::from_io(err)),
                    });
                }
                if target == Some(Some(*identity)) {
                    return Err(SftpErr::permission_denied("conflicting bulk lease"));
                }
            }
        }
        Ok(())
    }
}

impl Drop for SftpSessionState<'_> {
    fn drop(&mut self) {
        let drained: Vec<(String, OpenHandle)> = self.handles.drain().collect();
        for (handle, entry) in drained {
            if let OpenHandle::File {
                canonical_path,
                bulk_lease: Some(lease),
                ..
            } = entry
            {
                let _ = lease.revoke_tx.send(true);
                if let Some(ref hook) = self.server.bulk_lease_hook {
                    let _ = hook.tx.try_send(SftpBulkLeaseEvent::Revoke {
                        transfer_token: lease.transfer_token,
                        handle,
                        canonical_path,
                        reason: SftpBulkRevokeReason::SessionDisconnected,
                    });
                }
            }
        }
    }
}

pub(super) async fn apply_attrs_to_path(
    path: &Path,
    attrs: &FileAttrs,
) -> std::result::Result<(), SftpErr> {
    if let Some(size) = attrs.size {
        let file = OpenOptions::new()
            .write(true)
            .open(path)
            .await
            .map_err(SftpErr::from_io)?;
        file.set_len(size).await.map_err(SftpErr::from_io)?;
    }

    #[cfg(unix)]
    if let Some(perm) = attrs.permissions {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(perm & 0o7777))
            .await
            .map_err(SftpErr::from_io)?;
    }

    if let Some((atime, mtime)) = attrs.atime_mtime {
        let std_file = match std::fs::OpenOptions::new().write(true).open(path) {
            Ok(f) => f,
            Err(_) => std::fs::File::open(path).map_err(SftpErr::from_io)?,
        };
        let times = std::fs::FileTimes::new()
            .set_accessed(UNIX_EPOCH + Duration::from_secs(u64::from(atime)))
            .set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(mtime)));
        std_file.set_times(times).map_err(SftpErr::from_io)?;
    }

    if let Some((req_uid, req_gid)) = attrs.uid_gid {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let meta = tokio::fs::metadata(path).await.map_err(SftpErr::from_io)?;
            if meta.uid() != req_uid || meta.gid() != req_gid {
                return Err(SftpErr::unsupported(
                    "changing file uid/gid is not supported by internal SFTP",
                ));
            }
        }
        #[cfg(not(unix))]
        let _ = (req_uid, req_gid);
    }

    Ok(())
}

pub(super) async fn apply_attrs_to_std_file(
    file: Arc<std::fs::File>,
    attrs: FileAttrs,
) -> std::result::Result<(), SftpErr> {
    tokio::task::spawn_blocking(move || {
        if let Some(size) = attrs.size {
            file.set_len(size).map_err(SftpErr::from_io)?;
        }

        #[cfg(unix)]
        if let Some(perm) = attrs.permissions {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(perm & 0o7777))
                .map_err(SftpErr::from_io)?;
        }

        if let Some((atime, mtime)) = attrs.atime_mtime {
            let times = std::fs::FileTimes::new()
                .set_accessed(UNIX_EPOCH + Duration::from_secs(u64::from(atime)))
                .set_modified(UNIX_EPOCH + Duration::from_secs(u64::from(mtime)));
            file.set_times(times).map_err(SftpErr::from_io)?;
        }

        if let Some((req_uid, req_gid)) = attrs.uid_gid {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let meta = file.metadata().map_err(SftpErr::from_io)?;
                if meta.uid() != req_uid || meta.gid() != req_gid {
                    return Err(SftpErr::unsupported(
                        "changing file uid/gid is not supported by internal SFTP",
                    ));
                }
            }
            #[cfg(not(unix))]
            let _ = (req_uid, req_gid);
        }

        Ok(())
    })
    .await
    .map_err(|e| SftpErr::failure(format!("fsetstat task failed: {e}")))?
}

pub(super) fn format_longname(name: &str, meta: &std::fs::Metadata) -> String {
    #[cfg(unix)]
    let (mode, nlink, uid, gid) = {
        use std::os::unix::fs::MetadataExt;
        (meta.mode(), meta.nlink(), meta.uid(), meta.gid())
    };
    #[cfg(not(unix))]
    let (mode, nlink, uid, gid) = {
        let m = if meta.is_dir() {
            0o040_755u32
        } else if meta.file_type().is_symlink() {
            0o120_777u32
        } else if meta.permissions().readonly() {
            0o100_444u32
        } else {
            0o100_644u32
        };
        (m, 1u64, 0u32, 0u32)
    };

    let ftype = if meta.is_dir() {
        'd'
    } else if meta.file_type().is_symlink() {
        'l'
    } else {
        '-'
    };
    let perm_char = |bit: u32, ch: char| if mode & bit != 0 { ch } else { '-' };
    let perms = format!(
        "{ftype}{}{}{}{}{}{}{}{}{}",
        perm_char(0o400, 'r'),
        perm_char(0o200, 'w'),
        perm_char(0o100, 'x'),
        perm_char(0o040, 'r'),
        perm_char(0o020, 'w'),
        perm_char(0o010, 'x'),
        perm_char(0o004, 'r'),
        perm_char(0o002, 'w'),
        perm_char(0o001, 'x'),
    );

    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let secs = mtime
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Compact POSIX-style date placeholder with monotonic seconds for deterministic formatting.
    let days_since_epoch = secs / 86_400;
    let time_of_day = secs % 86_400;
    let hour = time_of_day / 3600;
    let min = (time_of_day % 3600) / 60;
    let day = (days_since_epoch % 28) + 1;

    format!(
        "{perms} {nlink:>3} {uid:<8} {gid:<8} {:>8} Jan {day:>2} {hour:02}:{min:02} {name}",
        meta.len()
    )
}
