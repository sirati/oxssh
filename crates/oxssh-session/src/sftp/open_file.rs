use super::*;

impl<'a> SftpSessionState<'a> {
    pub(super) async fn open_file(
        &self,
        real_path: &Path,
        pflags: u32,
        attrs: &FileAttrs,
        bulk: bool,
    ) -> std::result::Result<Arc<std::fs::File>, SftpErr> {
        let readable = (pflags & SSH_FXF_READ) != 0;
        let append = (pflags & SSH_FXF_APPEND) != 0;
        let writable = (pflags & SSH_FXF_WRITE) != 0 || append;
        let creat = (pflags & SSH_FXF_CREAT) != 0;
        let trunc = (pflags & SSH_FXF_TRUNC) != 0;
        let excl = (pflags & SSH_FXF_EXCL) != 0;

        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            if !writable && !excl && (creat || trunc) {
                return Err(SftpErr::failure("write access required"));
            }
            let mode = attrs.permissions.unwrap_or(0o666) & 0o777 & !self.server.umask.unwrap_or(0);
            let file = root.open(
                real_path,
                readable || !writable,
                writable,
                creat.then_some(mode),
                excl,
                self.server.umask.is_some() || attrs.permissions.is_some(),
            )?;
            let identity = file_id(&file.metadata().map_err(SftpErr::from_io)?);
            for entry in self.handles.values() {
                if let OpenHandle::File {
                    identity: other,
                    bulk_lease,
                    ..
                } = entry
                    && (bulk || bulk_lease.is_some())
                    && *other == identity
                {
                    return Err(SftpErr::permission_denied("conflicting bulk lease"));
                }
            }
            if trunc && !excl {
                file.set_len(0).map_err(SftpErr::from_io)?;
            }
            return Ok(Arc::new(file));
        }
        let existed_before = match tokio::fs::metadata(real_path).await {
            Ok(meta) => {
                if meta.is_dir() {
                    return Err(SftpErr::failure("cannot open directory with SSH_FXP_OPEN"));
                }
                if bulk && !meta.is_file() {
                    return Err(SftpErr::unsupported(
                        "bulk transfer requires a regular file",
                    ));
                }
                true
            }
            Err(err) if err.kind() == ErrorKind::NotFound => false,
            Err(err) => return Err(SftpErr::from_io(err)),
        };

        let mut opts = OpenOptions::new();
        opts.read(readable || !writable);
        opts.write(writable);
        if creat && excl {
            opts.create_new(true);
            opts.write(true);
        } else if creat {
            opts.create(true);
        }
        if trunc && !excl {
            opts.truncate(true);
        }

        #[cfg(unix)]
        let desired_new_mode = if creat {
            let base = attrs.permissions.map(|m| m & 0o777).unwrap_or(0o666);
            let mode = match self.server.umask {
                Some(mask) => base & !(mask & 0o777),
                None => base,
            };
            opts.mode(mode);
            Some(mode)
        } else {
            None
        };

        let file = opts.open(real_path).await.map_err(SftpErr::from_io)?;

        #[cfg(unix)]
        if let Some(mode) = desired_new_mode
            && !existed_before
            && (self.server.umask.is_some() || attrs.permissions.is_some())
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = file
                .set_permissions(std::fs::Permissions::from_mode(mode))
                .await;
        }
        #[cfg(not(unix))]
        let _ = (existed_before, &attrs);

        if bulk && !file.metadata().await.map_err(SftpErr::from_io)?.is_file() {
            return Err(SftpErr::unsupported(
                "bulk transfer requires a regular file",
            ));
        }
        Ok(Arc::new(file.into_std().await))
    }

    pub(super) async fn handle_open(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
        try_lease: bool,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let pflags = cur.read_u32()?;
        let attrs = FileAttrs::decode(cur)?;
        if try_lease && cur.remaining() != 0 {
            return Err(SftpErr::bad_message("trailing OPEN lease bytes"));
        }

        let readable = (pflags & SSH_FXF_READ) != 0;
        let append = (pflags & SSH_FXF_APPEND) != 0;
        let writable = (pflags & SSH_FXF_WRITE) != 0 || append;
        let creat = (pflags & SSH_FXF_CREAT) != 0;
        let trunc = (pflags & SSH_FXF_TRUNC) != 0;
        let excl = (pflags & SSH_FXF_EXCL) != 0;

        if writable || creat || trunc || excl {
            self.check_writable()?;
        }

        let (real_path, virtual_path) = self.server.resolve_path(&raw_path, true)?;

        self.check_lease_conflict(&real_path, None, false).await?;
        let std_file = self.open_file(&real_path, pflags, &attrs, false).await?;
        let canonical_path = self.server.handle_path(real_path);

        let handle_id = self.alloc_handle(OpenHandle::File {
            #[cfg(unix)]
            identity: file_id(&std_file.metadata().map_err(SftpErr::from_io)?),
            file: std_file,
            canonical_path,
            virtual_path,
            readable: readable || !writable,
            writable,
            append,
            bulk_lease: None,
        })?;

        // OPEN may already have created or truncated the file. On lease
        // denial return the original handle so the client never replays OPEN.
        if try_lease {
            let direction = match (readable, writable) {
                (true, false) => Some(SftpBulkDirection::Download),
                (false, true) if pflags & SSH_FXF_WRITE != 0 => Some(SftpBulkDirection::Upload),
                _ => None,
            };
            if let Some(direction) = direction
                && let Ok(reply) = self
                    .handle_bulk_acquire(id, handle_id.clone(), String::new(), direction, 0)
                    .await
            {
                return Ok(reply);
            }
        }
        let mut out = BytesMut::with_capacity(16 + handle_id.len());
        out.put_u32(id);
        put_bytes(&mut out, handle_id.as_bytes());
        Ok((SSH_FXP_HANDLE, out))
    }

    pub(super) async fn handle_close(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let handle = cur.read_string()?;
        let Some(entry) = self.handles.remove(&handle) else {
            return Err(SftpErr::failure("invalid SFTP handle"));
        };
        if let OpenHandle::File {
            file,
            canonical_path,
            writable,
            bulk_lease,
            ..
        } = entry
        {
            if let Some(lease) = bulk_lease {
                self.notify_lease_revoked(
                    lease,
                    handle,
                    canonical_path,
                    SftpBulkRevokeReason::HandleClosed,
                );
            }
            if writable {
                tokio::task::spawn_blocking(move || {
                    use std::io::Write;
                    (&*file).flush()
                })
                .await
                .map_err(|e| SftpErr::failure(format!("flush task failed: {e}")))?
                .map_err(SftpErr::from_io)?;
            }
        }
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    pub(super) async fn handle_read_sync(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let handle = cur.read_string()?;
        let offset = cur.read_u64()?;
        let req_len = (cur.read_u32()? as usize).min(self.server.max_read_len);

        let entry = self
            .handles
            .get(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File {
            file,
            readable,
            bulk_lease,
            ..
        } = entry
        else {
            return Err(SftpErr::failure("handle is not a file"));
        };
        if bulk_lease.is_some() {
            return Err(SftpErr::permission_denied(
                "file handle is exclusively leased for bulk transfer",
            ));
        }
        if !*readable {
            return Err(SftpErr::permission_denied(
                "file handle not opened for reading",
            ));
        }

        let file = Arc::clone(file);
        let buf = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; req_len];
            let n = read_at_portable(&file, &mut buf, offset)?;
            buf.truncate(n);
            Ok::<_, std::io::Error>(buf)
        })
        .await
        .map_err(|e| SftpErr::failure(format!("read task failed: {e}")))?
        .map_err(SftpErr::from_io)?;

        if buf.is_empty() {
            return Err(SftpErr::eof());
        }

        let mut out = BytesMut::with_capacity(8 + buf.len());
        out.put_u32(id);
        put_bytes(&mut out, &buf);
        Ok((SSH_FXP_DATA, out))
    }
}
