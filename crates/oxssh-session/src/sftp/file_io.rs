use super::*;

impl<'a> SftpSessionState<'a> {
    pub(super) async fn handle_write_sync(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let handle = cur.read_string()?;
        let offset = cur.read_u64()?;
        let data = cur.read_bytes()?.to_vec();

        let entry = self
            .handles
            .get(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File {
            file,
            writable,
            append,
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
        if !*writable {
            return Err(SftpErr::permission_denied(
                "file handle not opened for writing",
            ));
        }

        let file = Arc::clone(file);
        let append = *append;
        tokio::task::spawn_blocking(move || {
            let write_offset = if append {
                file.metadata()?.len()
            } else {
                offset
            };
            write_all_at_portable(&file, &data, write_offset)
        })
        .await
        .map_err(|e| SftpErr::failure(format!("write task failed: {e}")))?
        .map_err(SftpErr::from_io)?;

        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    pub(super) async fn handle_stat(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
        follow_symlinks: bool,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let (real_path, _) = self.server.resolve_path(&raw_path, follow_symlinks)?;
        let meta = self
            .server
            .metadata(&real_path, follow_symlinks)
            .await
            .map_err(SftpErr::from_io)?;

        let attrs = FileAttrs::from_metadata(&meta);
        let mut out = BytesMut::with_capacity(64);
        out.put_u32(id);
        attrs.encode(&mut out);
        Ok((SSH_FXP_ATTRS, out))
    }

    pub(super) async fn handle_fstat(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let handle = cur.read_string()?;
        let entry = self
            .handles
            .get(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File { file, .. } = entry else {
            return Err(SftpErr::failure("handle is not a file"));
        };
        let file = Arc::clone(file);
        let meta = tokio::task::spawn_blocking(move || file.metadata())
            .await
            .map_err(|e| SftpErr::failure(format!("fstat task failed: {e}")))?
            .map_err(SftpErr::from_io)?;
        let attrs = FileAttrs::from_metadata(&meta);
        let mut out = BytesMut::with_capacity(64);
        out.put_u32(id);
        attrs.encode(&mut out);
        Ok((SSH_FXP_ATTRS, out))
    }

    pub(super) async fn handle_setstat(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let raw_path = cur.read_string()?;
        let attrs = FileAttrs::decode(cur)?;
        let (real_path, _) = self.server.resolve_path(&raw_path, true)?;

        self.check_lease_conflict(&real_path, None, false).await?;
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            let pin = root.pin(&real_path, true).map_err(SftpErr::from_io)?;
            let meta = pin.metadata().map_err(SftpErr::from_io)?;
            if !meta.is_file() && !meta.is_dir() {
                return Err(SftpErr::unsupported("special file attributes"));
            }
            if self.handles.values().any(|entry| matches!(entry,OpenHandle::File{identity,bulk_lease:Some(_),..} if *identity==file_id(&meta))) {
                return Err(SftpErr::permission_denied("conflicting bulk lease"));
            }
            tokio::task::spawn_blocking(move || jail::set_attrs(pin, attrs))
                .await
                .map_err(|e| SftpErr::failure(format!("setstat task failed: {e}")))??;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        apply_attrs_to_path(&real_path, &attrs).await?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    pub(super) async fn handle_fsetstat(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let handle = cur.read_string()?;
        let attrs = FileAttrs::decode(cur)?;
        let entry = self
            .handles
            .get(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File {
            file, bulk_lease, ..
        } = entry
        else {
            return Err(SftpErr::failure("handle is not a file"));
        };
        if bulk_lease.is_some() {
            return Err(SftpErr::permission_denied(
                "file handle is exclusively leased for bulk transfer",
            ));
        }

        apply_attrs_to_std_file(Arc::clone(file), attrs).await?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    pub(super) async fn handle_opendir(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let (real_path, _) = self.server.resolve_path(&raw_path, true)?;
        let reader = match &self.server.canonical_jail {
            #[cfg(target_os = "linux")]
            Some(_) => DirectoryReader::Jailed(
                self.server
                    .jail
                    .as_ref()
                    .unwrap()
                    .read_dir(&real_path)
                    .map_err(SftpErr::from_io)?,
            ),
            _ => DirectoryReader::Ambient(
                tokio::fs::read_dir(&real_path)
                    .await
                    .map_err(SftpErr::from_io)?,
            ),
        };
        let handle_id = self.alloc_handle(OpenHandle::Dir { reader })?;

        let mut out = BytesMut::with_capacity(16 + handle_id.len());
        out.put_u32(id);
        put_bytes(&mut out, handle_id.as_bytes());
        Ok((SSH_FXP_HANDLE, out))
    }

    pub(super) async fn handle_readdir(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let handle = cur.read_string()?;
        let entry = self
            .handles
            .get_mut(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::Dir { reader } = entry else {
            return Err(SftpErr::failure("handle is not a directory"));
        };

        let mut items: Vec<(String, String, FileAttrs)> = Vec::new();
        while items.len() < READDIR_BATCH_SIZE {
            match reader.next().await.map_err(SftpErr::from_io)? {
                Some((name, meta)) => {
                    let longname = format_longname(&name, &meta);
                    let attrs = FileAttrs::from_metadata(&meta);
                    items.push((name, longname, attrs));
                }
                None => break,
            }
        }

        if items.is_empty() {
            return Err(SftpErr::eof());
        }

        let mut out = BytesMut::with_capacity(items.len() * 96);
        out.put_u32(id);
        out.put_u32(items.len() as u32);
        for (name, longname, attrs) in items {
            put_bytes(&mut out, name.as_bytes());
            put_bytes(&mut out, longname.as_bytes());
            attrs.encode(&mut out);
        }
        Ok((SSH_FXP_NAME, out))
    }

    pub(super) async fn handle_remove(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let raw_path = cur.read_string()?;
        let (real_path, _) = self.server.resolve_path(&raw_path, false)?;
        if self.server.canonical_jail.as_deref() == Some(real_path.as_path()) {
            return Err(SftpErr::permission_denied("cannot remove root jail"));
        }
        self.check_lease_conflict(&real_path, None, false).await?;
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.remove(&real_path, false).map_err(SftpErr::from_io)?;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        tokio::fs::remove_file(&real_path)
            .await
            .map_err(SftpErr::from_io)?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }
}
