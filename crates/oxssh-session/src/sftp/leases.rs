use super::*;

impl<'a> SftpSessionState<'a> {
    pub(super) async fn handle_bulk_acquire(
        &mut self,
        id: u32,
        handle: String,
        path: String,
        direction: SftpBulkDirection,
        expected_size: u64,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        if direction == SftpBulkDirection::Upload {
            self.check_writable()?;
        }

        let (target_handle, newly_opened, canonical_path, virtual_path, file_size) =
            if handle.is_empty() {
                if path.is_empty() {
                    return Err(SftpErr::bad_message(
                        "oxssh-bulk acquire requires a handle or path",
                    ));
                }
                let (real_path, virtual_path) = self.server.resolve_path(&path, true)?;
                self.check_lease_conflict(&real_path, None, true).await?;
                let flags = match direction {
                    SftpBulkDirection::Download => SSH_FXF_READ,
                    SftpBulkDirection::Upload => SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT,
                };
                let std_file = self
                    .open_file(&real_path, flags, &FileAttrs::default(), true)
                    .await?;
                let canonical_path = self.server.handle_path(real_path);
                let meta = std_file.metadata().map_err(SftpErr::from_io)?;
                let file_size = meta.len();

                let new_handle = self.alloc_handle(OpenHandle::File {
                    #[cfg(unix)]
                    identity: file_id(&meta),
                    file: std_file,
                    canonical_path: canonical_path.clone(),
                    virtual_path: virtual_path.clone(),
                    readable: true,
                    writable: direction == SftpBulkDirection::Upload,
                    append: false,
                    bulk_lease: None,
                })?;
                (new_handle, true, canonical_path, virtual_path, file_size)
            } else {
                let resolved_override = if !path.is_empty() {
                    let (real, _) = self.server.resolve_path(&path, true)?;
                    Some(self.server.handle_path(real))
                } else {
                    None
                };

                let (file, canonical_path, virtual_path) = {
                    let entry = self
                        .handles
                        .get(&handle)
                        .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
                    let OpenHandle::File {
                        file,
                        canonical_path,
                        virtual_path,
                        readable,
                        writable,
                        bulk_lease,
                        ..
                    } = entry
                    else {
                        return Err(SftpErr::failure("handle is not a file"));
                    };
                    if bulk_lease.is_some() {
                        return Err(SftpErr::permission_denied(
                            "file handle is already leased for bulk transfer",
                        ));
                    }
                    match direction {
                        SftpBulkDirection::Download if !*readable => {
                            return Err(SftpErr::permission_denied(
                                "file handle not opened for reading",
                            ));
                        }
                        SftpBulkDirection::Upload if !*writable => {
                            return Err(SftpErr::permission_denied(
                                "file handle not opened for writing",
                            ));
                        }
                        _ => {}
                    }
                    if let Some(ref jail) = self.server.canonical_jail
                        && !canonical_path.starts_with(jail)
                    {
                        return Err(SftpErr::permission_denied(
                            "file handle path escapes root jail",
                        ));
                    }
                    if let Some(ref expected) = resolved_override
                        && expected != canonical_path
                    {
                        return Err(SftpErr::permission_denied(
                            "bulk lease path does not match open handle",
                        ));
                    }
                    (
                        Arc::clone(file),
                        canonical_path.clone(),
                        virtual_path.clone(),
                    )
                };

                let meta = tokio::task::spawn_blocking(move || file.metadata())
                    .await
                    .map_err(|e| SftpErr::failure(format!("metadata task failed: {e}")))?
                    .map_err(SftpErr::from_io)?;
                if !meta.is_file() {
                    return Err(SftpErr::unsupported(
                        "bulk transfer requires a regular file",
                    ));
                }
                let current = self.server.handle_path(canonical_path.clone());
                if current != canonical_path {
                    return Err(SftpErr::permission_denied("bulk handle path changed"));
                }
                #[cfg(unix)]
                if file_id(
                    &self
                        .server
                        .metadata(&current, false)
                        .await
                        .map_err(SftpErr::from_io)?,
                ) != file_id(&meta)
                {
                    return Err(SftpErr::permission_denied("bulk handle file changed"));
                }
                self.check_lease_conflict(&current, Some(&handle), true)
                    .await?;
                (handle, false, canonical_path, virtual_path, meta.len())
            };

        let (revoke_tx, revoked_rx) = watch::channel(false);
        let token_res: std::result::Result<[u8; SFTP_BULK_TOKEN_LEN], SftpErr> =
            if let Some(ref hook) = self.server.bulk_lease_hook {
                let (reply_tx, reply_rx) = oneshot::channel();
                let event = SftpBulkLeaseEvent::Acquire {
                    request: SftpBulkLeaseRequest {
                        file: match self.handles.get(&target_handle) {
                            Some(OpenHandle::File { file, .. }) => Arc::clone(file),
                            _ => return Err(SftpErr::failure("missing bulk file")),
                        },
                        handle: target_handle.clone(),
                        canonical_path: canonical_path.clone(),
                        virtual_path: virtual_path.clone(),
                        file_size,
                        expected_size,
                        direction,
                        revoked_rx,
                    },
                    reply: reply_tx,
                };
                if hook.tx.send(event).await.is_err() {
                    Err(SftpErr::unsupported("bulk transfer lease hook unavailable"))
                } else {
                    match reply_rx.await {
                        Ok(res) => res,
                        Err(_) => Err(SftpErr::failure("bulk lease hook dropped reply")),
                    }
                }
            } else {
                let mut token = [0u8; SFTP_BULK_TOKEN_LEN];
                rand::rngs::OsRng.try_fill_bytes(&mut token).map_err(|e| {
                    SftpErr::failure(format!("random token generation failed: {e}"))
                })?;
                Ok(token)
            };

        let transfer_token = match token_res {
            Ok(tok) => tok,
            Err(err) => {
                if newly_opened {
                    self.handles.remove(&target_handle);
                }
                return Err(err);
            }
        };

        if let Some(OpenHandle::File { bulk_lease, .. }) = self.handles.get_mut(&target_handle) {
            *bulk_lease = Some(ActiveBulkLease {
                direction,
                expected_size,
                transfer_token,
                revoke_tx,
            });
        }

        let reply = SftpBulkLeaseReply {
            transfer_token,
            handle: target_handle,
            canonical_path: virtual_path,
            file_size,
            direction,
        };
        let mut out = BytesMut::with_capacity(64 + reply.canonical_path.len() + reply.handle.len());
        out.put_u32(id);
        reply.encode(&mut out);
        Ok((SSH_FXP_EXTENDED_REPLY, out))
    }

    pub(super) fn handle_bulk_release(
        &mut self,
        id: u32,
        handle: String,
        transfer_token: [u8; SFTP_BULK_TOKEN_LEN],
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let (lease, canonical_path) = {
            let entry = self
                .handles
                .get_mut(&handle)
                .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
            let OpenHandle::File {
                canonical_path,
                bulk_lease,
                ..
            } = entry
            else {
                return Err(SftpErr::failure("handle is not a file"));
            };
            let matches = bulk_lease
                .as_ref()
                .is_some_and(|l| token_matches(&l.transfer_token, &transfer_token));
            if !matches {
                return Err(SftpErr::permission_denied(
                    "invalid or mismatched bulk lease token",
                ));
            }
            (bulk_lease.take().unwrap(), canonical_path.clone())
        };

        self.notify_lease_revoked(
            lease,
            handle,
            canonical_path,
            SftpBulkRevokeReason::Released,
        );
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }
}
