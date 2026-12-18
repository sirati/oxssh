use super::*;

impl Batch {
    pub(in super::super) fn parse(
        state: &SftpSessionState<'_>,
        driver: &BulkSidecarDriver,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<Self, SftpErr> {
        let handle = cur.read_string()?;
        let token = cur.read_bytes()?;
        let Some(OpenHandle::File {
            file,
            bulk_lease: Some(lease),
            append,
            ..
        }) = state.handles.get(&handle)
        else {
            return Err(SftpErr::permission_denied("unleased SFTP handle"));
        };
        if !token_matches(&lease.transfer_token, token) {
            return Err(SftpErr::permission_denied("wrong SFTP lease token"));
        }
        let upload = lease.direction == SftpBulkDirection::Upload;
        if upload {
            state.check_writable()?;
        }
        let count = cur.read_u32()? as usize;
        if !(1..=MAX_RANGES).contains(&count) {
            return Err(SftpErr::bad_message("invalid SFTP range count"));
        }
        let mut ranges = Vec::with_capacity(count);
        let mut total = 0usize;
        for _ in 0..count {
            let item = Range {
                id: cur.read_u32()?,
                offset: cur.read_u64()?,
                len: cur.read_u32()? as usize,
            };
            total = total.saturating_add(item.len);
            let end = item
                .offset
                .checked_add(item.len as u64)
                .ok_or_else(|| SftpErr::bad_message("SFTP offset overflow"))?;
            if total > batch_limit(driver)
                || item.len == 0
                || item.len > MAX_SFTP_READ_LEN
                || (lease.expected_size != 0 && end > lease.expected_size)
            {
                return Err(SftpErr::bad_message("invalid SFTP range"));
            }
            ranges.push(item);
        }
        if cur.remaining() != 0 {
            return Err(SftpErr::bad_message("trailing SFTP range bytes"));
        }
        Ok(Self {
            file: Arc::clone(file),
            token: lease.transfer_token,
            ranges,
            total,
            append: *append,
            expected_size: lease.expected_size,
            max_read: state.server.max_read_len,
            upload,
        })
    }

    pub(in super::super) async fn execute(
        self,
        driver: &BulkSidecarDriver,
        id: u32,
    ) -> std::result::Result<BatchReply, SftpErr> {
        let Self {
            file,
            token,
            ranges,
            total,
            append,
            expected_size,
            max_read,
            upload,
        } = self;
        let payload = if upload {
            let bytes = timeout(DEADLINE, receive(driver, id, &token))
                .await
                .map_err(|_| SftpErr::failure("SFTP upload timed out"))?
                .map_err(|e| SftpErr::failure(e.to_string()))?;
            if bytes.len() != total + token.len() {
                return Err(SftpErr::bad_message("SFTP upload length mismatch"));
            }
            Some(bytes)
        } else {
            None
        };
        let replies = tokio::task::spawn_blocking(move || {
            // DATA carries one type, envelope length, id and string length per
            // range. Reserve once and hand this allocation to the sender.
            let mut replies = BytesMut::with_capacity(
                token.len() + if upload { 0 } else { total + 13 * ranges.len() },
            );
            replies.put_slice(&token);
            let single_range = ranges.len() == 1;
            let mut eof_only = false;
            let mut pos = token.len();
            for item in ranges {
                let result = if let Some(ref bytes) = payload {
                    let data = &bytes[pos..pos + item.len];
                    pos += item.len;
                    let off = if append {
                        // Append ignores the requested offset. Enforce the lease
                        // against the actual end of file for every range.
                        file.metadata()
                            .and_then(|m| append_offset(m.len(), item.len, expected_size))
                    } else {
                        Ok(item.offset)
                    };
                    off.and_then(|off| write_all_at_portable(&file, data, off))
                        .map(|_| status_reply(item.id, SSH_FX_OK, "ok"))
                } else {
                    let mut buf = vec![0; item.len.min(max_read)];
                    read_at_portable(&file, &mut buf, item.offset).map(|n| {
                        if n == 0 {
                            // A size snapshot can go stale. Only a read of
                            // the leased file may produce the inline EOF.
                            eof_only = single_range;
                            return status_reply(item.id, SSH_FX_EOF, "EOF");
                        }
                        let mut out = BytesMut::new();
                        out.put_u32(item.id);
                        put_bytes(&mut out, &buf[..n]);
                        (SSH_FXP_DATA, out)
                    })
                };
                let (ty, body) = result.unwrap_or_else(|e| {
                    let err = SftpErr::from_io(e);
                    status_reply(item.id, err.code, &err.message)
                });
                replies.put_u8(ty);
                put_bytes(&mut replies, &body);
            }
            BatchReply {
                data: replies,
                eof_only,
            }
        })
        .await
        .map_err(|e| SftpErr::failure(e.to_string()))?;
        Ok(replies)
    }
}

pub(super) fn append_offset(offset: u64, len: usize, expected_size: u64) -> std::io::Result<u64> {
    if offset
        .checked_add(len as u64)
        .is_none_or(|end| expected_size != 0 && end > expected_size)
    {
        return Err(std::io::Error::new(
            ErrorKind::PermissionDenied,
            "append exceeds bulk lease",
        ));
    }
    Ok(offset)
}

impl Active {
    pub(super) fn conflicts(&self, batch: &Batch) -> bool {
        // Different handles can alias the same inode. A handle transition is
        // a barrier, as are append writes whose offset depends on prior writes.
        !Arc::ptr_eq(&self.file, &batch.file)
            || batch.append
            || self.writes.iter().any(|a| {
                batch.ranges.iter().any(|b| {
                    a.offset < b.offset + b.len as u64 && b.offset < a.offset + a.len as u64
                })
            })
    }
}
