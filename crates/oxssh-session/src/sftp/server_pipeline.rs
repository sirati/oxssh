//! Each v3 request owns a bounded share of the same negotiated sidecar.
//! The actor retains the lease. Workers only receive validated ranges and a
//! clone of its open file descriptor, never a path that needs resolving again.
use super::*;

pub(super) struct Batch {
    file: Arc<std::fs::File>,
    token: Token,
    ranges: Vec<Range>,
    total: usize,
    append: bool,
    expected_size: u64,
    max_read: usize,
    pub(super) upload: bool,
}

pub(super) struct BatchReply {
    pub(super) data: BytesMut,
    eof_only: bool,
}

impl Batch {
    pub(super) fn parse(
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

    pub(super) async fn execute(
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

fn append_offset(offset: u64, len: usize, expected_size: u64) -> std::io::Result<u64> {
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

/// Keep exact intervals, so noncontiguous writes can run alongside writes to
/// their gaps. Parsing above checked every offset plus length for overflow.
struct Active {
    file: Arc<std::fs::File>,
    writes: Vec<Range>,
}

impl Active {
    fn conflicts(&self, batch: &Batch) -> bool {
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

enum Progress {
    Inline(BytesMut),
    DownloadReady(BytesMut),
    DownloadSent,
}

#[derive(Default)]
pub(in super::super) struct RangePipeline {
    driver: Option<BulkSidecarDriver>,
    active: HashMap<u32, Active>,
    workers: JoinSet<Result<(u32, Progress)>>,
}

impl RangePipeline {
    pub(in super::super) fn is_empty(&self) -> bool {
        self.workers.is_empty()
    }

    pub(in super::super) fn has_capacity(&self) -> bool {
        self.driver
            .as_ref()
            .is_none_or(|driver| self.active.len() < driver.pipeline_depth())
    }

    /// Return false for a control barrier or a dependent batch. The caller
    /// keeps that packet at the head of the queue until it can be admitted.
    pub(in super::super) fn dispatch(
        &mut self,
        state: &mut SftpSessionState<'_>,
        ty: u8,
        payload: &[u8],
        writer: &mut PacketWriter,
    ) -> Result<bool> {
        if ty != SSH_FXP_EXTENDED {
            return Ok(false);
        }
        let mut cur = WireReader::new(payload);
        let Ok(id) = cur.read_u32() else {
            return Ok(false);
        };
        if cur.read_bytes().ok() != Some(RANGES_V3.as_bytes()) {
            return Ok(false);
        }
        if self.driver.is_none() {
            let Some(driver) = state.driver.filter(|d| pipeline_depth(d) > 1) else {
                return Ok(false);
            };
            // Only start the demultiplexer once the client actually selects
            // v3. From here on no v2 receive may compete for its datagrams.
            self.driver = Some(driver.pipeline(pipeline_depth(driver)));
            state.driver = None;
        }
        let driver = self.driver.as_ref().expect("activated above");
        if self.active.contains_key(&id) {
            return Err(OxError::Protocol(
                "duplicate SFTP pipeline transfer id".into(),
            ));
        }
        let batch = match Batch::parse(state, driver, &mut cur) {
            Ok(b) => b,
            Err(e) => {
                let (ty, body) = status_reply(id, e.code, &e.message);
                writer.enqueue(ty, &body)?;
                return Ok(true);
            }
        };
        if !self.has_capacity() || self.active.values().any(|prev| prev.conflicts(&batch)) {
            return Ok(false);
        }
        let upload = batch.upload;
        self.active.insert(
            id,
            Active {
                file: batch.file.clone(),
                writes: if upload {
                    batch.ranges.clone()
                } else {
                    Vec::new()
                },
            },
        );
        tracing::debug!(
            direction = if upload { "put" } else { "get" },
            in_flight = self.active.len(),
            "SFTP range pipeline"
        );
        let driver = driver.clone();
        self.workers.spawn(async move {
            let reply = batch.execute(&driver, id).await.map_err(protocol)?;
            if upload || reply.eof_only {
                let mut out = BytesMut::with_capacity(reply.data.len());
                out.put_u32(id);
                out.extend_from_slice(&reply.data[SFTP_BULK_TOKEN_LEN..]);
                Ok((id, Progress::Inline(out)))
            } else {
                Ok((id, Progress::DownloadReady(reply.data)))
            }
        });
        Ok(true)
    }

    pub(in super::super) async fn complete(&mut self) -> Result<Option<BytesMut>> {
        let (id, reply) = self
            .workers
            .join_next()
            .await
            .expect("non-empty pipeline")
            .map_err(|e| OxError::Protocol(format!("SFTP range worker failed: {e}")))??;
        match reply {
            Progress::DownloadReady(data) => {
                // Start sending immediately and queue the id-only primary
                // reply in the same turn. Keep the slot until CommitAck.
                let driver = self.driver.as_ref().expect("active pipeline").clone();
                self.workers.spawn(async move {
                    send_download(&driver, id, data.into()).await?;
                    Ok((id, Progress::DownloadSent))
                });
                Ok(Some(BytesMut::from(&id.to_be_bytes()[..])))
            }
            Progress::Inline(body) => {
                self.active.remove(&id);
                Ok(Some(body))
            }
            Progress::DownloadSent => {
                self.active.remove(&id);
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_uses_actual_file_size_for_lease_limit() {
        assert_eq!(append_offset(7, 3, 10).unwrap(), 7);
        assert!(append_offset(8, 3, 10).is_err());
        assert!(append_offset(u64::MAX, 1, 0).is_err());
        assert_eq!(append_offset(8, 3, 0).unwrap(), 8);
    }

    #[test]
    fn only_disjoint_writes_to_the_same_non_append_handle_may_overtake() {
        let open = || Arc::new(std::fs::File::open(std::env::current_exe().unwrap()).unwrap());
        let range = |offset| Range {
            id: 1,
            offset,
            len: 8,
        };
        let active = Active {
            file: open(),
            writes: vec![range(0), range(16)],
        };
        let mut batch = Batch {
            file: active.file.clone(),
            token: [0; SFTP_BULK_TOKEN_LEN],
            ranges: vec![range(8), range(24)],
            total: 16,
            append: false,
            expected_size: 0,
            max_read: MAX_SFTP_READ_LEN,
            upload: true,
        };
        assert!(!active.conflicts(&batch));
        batch.ranges[1] = range(23);
        assert!(active.conflicts(&batch));
        batch.ranges[1] = range(24);
        batch.append = true;
        assert!(active.conflicts(&batch));
        batch.append = false;
        batch.file = open();
        assert!(active.conflicts(&batch));
    }
}
