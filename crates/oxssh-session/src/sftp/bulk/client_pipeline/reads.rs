use super::*;

impl Reads {
    pub(super) async fn read<S: AsyncRead + AsyncWrite + Unpin, W: AsyncWrite + Unpin>(
        &mut self,
        range: Range,
        driver: &BulkSidecarDriver,
        remote: &mut Channel<S>,
        pipe: &mut Pipeline,
        output: &mut W,
    ) -> Result<()> {
        let sequential = self.next_offset == Some(range.offset);
        if !sequential {
            while !pipe.pending.is_empty() {
                pipe.progress(remote).await?;
            }
            *self = Self::default();
        }
        let limit = batch_limit(driver).min(MAX_SFTP_READ_LEN);
        let file_size = remote.lease.as_ref().unwrap().file_size;
        let mut offset = self
            .queue
            .back()
            .map(|(_, pos, len)| pos + *len as u64)
            .unwrap_or(range.offset + self.current.len() as u64);
        let depth = driver.pipeline_depth();
        let initial = range.offset == 0 && range.len >= 128 * 1024;
        let slots = if sequential || initial { depth } else { 1 };
        // Maintain a bounded sliding window. Completed out-of-order ranges
        // use the other half of the byte budget, not an active transfer ID.
        while pipe.pending.len() < slots && self.queue.len() < 2 * slots - 1 {
            let len = if !sequential && self.queue.is_empty() {
                range.len
            } else if offset < file_size {
                (file_size - offset).min(limit as u64) as usize
            } else if self.queue.is_empty() && self.current.is_empty() {
                range.len
            } else {
                break;
            };
            let request = Range { id: 0, offset, len };
            let id = pipe.dispatch(remote, driver, &[request], None).await?;
            self.queue.push_back((id, offset, len));
            offset += len as u64;
        }
        if self.current.is_empty() {
            let (id, pos, len) = self
                .queue
                .pop_front()
                .ok_or_else(|| invalid("missing read"))?;
            if pos != range.offset {
                return Err(invalid("prefetch offset mismatch"));
            }
            while !self.ready.contains_key(&id) {
                if let Some((done, mut entry)) = pipe.progress(remote).await? {
                    self.ready.insert(done, entry.object.take().unwrap());
                    // A slow range at the front must not stop later lanes.
                    if sequential && offset < file_size && self.queue.len() < 2 * slots - 2 {
                        let len = (file_size - offset).min(limit as u64) as usize;
                        let request = Range { id: 0, offset, len };
                        let new_id = pipe.dispatch(remote, driver, &[request], None).await?;
                        self.queue.push_back((new_id, offset, len));
                        offset += len as u64;
                    }
                }
            }
            let data = self.ready.remove(&id).unwrap();
            let mut cur = WireReader::new(&data[SFTP_BULK_TOKEN_LEN..]);
            let ty = cur.read_u8().map_err(protocol)?;
            let body = cur.read_bytes().map_err(protocol)?;
            if cur.remaining() != 0 || body.len() < 8 || body[..4] != 0u32.to_be_bytes() {
                return Err(invalid("invalid read reply"));
            }
            if ty == SSH_FXP_STATUS {
                self.next_offset = None;
                let mut reply = body.to_vec();
                reply[..4].copy_from_slice(&range.id.to_be_bytes());
                return write(output, ty, &reply).await;
            }
            let mut inner = WireReader::new(&body[4..]);
            let bytes = inner.read_bytes().map_err(protocol)?;
            if ty != SSH_FXP_DATA || bytes.is_empty() || bytes.len() > len || inner.remaining() != 0
            {
                return Err(invalid("invalid data length"));
            }
            self.current = bytes::Bytes::copy_from_slice(bytes);
            if bytes.len() < len {
                while !pipe.pending.is_empty() {
                    pipe.progress(remote).await?;
                }
                self.ready.clear();
                self.queue.clear();
            }
        }
        let data = self.current.split_to(range.len.min(self.current.len()));
        self.next_offset = Some(range.offset + data.len() as u64);
        let mut out = BytesMut::with_capacity(data.len() + 8);
        out.put_u32(range.id);
        put_bytes(&mut out, &data);
        write(output, SSH_FXP_DATA, &out).await
    }
}
