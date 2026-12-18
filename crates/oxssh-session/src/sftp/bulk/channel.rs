use super::*;

impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    pub(super) async fn read(&mut self) -> Result<Packet> {
        self.reader
            .read_next(&mut self.stream)
            .await?
            .ok_or_else(|| OxError::Protocol("SFTP closed before reply".into()))
    }
    pub(super) async fn response(&mut self) -> Result<Packet> {
        let (ty, body) = self.read().await?;
        if !body.starts_with(&self.sequence.to_be_bytes()) {
            return Err(OxError::Protocol("SFTP response id mismatch".into()));
        }
        Ok((ty, body))
    }
    pub(super) async fn lease_op(&mut self, req: SftpBulkExtRequest) -> Result<Packet> {
        let mut out = BytesMut::new();
        out.put_u32(self.sequence);
        put_bytes(&mut out, SFTP_EXT_OXSSH_BULK.as_bytes());
        req.encode(&mut out);
        write(&mut self.stream, SSH_FXP_EXTENDED, &out).await?;
        self.response().await
    }
    pub(super) async fn release(&mut self) -> Result<()> {
        self.cache.bytes.clear();
        if let Some(lease) = self.lease.take() {
            let (ty, body) = self
                .lease_op(SftpBulkExtRequest::Release {
                    handle: lease.handle,
                    transfer_token: lease.transfer_token,
                })
                .await?;
            if ty != SSH_FXP_STATUS || body.get(4..8) != Some(&SSH_FX_OK.to_be_bytes()) {
                return Err(OxError::Protocol("SFTP lease release failed".into()));
            }
        }
        Ok(())
    }
    pub(super) async fn acquire(
        &mut self,
        handle: &str,
        direction: SftpBulkDirection,
    ) -> Result<bool> {
        if self
            .lease
            .as_ref()
            .is_some_and(|l| l.handle == handle && l.direction == direction)
        {
            return Ok(true);
        }
        self.release().await?;
        let (ty, body) = self
            .lease_op(SftpBulkExtRequest::Acquire {
                handle: handle.to_owned(),
                path: String::new(),
                direction,
                expected_size: 0,
            })
            .await?;
        if ty == SSH_FXP_STATUS {
            // Nothing has been transferred yet. Preserve ordinary SFTP errors
            // and permission checks by forwarding the original requests.
            return Ok(false);
        }
        let lease =
            SftpBulkLeaseReply::decode(&mut WireReader::new(&body[4..])).map_err(protocol)?;
        if ty != SSH_FXP_EXTENDED_REPLY || lease.handle != handle || lease.direction != direction {
            return Err(OxError::Protocol("unexpected SFTP bulk lease".into()));
        }
        self.lease = Some(lease);
        Ok(true)
    }
    pub(super) async fn batch<W: AsyncWrite + Unpin>(
        &mut self,
        driver: &BulkSidecarDriver,
        requests: &mut Vec<Packet>,
        output: &mut W,
    ) -> Result<()> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| OxError::Protocol("SFTP transfer id exhausted".into()))?;
        let id = self.sequence;
        let lease = self
            .lease
            .as_ref()
            .ok_or_else(|| OxError::Protocol("no SFTP lease".into()))?;
        let upload = lease.direction == SftpBulkDirection::Upload;
        let token = lease.transfer_token;
        let visible = requests.len();
        self.cache
            .extend_requests(requests, lease, batch_limit(driver));
        let mut payload = token.to_vec();
        let mut out = BytesMut::new();
        out.put_u32(id);
        put_bytes(&mut out, RANGES.as_bytes());
        put_bytes(&mut out, lease.handle.as_bytes());
        put_bytes(&mut out, &token);
        out.put_u32(requests.len() as u32);
        for req in requests.iter() {
            let (_, item, data) = parse_request(req)
                .ok_or_else(|| OxError::Protocol("invalid SFTP request".into()))?;
            out.put_u32(item.id);
            out.put_u64(item.offset);
            out.put_u32(item.len as u32);
            payload.extend_from_slice(data);
        }
        write(&mut self.stream, SSH_FXP_EXTENDED, &out).await?;
        let reply = async {
            let (ty, body) = self.response().await?;
            if ty != SSH_FXP_EXTENDED_REPLY {
                return Err(OxError::Protocol("SFTP range transfer rejected".into()));
            }
            Ok(body)
        };
        let mut replies = PacketWriter::new();
        if upload {
            let (body, ()) = tokio::try_join!(reply, send(driver, id, payload))?;
            unpack(&body[4..], requests, visible, &mut replies, &mut self.cache)?;
        } else {
            // Start the sidecar receiver immediately, even when the primary
            // stream is delayed. Only an inline response can cancel it, while
            // it is still waiting for a stream that the server never opened.
            let (data, start) = {
                let receive = receive(driver, id, &token);
                tokio::pin!(receive, reply);
                tokio::select! {
                    body = &mut reply => {
                        let body = body?;
                        if body.len() > 4 {
                            (body, 4)
                        } else {
                            (receive.await?, token.len())
                        }
                    }
                    data = &mut receive => {
                        let data = data?;
                        if reply.await?.len() != 4 {
                            return Err(OxError::Protocol("duplicate SFTP range data".into()));
                        }
                        (data, token.len())
                    }
                }
            };
            unpack(
                &data[start..],
                requests,
                visible,
                &mut replies,
                &mut self.cache,
            )?;
        }
        replies.flush_all(output).await
    }
}

pub(super) fn unpack(
    data: &[u8],
    requests: &[Packet],
    visible: usize,
    out: &mut PacketWriter,
    cache: &mut ReadAhead,
) -> Result<()> {
    let mut cur = WireReader::new(data);
    for (index, req) in requests.iter().enumerate() {
        let ty = cur.read_u8().map_err(protocol)?;
        let body = cur.read_bytes().map_err(protocol)?;
        if body.get(..4) != req.1.get(..4)
            || !(ty == SSH_FXP_STATUS || (req.0 == SSH_FXP_READ && ty == SSH_FXP_DATA))
        {
            return Err(OxError::Protocol("SFTP batch response mismatch".into()));
        }
        if index < visible {
            out.enqueue(ty, body)?;
        } else if ty == SSH_FXP_DATA {
            let (_, range, _) = parse_request(req)
                .ok_or_else(|| OxError::Protocol("invalid prefetch range".into()))?;
            let bytes = WireReader::new(&body[4..]).read_bytes().map_err(protocol)?;
            if cache.start + cache.bytes.len() as u64 == range.offset && bytes.len() == range.len {
                cache.bytes.extend_from_slice(bytes);
            }
        }
    }
    if cur.remaining() != 0 {
        return Err(OxError::Protocol("extra SFTP batch response".into()));
    }
    Ok(())
}
