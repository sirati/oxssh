use super::*;

impl Pipeline {
    pub(super) async fn dispatch<S: AsyncWrite + Unpin>(
        &mut self,
        remote: &mut Channel<S>,
        driver: &BulkSidecarDriver,
        ranges: &[Range],
        payload: Option<Vec<u8>>,
    ) -> Result<u32> {
        let lease = remote
            .lease
            .as_ref()
            .ok_or_else(|| invalid("missing lease"))?;
        let token = lease.transfer_token;
        let id = remote
            .sequence
            .checked_add(1)
            .ok_or_else(|| invalid("id exhausted"))?;
        remote.sequence = id;
        let mut body = BytesMut::new();
        body.put_u32(id);
        put_bytes(&mut body, RANGES_V3.as_bytes());
        put_bytes(&mut body, lease.handle.as_bytes());
        put_bytes(&mut body, &token);
        body.put_u32(ranges.len() as u32);
        for range in ranges {
            body.put_u32(range.id);
            body.put_u64(range.offset);
            body.put_u32(range.len as u32);
        }
        let deadline = Instant::now() + DEADLINE;
        timeout_at(deadline, write(&mut remote.stream, SSH_FXP_EXTENDED, &body))
            .await
            .map_err(|_| invalid("control write timed out"))??;
        let writes = if payload.is_some() {
            ranges.iter().map(|r| r.id).collect()
        } else {
            Vec::new()
        };
        let (inline, inline_reply) = tokio::sync::oneshot::channel::<Vec<u8>>();
        self.pending.insert(
            id,
            Pending {
                deadline,
                reply: None,
                object: None,
                writes,
                inline: Some(inline),
            },
        );
        let driver = driver.clone();
        self.workers.spawn(async move {
            let bytes = match payload {
                Some(data) => {
                    send(&driver, id, data).await?;
                    Vec::new()
                }
                None => tokio::select! {
                    data = receive(&driver, id, &token) => data?,
                    status = inline_reply => {
                        let mut data = token.to_vec();
                        data.extend(status.map_err(|_| invalid("missing inline status"))?);
                        data
                    }
                },
            };
            Ok((id, bytes))
        });
        Ok(id)
    }

    // Cancellation safe: both packet reading and join_next preserve partial work.
    pub(super) async fn progress<S: AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        remote: &mut Channel<S>,
    ) -> Result<Option<(u32, Pending)>> {
        let deadline = self
            .pending
            .values()
            .map(|p| p.deadline)
            .min()
            .ok_or_else(|| invalid("no active transfer"))?;
        let id = tokio::select! {
            _ = tokio::time::sleep_until(deadline) => return Err(invalid("transfer timed out")),
            result = self.workers.join_next(), if !self.workers.is_empty() => {
                let (id, object) = result.expect("active worker")
                    .map_err(|e| invalid(&e.to_string()))??;
                self.pending.get_mut(&id).ok_or_else(|| invalid("unknown object"))?.object = Some(object);
                id
            }
            packet = remote.read(), if self.pending.values().any(|p| p.reply.is_none()) => {
                let (ty, body) = packet?;
                if ty != SSH_FXP_EXTENDED_REPLY || body.len() < 4 {
                    return Err(invalid("range request rejected"));
                }
                let id = u32::from_be_bytes(body[..4].try_into().unwrap());
                let entry = self.pending.get_mut(&id).ok_or_else(|| invalid("unknown reply"))?;
                if entry.reply.is_some() {
                    return Err(invalid("unexpected range reply"));
                }
                if entry.writes.is_empty() && body.len() > 4 {
                    if body[4] != SSH_FXP_STATUS || body.len() > INLINE_REPLY {
                        return Err(invalid("unexpected inline read response"));
                    }
                    entry.inline.take().unwrap().send(body[4..].to_vec())
                        .map_err(|_| invalid("duplicate inline response"))?;
                }
                entry.reply = Some(body);
                id
            }
        };
        let entry = &self.pending[&id];
        Ok(if entry.reply.is_some() && entry.object.is_some() {
            self.pending.remove_entry(&id)
        } else {
            None
        })
    }
}

pub(super) async fn acknowledge<W: AsyncWrite + Unpin>(
    entry: Pending,
    output: &mut W,
) -> Result<()> {
    let reply = entry.reply.ok_or_else(|| invalid("missing write status"))?;
    let mut cur = WireReader::new(&reply[4..]);
    let mut out = PacketWriter::new();
    for id in entry.writes {
        let ty = cur.read_u8().map_err(protocol)?;
        let body = cur.read_bytes().map_err(protocol)?;
        if ty != SSH_FXP_STATUS || body.len() < 8 || body[..4] != id.to_be_bytes() {
            return Err(invalid("invalid write status"));
        }
        out.enqueue(ty, body)?;
    }
    if cur.remaining() != 0 {
        return Err(invalid("extra write status"));
    }
    out.flush_all(output).await
}
