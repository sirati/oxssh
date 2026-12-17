//! One reader for the SFTP control channel. Verified data and write statuses
//! may arrive in either order. Never acknowledge a write on local buffering.
use super::*;
use std::collections::{HashMap, VecDeque};

struct Pending {
    deadline: Instant,
    reply: Option<Vec<u8>>,
    object: Option<Vec<u8>>,
    writes: Vec<u32>,
    inline: Option<tokio::sync::oneshot::Sender<Vec<u8>>>,
}

#[derive(Default)]
struct Pipeline {
    pending: HashMap<u32, Pending>,
    workers: JoinSet<Result<(u32, Vec<u8>)>>,
}

fn invalid(message: &str) -> OxError {
    OxError::Protocol(format!("SFTP pipeline: {message}"))
}

impl Pipeline {
    async fn dispatch<S: AsyncWrite + Unpin>(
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
    async fn progress<S: AsyncRead + AsyncWrite + Unpin>(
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

async fn acknowledge<W: AsyncWrite + Unpin>(entry: Pending, output: &mut W) -> Result<()> {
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

pub(super) async fn run<
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
>(
    driver: &BulkSidecarDriver,
    remote: &mut Channel<S>,
    reader: &mut PacketReader,
    input: &mut R,
    output: &mut W,
    first: Packet,
) -> Result<Option<Packet>> {
    let lease = remote
        .lease
        .clone()
        .ok_or_else(|| invalid("missing lease"))?;
    let limit = batch_limit(driver);
    let depth = driver.pipeline_depth();
    let mut pipe = Pipeline::default();
    let mut next = Some(first);
    if lease.direction == SftpBulkDirection::Download {
        let mut reads = Reads::default();
        while let Some(packet) = next.as_ref() {
            let Some((handle, range, _)) = parse_request(packet) else {
                break;
            };
            if packet.0 != SSH_FXP_READ || handle != lease.handle || range.len > limit {
                break;
            }
            reads.read(range, driver, remote, &mut pipe, output).await?;
            next = reader.read_next(input).await?;
        }
        while !pipe.pending.is_empty() {
            pipe.progress(remote).await?;
        }
        return Ok(next);
    }
    // Match the request window of the invoking program. Allow a full lane
    // for clients using limits@openssh.com, but divide a 32 KiB client's
    // smaller default window across the same number of lanes.
    let first_len = parse_request(next.as_ref().unwrap()).unwrap().1.len;
    let target = limit.min(first_len.saturating_mul(64) / depth);
    loop {
        while pipe.pending.len() >= depth {
            if let Some((_, entry)) = pipe.progress(remote).await? {
                acknowledge(entry, output).await?;
            }
        }
        if next.is_none() {
            tokio::select! {
                result = pipe.progress(remote), if !pipe.pending.is_empty() => {
                    if let Some((_, entry)) = result? { acknowledge(entry, output).await?; }
                    continue;
                }
                packet = reader.read_next(input) => {
                    next = packet?;
                    if next.is_none() { break; }
                }
            }
        }
        let mut payload = lease.transfer_token.to_vec();
        let mut ranges = Vec::new();
        let mut eof = false;
        while let Some(packet) = &next {
            let Some((handle, range, data)) = parse_request(packet) else {
                break;
            };
            if packet.0 != SSH_FXP_WRITE
                || handle != lease.handle
                || payload.len() - SFTP_BULK_TOKEN_LEN + range.len > limit
            {
                break;
            }
            payload.extend_from_slice(data);
            ranges.push(range);
            next = None;
            if ranges.len() == MAX_RANGES || payload.len() - SFTP_BULK_TOKEN_LEN >= target {
                break;
            }
            match timeout(Duration::from_millis(2), reader.read_next(input)).await {
                Err(_) => break,
                Ok(Ok(None)) => {
                    eof = true;
                    break;
                }
                Ok(packet) => next = packet?,
            }
        }
        if ranges.is_empty() {
            break;
        }
        pipe.dispatch(remote, driver, &ranges, Some(payload))
            .await?;
        if eof {
            break;
        }
    }
    while !pipe.pending.is_empty() {
        if let Some((_, entry)) = pipe.progress(remote).await? {
            acknowledge(entry, output).await?;
        }
    }
    Ok(next)
}

/// A bounded sliding prefix of sequential reads. Each entry consumes a
/// pipeline slot until served, including completed but unconsumed bytes.
#[derive(Default)]
struct Reads {
    queue: VecDeque<(u32, u64, usize)>,
    ready: HashMap<u32, Vec<u8>>,
    next_offset: Option<u64>,
    current: bytes::Bytes,
}

impl Reads {
    async fn read<S: AsyncRead + AsyncWrite + Unpin, W: AsyncWrite + Unpin>(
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
