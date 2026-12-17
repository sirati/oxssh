//! Transparent bridge from pipelined SFTP v3 READ/WRITE requests to bounded,
//! authenticated sidecar objects. Only the leased, already-open file descriptor
//! is used. Control operations run at the ordinary SFTP request barrier.
use super::*;
use quinn_bulk::{BulkSidecarDriver, BulkSink, MemoryBulkSink, MemoryBulkSource};
use tokio::time::{Instant, timeout, timeout_at};

pub(super) const RANGES: &str = "oxssh-ranges@oxssh.dev";
mod client_pipeline;
pub(super) const CWD_V3: &[u8] = b"oxssh-initial-cwd@oxssh.dev";
pub(super) const RANGES_V3: &str = "oxssh-pipeline@oxssh.dev";

pub(super) fn pipeline_depth(driver: &BulkSidecarDriver) -> usize {
    let budget = driver.memory_budget();
    if !driver.supports_pipeline() {
        return 1;
    }
    match budget.max_rx_bytes.min(budget.max_tx_bytes) >> 20 {
        0 | 1 => 1,
        2 | 3 => 2,
        4..=15 => 4,
        _ => 8,
    }
}

pub(super) const RANGES_VERSION: &[u8] = b"2";
const INLINE_REPLY: usize = 16 * 1024;
const MAX_RANGES: usize = 128;
const MAX_BATCH: usize = 4 * 1024 * 1024;
const MIN_BATCH: usize = 128 * 1024;
const MAX_HEADERS: usize = 1024 * MAX_RANGES + SFTP_BULK_TOKEN_LEN;

// Reserve room for the original requests, encoded object, driver and output.
fn batch_limit(driver: &BulkSidecarDriver) -> usize {
    let budget = driver.memory_budget();
    let credit = budget.max_rx_bytes.min(budget.max_tx_bytes);
    if driver.pipeline_depth() > 1 {
        // The v3 workers consume and release one object at a time. Download
        // buffers replace their lane's in-flight data, never queue behind it.
        (credit / 2).min(MAX_SFTP_READ_LEN)
    } else {
        (credit / 4).min(MAX_BATCH)
    }
}
const DEADLINE: Duration = Duration::from_secs(120);

pub async fn serve<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    server: InternalSftpServer,
    recv: R,
    send: W,
    driver: BulkSidecarDriver,
) -> Result<()> {
    server.serve_with_driver(recv, send, Some(&driver)).await
}

type Token = [u8; SFTP_BULK_TOKEN_LEN];
type Packet = (u8, Vec<u8>);

struct Window {
    limit: usize,
    id: u32,
    sink: MemoryBulkSink,
}

impl Window {
    fn check(&self, id: u32, end: u64) -> std::io::Result<()> {
        if id != self.id || end > self.limit as u64 || self.sink.committed_hash(id).is_some() {
            return Err(std::io::Error::other("invalid SFTP sidecar object"));
        }
        Ok(())
    }
}

impl BulkSink for Window {
    fn write_at(&mut self, id: u32, offset: u64, data: &[u8]) -> std::io::Result<()> {
        self.check(id, offset.saturating_add(data.len() as u64))?;
        self.sink.write_at(id, offset, data)
    }
    fn verify_blake3(&mut self, id: u32) -> std::io::Result<Option<[u8; 32]>> {
        self.check(id, 0)?;
        self.sink.verify_blake3(id)
    }
    fn finish_object(&mut self, id: u32, hash: [u8; 32], size: u64) -> std::io::Result<()> {
        self.check(id, size)?;
        if self.sink.get(id).map(|d| d.len() as u64) != Some(size) {
            return Err(std::io::Error::other("wrong SFTP sidecar length"));
        }
        self.sink.finish_object(id, hash, size)
    }
}

async fn receive(driver: &BulkSidecarDriver, id: u32, token: &Token) -> Result<Vec<u8>> {
    let mut window = Window {
        limit: batch_limit(driver) + MAX_HEADERS,
        id,
        sink: MemoryBulkSink::new(),
    };
    let stats = if driver.pipeline_depth() > 1 {
        driver.receive_transfer_into_sink(id, &mut window).await
    } else {
        driver.receive_into_sink(&mut window).await
    }
    .map_err(|e| OxError::Protocol(e.to_string()))?;
    let data = window
        .sink
        .into_object(id)
        .ok_or_else(|| OxError::Protocol("missing SFTP object".into()))?;
    if !data
        .get(..token.len())
        .is_some_and(|prefix| token_matches(token, prefix))
    {
        return Err(OxError::Protocol("SFTP object does not match lease".into()));
    }
    tracing::debug!(
        bytes = stats.bytes_transferred,
        "SFTP bulk sidecar received"
    );
    Ok(data)
}

async fn send(driver: &BulkSidecarDriver, id: u32, data: Vec<u8>) -> Result<()> {
    let stats = driver
        .send_object(id, MemoryBulkSource::new(id, data))
        .await
        .map_err(|e| OxError::Protocol(e.to_string()))?;
    tracing::debug!(
        bytes = stats.bytes_transferred,
        retransmits = stats.retransmits,
        "SFTP bulk sidecar transfer"
    );
    Ok(())
}

pub(super) async fn send_download(
    driver: &BulkSidecarDriver,
    id: u32,
    data: Vec<u8>,
) -> Result<()> {
    timeout(DEADLINE, send(driver, id, data))
        .await
        .map_err(|_| OxError::Protocol("SFTP download timed out".into()))?
}

#[derive(Clone, Copy)]
struct Range {
    id: u32,
    offset: u64,
    len: usize,
}

#[path = "server_pipeline.rs"]
mod server_pipeline;
pub(super) use server_pipeline::RangePipeline;

impl SftpSessionState<'_> {
    pub(super) async fn handle_bulk_ranges(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let driver = self
            .driver
            .ok_or_else(|| SftpErr::unsupported("no SFTP sidecar"))?;
        let batch = server_pipeline::Batch::parse(self, driver, cur)?;
        let upload = batch.upload;
        let replies = batch.execute(driver, id).await?.data;
        let mut out = BytesMut::new();
        out.put_u32(id);
        // Keep v2's inline short-read and EOF replies for older clients.
        if upload || replies.len() <= INLINE_REPLY {
            out.extend_from_slice(&replies[SFTP_BULK_TOKEN_LEN..]);
        } else {
            self.pending_download = Some((id, replies.into()));
        }
        Ok((SSH_FXP_EXTENDED_REPLY, out))
    }
}

fn parse_request((ty, body): &Packet) -> Option<(&str, Range, &[u8])> {
    let mut cur = WireReader::new(body);
    let id = cur.read_u32().ok()?;
    let handle = std::str::from_utf8(cur.read_bytes().ok()?).ok()?;
    let offset = cur.read_u64().ok()?;
    let (len, data) = match *ty {
        SSH_FXP_READ => (cur.read_u32().ok()? as usize, &[][..]),
        SSH_FXP_WRITE => {
            let data = cur.read_bytes().ok()?;
            (data.len(), data)
        }
        _ => return None,
    };
    (cur.remaining() == 0
        && !handle.is_empty()
        && len > 0
        && len <= MAX_SFTP_READ_LEN
        && offset.checked_add(len as u64).is_some())
    .then_some((handle, Range { id, offset, len }, data))
}

fn protocol(e: SftpErr) -> OxError {
    OxError::Protocol(e.message)
}

#[derive(Default)]
struct Negotiated {
    version: u8,
    open_lease: bool,
    cwd: Option<Vec<u8>>,
}

fn range_version(body: &[u8]) -> std::result::Result<Negotiated, SftpErr> {
    let mut cur = WireReader::new(body);
    if cur.read_u32()? != 3 {
        return Ok(Negotiated::default());
    }
    let mut cwd = None;
    let mut open = false;
    let mut lease = false;
    let mut ranges = 0;
    while cur.remaining() != 0 {
        let key = cur.read_bytes()?;
        let version = cur.read_bytes()?;
        if key == CWD_V3 && version.starts_with(b"/") && version.len() <= 4096 {
            cwd = Some(version.to_vec());
        }
        open |= key == OPEN_V3.as_bytes() && version == b"1";
        lease |= key == SFTP_EXT_OXSSH_BULK.as_bytes() && version == b"1";
        if key == RANGES.as_bytes() && version == RANGES_VERSION {
            ranges = ranges.max(2);
        } else if key == RANGES_V3.as_bytes() && version == b"3" {
            ranges = 3;
        }
    }
    Ok(Negotiated {
        version: if lease { ranges } else { 0 },
        open_lease: open,
        cwd,
    })
}

async fn write<W: AsyncWrite + Unpin>(writer: &mut W, ty: u8, body: &[u8]) -> Result<()> {
    let mut packets = PacketWriter::new();
    packets.enqueue(ty, body)?;
    packets.flush_all(writer).await
}

// Read ahead only after observing sequential requests on a leased file.
// Never infer EOF from the size snapshot. A miss goes back to the server.
#[derive(Default)]
struct ReadAhead {
    start: u64,
    bytes: Vec<u8>,
    consumed: usize,
}

impl ReadAhead {
    fn lookup(&mut self, range: Range) -> Option<&[u8]> {
        let start = usize::try_from(range.offset.checked_sub(self.start)?).ok()?;
        if start != self.consumed {
            return None;
        }
        let end = start.checked_add(range.len)?;
        let bytes = self.bytes.get(start..end)?;
        self.consumed = end;
        Some(bytes)
    }

    fn extend_requests(
        &mut self,
        requests: &mut Vec<Packet>,
        lease: &SftpBulkLeaseReply,
        limit: usize,
    ) {
        self.bytes.clear();
        self.consumed = 0;
        if lease.direction != SftpBulkDirection::Download || requests.len() < 2 {
            return;
        }
        let mut size = 0;
        let mut next = None;
        for req in requests.iter() {
            let Some((_, range, _)) = parse_request(req) else {
                return;
            };
            if next.is_some_and(|off| range.offset != off) {
                return;
            }
            next = Some(range.offset + range.len as u64);
            size += range.len;
        }
        let Some(mut offset) = next else {
            return;
        };
        self.start = offset;
        while offset < lease.file_size && size < limit && requests.len() < MAX_RANGES {
            let len = (lease.file_size - offset)
                .min(MAX_SFTP_READ_LEN as u64)
                .min((limit - size) as u64);
            let mut body = BytesMut::new();
            body.put_u32(requests.len() as u32);
            put_bytes(&mut body, lease.handle.as_bytes());
            body.put_u64(offset);
            body.put_u32(len as u32);
            requests.push((SSH_FXP_READ, body.to_vec()));
            size += len as usize;
            offset += len;
        }
    }
}

struct Channel<S> {
    cache: ReadAhead,
    stream: S,
    reader: PacketReader,
    lease: Option<SftpBulkLeaseReply>,
    sequence: u32,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Channel<S> {
    async fn read(&mut self) -> Result<Packet> {
        self.reader
            .read_next(&mut self.stream)
            .await?
            .ok_or_else(|| OxError::Protocol("SFTP closed before reply".into()))
    }
    async fn response(&mut self) -> Result<Packet> {
        let (ty, body) = self.read().await?;
        if !body.starts_with(&self.sequence.to_be_bytes()) {
            return Err(OxError::Protocol("SFTP response id mismatch".into()));
        }
        Ok((ty, body))
    }
    async fn lease_op(&mut self, req: SftpBulkExtRequest) -> Result<Packet> {
        let mut out = BytesMut::new();
        out.put_u32(self.sequence);
        put_bytes(&mut out, SFTP_EXT_OXSSH_BULK.as_bytes());
        req.encode(&mut out);
        write(&mut self.stream, SSH_FXP_EXTENDED, &out).await?;
        self.response().await
    }
    async fn release(&mut self) -> Result<()> {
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
    async fn acquire(&mut self, handle: &str, direction: SftpBulkDirection) -> Result<bool> {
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
    async fn batch<W: AsyncWrite + Unpin>(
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

fn unpack(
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

/// Coalesce requests within an already pipelined READ/WRITE burst. Drain all
/// outstanding requests before issuing private extension commands so their IDs
/// never collide with application requests. Keep control and short I/O inline.
pub async fn pump<
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
>(
    mut input: R,
    mut output: W,
    stream: S,
    driver: BulkSidecarDriver,
) -> Result<()> {
    let mut remote = Channel {
        stream,
        cache: ReadAhead::default(),
        reader: PacketReader::new(),
        lease: None,
        sequence: 0,
    };
    let mut reader = PacketReader::new();
    let Some((ty, body)) = reader.read_next(&mut input).await? else {
        return Ok(());
    };
    write(&mut remote.stream, ty, &body).await?;
    let (ty, mut body) = remote.read().await?;
    let Negotiated {
        version,
        open_lease,
        mut cwd,
    } = if ty == SSH_FXP_VERSION {
        range_version(&body).unwrap_or_default()
    } else {
        Negotiated::default()
    };
    let depth = pipeline_depth(&driver);
    let driver = if version == 3 && depth > 1 {
        driver.pipeline(depth)
    } else {
        driver
    };
    let pipelined = driver.pipeline_depth() > 1;
    let limit = batch_limit(&driver);
    let enabled = limit >= MIN_BATCH && version >= 2;
    // OpenSSH chooses its request size from the standard limits extension.
    // Answer locally: this endpoint owns the staging window and is able to
    // split larger requests irrespective of the server's individual read cap.
    const LIMITS: &[u8] = b"limits@openssh.com";
    if pipelined {
        let mut extension = BytesMut::new();
        put_bytes(&mut extension, LIMITS);
        put_bytes(&mut extension, b"1");
        body.extend_from_slice(&extension);
    }
    write(&mut output, ty, &body).await?;
    let mut pending = 0usize;
    let mut carry = None;
    loop {
        let first = if let Some(pkt) = carry.take() {
            pkt
        } else {
            tokio::select! {
                reply=remote.read(), if pending!=0 => {
                    let (ty,body)=reply?;
                    write(&mut output,ty,&body).await?;
                    pending-=1;
                    continue;
                }
                next=reader.read_next(&mut input), if pending<MAX_RANGES => {
                    let Some(pkt)=next? else {break;};
                    pkt
                }
            }
        };
        if pipelined
            && first.0 == SSH_FXP_EXTENDED
            && first.1.len() >= 8
            && WireReader::new(&first.1[4..]).read_bytes().ok() == Some(LIMITS)
        {
            let mut answer = BytesMut::from(&first.1[..4]);
            let chunk = limit.min(128 * 1024) as u64;
            answer.put_u64(MAX_SFTP_PACKET_BYTES as u64);
            answer.put_u64(chunk);
            answer.put_u64(chunk);
            answer.put_u64(0); // No additional handle limit imposed by the bridge.
            write(&mut output, SSH_FXP_EXTENDED_REPLY, &answer).await?;
            continue;
        }
        // Consume the startup directory hint at most once, before any file
        // operation could have invalidated it. Later REALPATHs go to the server.
        if let Some(path) = cwd.take()
            && pipelined
            && first.0 == SSH_FXP_REALPATH
            && first.1.get(4..) == Some(&[0, 0, 0, 1, b'.'][..])
        {
            let mut answer = BytesMut::from(&first.1[..4]);
            answer.put_u32(1);
            put_bytes(&mut answer, &path);
            put_bytes(&mut answer, &path);
            FileAttrs::default().encode(&mut answer);
            write(&mut output, SSH_FXP_NAME, &answer).await?;
            continue;
        }
        if pipelined
            && open_lease
            && pending == 0
            && remote.lease.is_none()
            && first.0 == SSH_FXP_OPEN
            && first.1.len() >= 4
            && first.1.len() + OPEN_V3.len() + 5 <= MAX_SFTP_PACKET_BYTES
        {
            // Never replay OPEN: the plain handle is the server's fallback
            // when it could open the file but not grant an exclusive lease.
            let mut request = BytesMut::from(&first.1[..4]);
            put_bytes(&mut request, OPEN_V3.as_bytes());
            request.extend_from_slice(&first.1[4..]);
            write(&mut remote.stream, SSH_FXP_EXTENDED, &request).await?;
            let (ty, response) = remote.read().await?;
            if !response.starts_with(&first.1[..4]) {
                return Err(OxError::Protocol("SFTP OPEN reply id mismatch".into()));
            }
            if ty == SSH_FXP_EXTENDED_REPLY {
                let lease = SftpBulkLeaseReply::decode(&mut WireReader::new(&response[4..]))
                    .map_err(protocol)?;
                let mut handle = BytesMut::from(&response[..4]);
                put_bytes(&mut handle, lease.handle.as_bytes());
                remote.lease = Some(lease);
                write(&mut output, SSH_FXP_HANDLE, &handle).await?;
            } else if matches!(ty, SSH_FXP_HANDLE | SSH_FXP_STATUS) {
                write(&mut output, ty, &response).await?;
            } else {
                return Err(OxError::Protocol("unexpected SFTP OPEN reply".into()));
            }
            continue;
        }
        let mut batch = vec![first];
        if enabled
            && let Some((handle, range, _)) = parse_request(&batch[0])
            && range.len <= limit
        {
            let handle = handle.to_owned();
            let ty = batch[0].0;
            let direction = if ty == SSH_FXP_READ {
                SftpBulkDirection::Download
            } else {
                SftpBulkDirection::Upload
            };
            if ty == SSH_FXP_READ
                && remote.lease.as_ref().is_some_and(|l| l.handle == handle)
                && let Some(data) = remote.cache.lookup(range)
            {
                let mut body = BytesMut::new();
                body.put_u32(range.id);
                put_bytes(&mut body, data);
                write(&mut output, SSH_FXP_DATA, &body).await?;
                continue;
            }
            if pipelined {
                while pending != 0 {
                    let (ty, body) = remote.read().await?;
                    write(&mut output, ty, &body).await?;
                    pending -= 1;
                }
                if remote.acquire(&handle, direction).await? {
                    carry = client_pipeline::run(
                        &driver,
                        &mut remote,
                        &mut reader,
                        &mut input,
                        &mut output,
                        batch.pop().expect("initial request"),
                    )
                    .await?;
                    if carry.is_none() {
                        break;
                    }
                    continue;
                }
            }
            let mut size = range.len;
            let span =
                (driver.rtt() / 8).clamp(Duration::from_millis(3), Duration::from_millis(50));
            let end = Instant::now() + span;
            while !pipelined && batch.len() < MAX_RANGES && size < limit {
                let gap = end.min(Instant::now() + Duration::from_millis(4));
                let Ok(next) = timeout_at(gap, reader.read_next(&mut input)).await else {
                    break;
                };
                let Some(pkt) = next? else {
                    break;
                };
                if pkt.0 == ty
                    && let Some((h, range, _)) = parse_request(&pkt)
                    && h == handle
                    && size + range.len <= limit
                {
                    size += range.len;
                    batch.push(pkt);
                } else {
                    carry = Some(pkt);
                    break;
                }
            }
            if !pipelined
                && (size >= MIN_BATCH
                    || (ty == SSH_FXP_READ && batch.len() >= 2 && size >= 64 * 1024)
                    || remote
                        .lease
                        .as_ref()
                        .is_some_and(|l| l.handle == handle && l.direction == direction))
            {
                while pending != 0 {
                    let (ty, body) = remote.read().await?;
                    write(&mut output, ty, &body).await?;
                    pending -= 1;
                }
                if remote.acquire(&handle, direction).await? {
                    timeout(DEADLINE, remote.batch(&driver, &mut batch, &mut output))
                        .await
                        .map_err(|_| OxError::Protocol("SFTP sidecar batch timed out".into()))??;
                    continue;
                }
            }
        }
        if pipelined && batch[0].0 == SSH_FXP_FSTAT && remote.lease.is_some() {
            write(&mut remote.stream, SSH_FXP_FSTAT, &batch[0].1).await?;
            let (ty, answer) = remote.read().await?;
            write(&mut output, ty, &answer).await?;
            continue;
        }
        // SSH_FXP_CLOSE already revokes a matching active lease, without an
        // extra release round trip. Other operations need a separate barrier.
        if batch[0].0 == SSH_FXP_CLOSE
            && let Some(lease) = remote.lease.as_ref()
            && let Some(body) = batch[0].1.get(4..)
            && WireReader::new(body)
                .read_bytes()
                .is_ok_and(|handle| handle == lease.handle.as_bytes())
        {
            remote.lease = None;
            remote.cache.bytes.clear();
        } else {
            remote.release().await?;
        }
        for (ty, body) in batch {
            write(&mut remote.stream, ty, &body).await?;
            pending += 1;
        }
    }
    remote.stream.shutdown().await?;
    while pending != 0 {
        let (ty, body) = remote.read().await?;
        write(&mut output, ty, &body).await?;
        pending -= 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(id: u32, offset: u64) -> Packet {
        let mut request = BytesMut::new();
        request.put_u32(id);
        put_bytes(&mut request, b"h1");
        request.put_u64(offset);
        request.put_u32(32 * 1024);
        (SSH_FXP_READ, request.to_vec())
    }

    #[test]
    fn prefetch_is_bounded_sequential_and_used_only_once() {
        let lease = SftpBulkLeaseReply {
            transfer_token: [0; SFTP_BULK_TOKEN_LEN],
            handle: "h1".into(),
            canonical_path: "/a".into(),
            file_size: u64::MAX,
            direction: SftpBulkDirection::Download,
        };
        let mut cache = ReadAhead::default();
        let mut sparse = vec![read(0, 0), read(1, 128 * 1024)];
        cache.extend_requests(&mut sparse, &lease, MAX_BATCH);
        assert_eq!(sparse.len(), 2);
        let mut requests = vec![read(0, 0), read(1, 32 * 1024)];
        cache.extend_requests(&mut requests, &lease, MAX_BATCH);
        let mut response = BytesMut::new();
        let mut total = 0;
        for req in &requests {
            let (_, range, _) = parse_request(req).unwrap();
            let mut body = BytesMut::new();
            body.put_u32(range.id);
            put_bytes(&mut body, &vec![range.id as u8; range.len]);
            response.put_u8(SSH_FXP_DATA);
            put_bytes(&mut response, &body);
            total += range.len;
        }
        assert_eq!(total, MAX_BATCH);
        let mut out = PacketWriter::new();
        unpack(&response, &requests, 2, &mut out, &mut cache).unwrap();
        assert_eq!(out.pending_packets(), 2);
        let (_, range, _) = parse_request(&read(2, 64 * 1024)).unwrap();
        assert_eq!(cache.lookup(range).unwrap(), &[2; 32 * 1024]);
        assert!(cache.lookup(range).is_none());
    }

    #[test]
    fn reject_invalid_object_before_allocating() {
        let mut w = Window {
            limit: MAX_BATCH,
            id: 1,
            sink: MemoryBulkSink::new(),
        };
        assert!(w.write_at(2, 0, b"x").is_err());
        assert!(w.write_at(1, u64::MAX, b"x").is_err());
        assert!(w.finish_object(1, [0; 32], u64::MAX).is_err());
        assert!(w.sink.get(1).is_none());
    }
}
