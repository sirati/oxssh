use super::*;

pub(in super::super) fn pipeline_depth(driver: &BulkSidecarDriver) -> usize {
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

// Reserve room for the original requests, encoded object, driver and output.
pub(super) fn batch_limit(driver: &BulkSidecarDriver) -> usize {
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

pub async fn serve<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    server: InternalSftpServer,
    recv: R,
    send: W,
    driver: BulkSidecarDriver,
) -> Result<()> {
    server.serve_with_driver(recv, send, Some(&driver)).await
}

impl Window {
    pub(super) fn check(&self, id: u32, end: u64) -> std::io::Result<()> {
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

pub(super) async fn receive(driver: &BulkSidecarDriver, id: u32, token: &Token) -> Result<Vec<u8>> {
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

pub(super) async fn send(driver: &BulkSidecarDriver, id: u32, data: Vec<u8>) -> Result<()> {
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

pub(in super::super) async fn send_download(
    driver: &BulkSidecarDriver,
    id: u32,
    data: Vec<u8>,
) -> Result<()> {
    timeout(DEADLINE, send(driver, id, data))
        .await
        .map_err(|_| OxError::Protocol("SFTP download timed out".into()))?
}

impl SftpSessionState<'_> {
    pub(in super::super) async fn handle_bulk_ranges(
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

pub(super) fn parse_request((ty, body): &Packet) -> Option<(&str, Range, &[u8])> {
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

pub(super) fn protocol(e: SftpErr) -> OxError {
    OxError::Protocol(e.message)
}

pub(super) fn range_version(body: &[u8]) -> std::result::Result<Negotiated, SftpErr> {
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

pub(super) async fn write<W: AsyncWrite + Unpin>(
    writer: &mut W,
    ty: u8,
    body: &[u8],
) -> Result<()> {
    let mut packets = PacketWriter::new();
    packets.enqueue(ty, body)?;
    packets.flush_all(writer).await
}
