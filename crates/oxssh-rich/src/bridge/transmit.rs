use super::*;

impl Lane {
    pub fn new(client: bool) -> Self {
        Self {
            client,
            owned: AtomicBool::new(client),
        }
    }
    pub(super) fn yields_to_peer(&self, record: &RichRecord) -> bool {
        matches!(
            (self.client, record),
            (true, RichRecord::Credit { .. })
                | (
                    false,
                    RichRecord::ObjComplete { .. } | RichRecord::ObjAbort { .. }
                )
        )
    }
}

pub(super) fn protocol(msg: impl ToString) -> RichError {
    RichError::ProtocolViolation(msg.to_string())
}

/// Keep each IPC read alive across packet batching deadlines. Cancelling a partial
/// length-prefixed read could silently lose bytes.
pub async fn read_ipc(
    mut reader: impl AsyncRead + Unpin,
    tx: mpsc::Sender<RichFrame>,
) -> Result<()> {
    while let Some(mut f) = read_rich_record(&mut reader).await? {
        f.flags = 0;
        tx.send(f).await.map_err(protocol)?;
    }
    Ok(())
}

pub async fn transmit(
    mut wire: impl AsyncWrite + Unpin,
    driver: &BulkSidecarDriver,
    lane: &Lane,
    mut frames: mpsc::Receiver<RichFrame>,
) -> Result<()> {
    let mut id = 0u32;
    let mut next = None;
    let budget = driver.memory_budget();
    let window = MAX_WINDOW
        .min(budget.max_tx_bytes / 2)
        .min(budget.max_rx_bytes / 2);
    loop {
        let f = match next.take() {
            Some(f) => f,
            None => match frames.recv().await {
                Some(f) => f,
                None => break,
            },
        };
        if lane.yields_to_peer(&f.record) && lane.owned.swap(false, Ordering::AcqRel) {
            wire.write_u8(HANDOVER).await?;
        }
        if !matches!(f.record, RichRecord::ObjData { .. }) || !lane.owned.load(Ordering::Acquire) {
            wire.write_u8(INLINE).await?;
            write_rich_frame(&mut wire, &f).await?;
            if f.flags == EXIT {
                break;
            }
            continue;
        }
        let mut batch = BytesMut::new();
        encode_rich_frame_into(&f, &mut batch)?;
        let deadline = tokio::time::Instant::now()
            + (driver.rtt() / 8).clamp(Duration::from_millis(2), Duration::from_millis(40));
        while batch.len() + crate::MAX_RICH_RECORD_BYTES + 4 <= window {
            match tokio::time::timeout_at(deadline, frames.recv()).await {
                Ok(Some(f)) if matches!(f.record, RichRecord::ObjData { .. }) => {
                    encode_rich_frame_into(&f, &mut batch)?;
                }
                Ok(other) => {
                    next = other;
                    break;
                }
                Err(_) => break,
            }
        }
        // Avoid a full transfer handshake for tiny, isolated object fragments.
        if batch.len() < 64 * 1024 {
            let mut input = &batch[..];
            while let Some(frame) = read_rich_record(&mut input).await? {
                wire.write_u8(INLINE).await?;
                write_rich_frame(&mut wire, &frame).await?;
            }
            continue;
        }
        id = id
            .checked_add(1)
            .ok_or_else(|| protocol("too many rich windows"))?;
        wire.write_u8(WINDOW).await?;
        wire.write_u32(id).await?;
        wire.write_u32(batch.len() as u32).await?;
        wire.flush().await?;
        driver
            .send_object(id, MemoryBulkSource::new(id, batch.freeze()))
            .await
            .map_err(protocol)?;
    }
    wire.shutdown().await?;
    Ok(())
}

impl BulkSink for WindowSink {
    fn write_at(&mut self, id: u32, offset: u64, bytes: &[u8]) -> io::Result<()> {
        let start = usize::try_from(offset).map_err(io::Error::other)?;
        if id != self.id || self.complete {
            return Err(io::Error::other("unexpected rich window id"));
        }
        self.data
            .get_mut(start..start.saturating_add(bytes.len()))
            .ok_or_else(|| io::Error::other("invalid rich window offset"))?
            .copy_from_slice(bytes);
        Ok(())
    }
    fn verify_blake3(&mut self, _: u32) -> io::Result<Option<[u8; 32]>> {
        Ok(Some(*blake3::hash(&self.data).as_bytes()))
    }
    fn finish_object(&mut self, id: u32, _: [u8; 32], len: u64) -> io::Result<()> {
        if id != self.id || self.complete || len != self.data.len() as u64 {
            return Err(io::Error::other("invalid rich window completion"));
        }
        self.complete = true;
        Ok(())
    }
}

pub async fn receive(
    mut wire: impl AsyncRead + Unpin,
    driver: &BulkSidecarDriver,
    lane: &Lane,
    tx: mpsc::Sender<RichFrame>,
) -> Result<()> {
    let mut last_id = 0u32;
    let mut tag = [0];
    while wire.read(&mut tag).await? != 0 {
        match tag[0] {
            INLINE => {
                let frame = read_rich_record(&mut wire)
                    .await?
                    .ok_or(RichError::UnexpectedEof)?;
                tx.send(frame).await.map_err(protocol)?;
            }
            HANDOVER => {
                if lane.owned.swap(true, Ordering::AcqRel) {
                    return Err(protocol("duplicate rich sidecar handover"));
                }
            }
            WINDOW => {
                if lane.owned.load(Ordering::Acquire) {
                    return Err(protocol("rich sidecar used without ownership"));
                }
                let id = wire.read_u32().await?;
                let len = wire.read_u32().await? as usize;
                if Some(id) != last_id.checked_add(1) || !(1..=MAX_WINDOW).contains(&len) {
                    return Err(protocol("invalid rich window descriptor"));
                }
                last_id = id;
                let mut sink = WindowSink {
                    id,
                    data: vec![0; len],
                    complete: false,
                };
                driver
                    .receive_into_sink(&mut sink)
                    .await
                    .map_err(protocol)?;
                if !sink.complete {
                    return Err(protocol("uncommitted rich window"));
                }
                let mut data = &sink.data[..];
                while let Some(frame) = read_rich_record(&mut data).await? {
                    if !matches!(frame.record, RichRecord::ObjData { .. }) || frame.flags != 0 {
                        return Err(protocol("invalid record on object sidecar"));
                    }
                    tx.send(frame).await.map_err(protocol)?;
                }
            }
            _ => return Err(protocol("unknown rich session envelope")),
        }
    }
    Ok(())
}

pub fn stream(flags: u16, bytes: Bytes) -> RichFrame {
    RichFrame::with_flags(0, flags, RichRecord::StreamData { bytes })
}
