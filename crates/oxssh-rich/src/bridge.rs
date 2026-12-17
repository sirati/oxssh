//! Session-scoped rich transport. Control records stay ordered on the authenticated
//! session stream. A marker references one consecutively numbered, verified bulk
//! window on the dedicated sidecar. References never cross session boundaries.
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use bytes::{Bytes, BytesMut};
use quinn_bulk::{BulkSidecarDriver, BulkSink, MemoryBulkSource};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

use crate::{
    Result, RichError, RichFrame, RichRecord, encode_rich_frame_into, read_rich_record,
    write_rich_frame,
};

pub const CREDIT: u64 = 8 * 1024 * 1024;
pub const STDERR: u16 = 1;
pub const EXIT: u16 = 2;
const INLINE: u8 = 1;
const WINDOW: u8 = 2;
const HANDOVER: u8 = 3;

/// One sidecar has one datagram reader. Give the peer exclusive use when
/// granting download credit, and return it after delivering the object.
/// Concurrent data in the other direction stays on the reliable stream.
pub struct Lane {
    client: bool,
    owned: AtomicBool,
}
impl Lane {
    pub fn new(client: bool) -> Self {
        Self {
            client,
            owned: AtomicBool::new(client),
        }
    }
    fn yields_to_peer(&self, record: &RichRecord) -> bool {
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
const MAX_WINDOW: usize = 4 * 1024 * 1024;

fn protocol(msg: impl ToString) -> RichError {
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

/// Reject invalid offsets and extra objects before allocating memory for peer data.
struct WindowSink {
    id: u32,
    data: Vec<u8>,
    complete: bool,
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

/// Transform application-side object declarations into delivery notifications.
/// Sequential objects stream through without whole-object buffering. Random
/// writes are staged, verified and delivered as a contiguous snapshot.
pub struct Delivery {
    sequential: std::collections::BTreeMap<u64, (Option<u64>, u64, blake3::Hasher)>,
    random: crate::BoundedObjectSpool,
}
impl Delivery {
    pub fn new(config: crate::SpoolConfig) -> Result<Self> {
        Ok(Self {
            sequential: Default::default(),
            random: crate::BoundedObjectSpool::new(config)?,
        })
    }

    /// EOF must not silently truncate objects that have not been committed.
    pub fn finish(&self) -> Result<()> {
        if self.sequential.is_empty() && self.random.stats().object_count == 0 {
            Ok(())
        } else {
            Err(protocol("unfinished application object"))
        }
    }

    pub fn contains(&self, id: u64) -> bool {
        self.sequential.contains_key(&id) || self.random.contains(id)
    }

    pub async fn apply(&mut self, record: RichRecord, tx: &mpsc::Sender<RichFrame>) -> Result<()> {
        use RichRecord::*;
        let outgoing = match record {
            ObjOpen {
                obj_id,
                total_len,
                mode,
                prio,
                deps,
                ..
            } => {
                if self.contains(obj_id)
                    || self.sequential.len() + self.random.stats().object_count >= 1024
                {
                    return Err(protocol("duplicate or excessive delivery object"));
                }
                match mode {
                    crate::ObjectDeliveryMode::Splice => {
                        return Err(protocol("unexpected splice on delivery channel"));
                    }
                    crate::ObjectDeliveryMode::DeliverSeq => {
                        self.sequential
                            .insert(obj_id, (total_len, 0, blake3::Hasher::new()));
                    }
                    _ => self
                        .random
                        .open_object(obj_id, total_len, crate::ObjectCodec::Raw)?,
                }
                ObjIncoming {
                    obj_id,
                    total_len,
                    mode,
                    prio,
                    deps,
                }
            }
            ObjData {
                obj_id,
                offset,
                bytes,
            } => {
                if let Some((total, cursor, hasher)) = self.sequential.get_mut(&obj_id) {
                    let end = offset
                        .checked_add(bytes.len() as u64)
                        .ok_or_else(|| protocol("delivery offset overflow"))?;
                    if *cursor != offset || total.is_some_and(|t| t < end) {
                        return Err(protocol("non-contiguous or oversized sequential delivery"));
                    }
                    hasher.update(&bytes);
                    *cursor = end;
                    ObjData {
                        obj_id,
                        offset,
                        bytes,
                    }
                } else {
                    self.random.write_at(obj_id, offset, bytes)?;
                    return Ok(());
                }
            }
            ObjEnd { obj_id, blake3 } => {
                if let Some((total, cursor, hasher)) = self.sequential.remove(&obj_id) {
                    let hash = *hasher.finalize().as_bytes();
                    if total.is_some_and(|t| t != cursor) || blake3.is_some_and(|h| h != hash) {
                        return Err(protocol("delivery length or digest mismatch"));
                    }
                    ObjComplete {
                        obj_id,
                        total_len: cursor,
                        blake3: hash,
                    }
                } else {
                    let summary = self.random.finish_object(obj_id, blake3)?;
                    let mut offset = 0;
                    while offset < summary.total_len {
                        let bytes = self.random.read_range(
                            obj_id,
                            offset,
                            (summary.total_len - offset).min(128 * 1024),
                        )?;
                        let len = bytes.len() as u64;
                        tx.send(RichFrame::new(
                            0,
                            ObjData {
                                obj_id,
                                offset,
                                bytes,
                            },
                        ))
                        .await
                        .map_err(protocol)?;
                        offset += len;
                    }
                    self.random.remove(obj_id);
                    ObjComplete {
                        obj_id,
                        total_len: summary.total_len,
                        blake3: summary.blake3,
                    }
                }
            }
            ObjAbort { obj_id, reason } => {
                self.sequential.remove(&obj_id);
                self.random.remove(obj_id);
                ObjAbort { obj_id, reason }
            }
            Commit {
                obj_id,
                ok,
                message,
            } => ObjCommitted {
                obj_id,
                ok,
                message,
            },
            BatchHint { .. } | Credit { .. } => return Ok(()),
            _ => return Err(protocol("unexpected delivery frame")),
        };
        tx.send(RichFrame::new(0, outgoing))
            .await
            .map_err(protocol)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ObjectCodec, ObjectDeliveryMode, SpoolConfig};
    use RichRecord::*;

    #[tokio::test]
    async fn delivery_rejects_gaps_and_invalid_digest() {
        let mut delivery = Delivery::new(SpoolConfig::default()).unwrap();
        let (tx, mut rx) = mpsc::channel(8);
        delivery
            .apply(
                ObjOpen {
                    obj_id: 1,
                    total_len: Some(1),
                    mode: ObjectDeliveryMode::DeliverSeq,
                    codec: ObjectCodec::Raw,
                    prio: 0,
                    deps: vec![],
                    regen: false,
                },
                &tx,
            )
            .await
            .unwrap();
        assert!(
            delivery
                .apply(
                    ObjData {
                        obj_id: 1,
                        offset: 1,
                        bytes: Bytes::from_static(b"x")
                    },
                    &tx
                )
                .await
                .is_err()
        );
        delivery
            .apply(
                ObjData {
                    obj_id: 1,
                    offset: 0,
                    bytes: Bytes::from_static(b"x"),
                },
                &tx,
            )
            .await
            .unwrap();
        assert!(
            delivery
                .apply(
                    ObjEnd {
                        obj_id: 1,
                        blake3: Some([0; 32])
                    },
                    &tx
                )
                .await
                .is_err()
        );
        drop(tx);
        while let Some(frame) = rx.recv().await {
            assert!(!matches!(frame.record, ObjComplete { .. }));
        }
    }

    #[test]
    fn window_rejects_invalid_id_offset_and_length_before_write() {
        let mut sink = WindowSink {
            id: 1,
            data: vec![0; 4],
            complete: false,
        };
        assert!(sink.write_at(2, 0, b"bad").is_err());
        assert!(sink.write_at(1, u64::MAX, b"bad").is_err());
        assert!(sink.finish_object(1, [0; 32], 5).is_err());
        sink.write_at(1, 0, b"good").unwrap();
        sink.finish_object(1, [0; 32], 4).unwrap();
        assert!(sink.write_at(1, 0, b"bad").is_err());
        assert_eq!(sink.data, b"good");
    }
}
