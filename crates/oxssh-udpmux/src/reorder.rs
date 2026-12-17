//! Reorder packets only on explicitly negotiated, dedicated QUIC relay legs.
//! Quinn retains just 129 packet numbers for replay detection. A delayed TCP
//! slot can arrive thousands of packets late even when TCP lost no bytes.
//! This small pre-QUIC window restores wire order without changing QUIC
//! authentication or extending its replay window.
use crate::frame::{FLAG_SRC_V6, Frame, KIND_DATA, KIND_SEQUENCED, kind_of};
use bytes::{BufMut, BytesMut};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;
use tokio::time::{Duration, Instant, timeout_at};

const LIMIT: usize = 2048;
const MAX_WAIT: Duration = Duration::from_millis(320);
/// Spacing to keep a full head-of-line interval within the reorder window.
pub const RELAY_MIN_GAP_US: u64 = (MAX_WAIT.as_micros() as u64).div_ceil(LIMIT as u64);
pub(crate) const MAX_BODY: usize = 1500;

#[derive(Default)]
pub(crate) struct Sequence(AtomicU64);
impl Sequence {
    pub fn enable(&self) {
        let _ = self
            .0
            .compare_exchange(0, 1, Ordering::Relaxed, Ordering::Relaxed);
    }

    pub fn wrap(&self, mut frame: Frame) -> Frame {
        if self.0.load(Ordering::Relaxed) == 0
            || kind_of(frame.kind) != KIND_DATA
            || frame.payload.len() > MAX_BODY
        {
            return frame;
        }
        let mut data = BytesMut::with_capacity(8 + frame.payload.len());
        data.put_u64(self.0.fetch_add(1, Ordering::Relaxed));
        data.extend_from_slice(&frame.payload);
        frame.kind = (frame.kind & FLAG_SRC_V6) | KIND_SEQUENCED;
        frame.payload = data.freeze();
        frame
    }
}

pub(crate) struct Reorder {
    rx: mpsc::Receiver<Frame>,
    queue: BTreeMap<u64, (Instant, Frame)>,
    next: u64,
    arrival: BTreeSet<(Instant, u64)>,
}

impl Reorder {
    pub fn new(rx: mpsc::Receiver<Frame>) -> Self {
        Self {
            rx,
            queue: BTreeMap::new(),
            next: 1,
            arrival: BTreeSet::new(),
        }
    }

    pub async fn recv(&mut self, seq: &Sequence, server: bool) -> Option<Frame> {
        loop {
            if let Some((at, frame)) = self.queue.remove(&self.next) {
                self.arrival.remove(&(at, self.next));
                self.next += 1;
                return Some(frame);
            }
            let mut frame = if let Some(&(at, _)) = self.arrival.first() {
                let deadline = at + MAX_WAIT;
                // A failed TCP slot must never block the other links forever.
                let expired = self.queue.len() >= LIMIT || Instant::now() >= deadline;
                if expired {
                    let (&id, _) = self.queue.first_key_value()?;
                    self.next = id;
                    continue;
                }
                let Ok(incoming) = timeout_at(deadline, self.rx.recv()).await else {
                    continue;
                };
                incoming?
            } else {
                self.rx.recv().await?
            };
            if kind_of(frame.kind) != KIND_SEQUENCED {
                return Some(frame);
            }
            if frame.payload.len() < 9 || frame.payload.len() > MAX_BODY + 8 {
                continue;
            }
            let n = u64::from_be_bytes(frame.payload[..8].try_into().unwrap());
            if n < self.next || n == u64::MAX {
                continue;
            }
            if !server && seq.0.load(Ordering::Relaxed) == 0 {
                continue;
            }
            if server {
                seq.enable();
            }
            frame.kind = (frame.kind & FLAG_SRC_V6) | KIND_DATA;
            frame.payload = frame.payload.slice(8..);
            if n == self.next {
                self.next += 1;
                return Some(frame);
            }
            let now = Instant::now();
            self.queue.entry(n).or_insert_with(|| {
                self.arrival.insert((now, n));
                (now, frame)
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn packet(id: u32) -> Frame {
        Frame::data(1, Bytes::copy_from_slice(&id.to_be_bytes()), true)
    }

    #[tokio::test]
    async fn negotiated_hop_reorders_beyond_quinn_replay_window_and_ignores_duplicates() {
        let tx_seq = Sequence::default();
        let rx_seq = Sequence::default();
        assert_eq!(tx_seq.wrap(packet(0)), packet(0));
        tx_seq.enable();
        let (tx, rx) = mpsc::channel(512);
        let mut reorder = Reorder::new(rx);
        let first = tx_seq.wrap(packet(0));
        for n in 1..300 {
            let frame = tx_seq.wrap(packet(n));
            if n == 20 {
                tx.send(frame.clone()).await.unwrap();
            }
            tx.send(frame).await.unwrap();
        }
        tx.send(first).await.unwrap();
        for n in 0..300 {
            assert_eq!(reorder.recv(&rx_seq, true).await.unwrap(), packet(n));
        }
        assert!(reorder.queue.is_empty() && reorder.arrival.is_empty());
        assert_eq!(rx_seq.wrap(packet(0)).kind_base(), KIND_SEQUENCED);
    }

    #[tokio::test]
    async fn gap_deadline_and_capacity_prevent_permanent_blockage() {
        let tx_seq = Sequence::default();
        tx_seq.enable();
        let (tx, rx) = mpsc::channel(LIMIT + 1);
        let mut reorder = Reorder::new(rx);
        let late = tx_seq.wrap(packet(0));
        let next = tx_seq.wrap(packet(1));
        tx.send(next).await.unwrap();
        let item = tokio::time::timeout(MAX_WAIT * 3, reorder.recv(&tx_seq, false))
            .await
            .unwrap();
        assert_eq!(item.unwrap(), packet(1));
        tx.send(late).await.unwrap();
        let _lost = tx_seq.wrap(packet(2));
        for n in 3..(3 + LIMIT as u32) {
            tx.send(tx_seq.wrap(packet(n))).await.unwrap();
        }
        assert_eq!(reorder.recv(&tx_seq, false).await.unwrap(), packet(3));
        assert!(reorder.queue.len() < LIMIT);
    }
}
