//! Mode 1 ordered `SPLICE` reassembler (`SpliceEngine`).
//!
//! Accepts interleaved ordered control/stream bytes (`StreamData`) and splice
//! directives (`Splice { obj_id, offset, len }`) alongside independently arriving,
//! out-of-order bulk object chunks stored in [`BoundedObjectSpool`].
//!
//! Emits contiguous prefixes in exact declared order only after each referenced
//! object has passed completeness, decompression-bomb, and BLAKE3 integrity
//! verification, immediately evicting objects from the spool once their scheduled
//! splices have been drained.

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;

use crate::error::{Result, RichError};
use crate::protocol::{ObjectCodec, ObjectDeliveryMode, RichRecord, validate_dag_deps};
use crate::spool::{BoundedObjectSpool, IntervalSet, ObjectSummary, SpoolConfig, SpoolStats};

#[derive(Debug)]
enum OutputOp {
    StreamData(Bytes),
    Splice { obj_id: u64, offset: u64, len: u64 },
}

#[derive(Debug, Clone)]
enum ObjectFailure {
    Aborted(String),
    DecompressionBomb {
        decompressed: u64,
        compressed: u64,
        max_bytes: u64,
        max_ratio: u32,
    },
    DecompressionFailed(String),
    IntegrityMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    LengthMismatch {
        expected: u64,
        actual: u64,
    },
}

impl ObjectFailure {
    fn to_error(&self, obj_id: u64) -> RichError {
        match self {
            Self::Aborted(reason) => RichError::ObjectAborted {
                obj_id,
                reason: reason.clone(),
            },
            Self::DecompressionBomb {
                decompressed,
                compressed,
                max_bytes,
                max_ratio,
            } => RichError::DecompressionBomb {
                decompressed: *decompressed,
                compressed: *compressed,
                max_bytes: *max_bytes,
                max_ratio: *max_ratio,
            },
            Self::DecompressionFailed(msg) => RichError::DecompressionFailed(msg.clone()),
            Self::IntegrityMismatch { expected, actual } => RichError::IntegrityMismatch {
                obj_id,
                expected: *expected,
                actual: *actual,
            },
            Self::LengthMismatch { expected, actual } => RichError::LengthMismatch {
                obj_id,
                expected: *expected,
                actual: *actual,
            },
        }
    }

    fn from_error(err: &RichError) -> Option<Self> {
        match err {
            RichError::ObjectAborted { reason, .. } => Some(Self::Aborted(reason.clone())),
            RichError::DecompressionBomb {
                decompressed,
                compressed,
                max_bytes,
                max_ratio,
            } => Some(Self::DecompressionBomb {
                decompressed: *decompressed,
                compressed: *compressed,
                max_bytes: *max_bytes,
                max_ratio: *max_ratio,
            }),
            RichError::DecompressionFailed(msg) => Some(Self::DecompressionFailed(msg.clone())),
            RichError::IntegrityMismatch {
                expected, actual, ..
            } => Some(Self::IntegrityMismatch {
                expected: *expected,
                actual: *actual,
            }),
            RichError::LengthMismatch {
                expected, actual, ..
            } => Some(Self::LengthMismatch {
                expected: *expected,
                actual: *actual,
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
struct SpliceObjectMeta {
    opened: bool,
    pending_splices: usize,
    drained_ranges: IntervalSet,
    max_drained_end: u64,
    finalized: Option<ObjectSummary>,
    released: bool,
    failure: Option<ObjectFailure>,
}

/// Ordered Mode 1 `SPLICE` reassembler backed by [`BoundedObjectSpool`].
pub struct SpliceEngine {
    spool: BoundedObjectSpool,
    queue: VecDeque<OutputOp>,
    objects: BTreeMap<u64, SpliceObjectMeta>,
    input_closed: bool,
    last_batch_hint: Option<(u64, u64)>,
}

impl SpliceEngine {
    /// Create a new `SpliceEngine` with the given spool configuration.
    pub fn new(config: SpoolConfig) -> Result<Self> {
        Ok(Self {
            spool: BoundedObjectSpool::new(config)?,
            queue: VecDeque::new(),
            objects: BTreeMap::new(),
            input_closed: false,
            last_batch_hint: None,
        })
    }

    /// Borrow the underlying [`BoundedObjectSpool`].
    pub fn spool(&self) -> &BoundedObjectSpool {
        &self.spool
    }

    /// Snapshot of current RAM and disk spool usage.
    pub fn spool_stats(&self) -> SpoolStats {
        self.spool.stats()
    }

    /// Number of queued ordered output operations (`StreamData` + `Splice`).
    pub fn pending_queue_len(&self) -> usize {
        self.queue.len()
    }

    /// Reclaim no-longer-referenced object IDs in long-lived command sessions.
    /// Once the caller forgets a released ID, it may be reused by an application.
    pub fn prune_released(&mut self) {
        self.objects
            .retain(|_, meta| !meta.released || meta.pending_splices != 0);
    }

    /// Most recent `(remaining_objects, remaining_bytes)` from a `BatchHint` record.
    pub fn last_batch_hint(&self) -> Option<(u64, u64)> {
        self.last_batch_hint
    }

    /// Returns `Some(obj_id)` if the head of the ordered output queue is currently
    /// waiting on `obj_id` to complete and verify.
    ///
    /// Transports can use this to boost repair priority for the blocking object.
    pub fn blocked_on_object(&self) -> Option<u64> {
        match self.queue.front() {
            Some(OutputOp::Splice { obj_id, .. }) => {
                let ready = self
                    .objects
                    .get(obj_id)
                    .is_some_and(|m| m.finalized.is_some() || m.failure.is_some());
                if ready { None } else { Some(*obj_id) }
            }
            _ => None,
        }
    }

    /// Returns `true` if `drain_ready` can immediately emit bytes or surface a terminal error.
    pub fn has_ready_output(&self) -> bool {
        match self.queue.front() {
            Some(OutputOp::StreamData(_)) => true,
            Some(OutputOp::Splice { obj_id, .. }) => self
                .objects
                .get(obj_id)
                .is_some_and(|m| m.finalized.is_some() || m.failure.is_some() || m.released),
            None => false,
        }
    }

    /// Declare a bulk object that will receive chunks and be spliced into the ordered stream.
    pub fn open_object(
        &mut self,
        obj_id: u64,
        total_len: Option<u64>,
        codec: ObjectCodec,
        deps: Vec<u64>,
    ) -> Result<()> {
        validate_dag_deps(obj_id, &deps)?;
        if let Some(meta) = self.objects.get(&obj_id)
            && meta.opened
        {
            return Err(RichError::ObjectAlreadyExists(obj_id));
        }

        self.spool.open_object(obj_id, total_len, codec)?;
        let meta = self.objects.entry(obj_id).or_default();
        meta.opened = true;
        Ok(())
    }

    /// Append ordered control/stream bytes to the output queue.
    pub fn push_stream_data(&mut self, bytes: Bytes) {
        if !bytes.is_empty() {
            self.queue.push_back(OutputOp::StreamData(bytes));
        }
    }

    /// Append an ordered `SPLICE` directive referencing `obj_id[offset..offset+len)`.
    pub fn push_splice(&mut self, obj_id: u64, offset: u64, len: u64) -> Result<()> {
        offset
            .checked_add(len)
            .ok_or_else(|| RichError::InvalidField("Splice offset + len overflows u64".into()))?;
        let meta = self.objects.entry(obj_id).or_default();
        if meta.released {
            return Err(RichError::ObjectNotFound(obj_id));
        }
        meta.pending_splices += 1;
        self.queue.push_back(OutputOp::Splice {
            obj_id,
            offset,
            len,
        });
        Ok(())
    }

    /// Feed a (possibly out-of-order) bulk data chunk for `obj_id` into the spool.
    pub fn feed_object_chunk(&mut self, obj_id: u64, offset: u64, bytes: Bytes) -> Result<()> {
        if let Some(meta) = self.objects.get(&obj_id)
            && let Some(fail) = &meta.failure
        {
            return Err(fail.to_error(obj_id));
        }
        match self.spool.write_at(obj_id, offset, bytes) {
            Ok(()) => Ok(()),
            Err(err) => {
                if let Some(failure) = ObjectFailure::from_error(&err) {
                    self.objects.entry(obj_id).or_default().failure = Some(failure);
                }
                Err(err)
            }
        }
    }

    /// Finalize `obj_id` and verify completeness, clean frame termination, length, and
    /// BLAKE3 digest.
    ///
    /// On a BLAKE3 mismatch or decompression failure, the object's stored bytes are
    /// purged and the failure is recorded so [`Self::drain_ready`] fails cleanly without
    /// ever emitting corrupt bytes.
    pub fn finish_object(
        &mut self,
        obj_id: u64,
        expected_blake3: Option<[u8; 32]>,
    ) -> Result<ObjectSummary> {
        if let Some(meta) = self.objects.get(&obj_id)
            && let Some(fail) = &meta.failure
        {
            return Err(fail.to_error(obj_id));
        }

        match self.spool.finish_object(obj_id, expected_blake3) {
            Ok(summary) => {
                let meta = self.objects.entry(obj_id).or_default();
                meta.finalized = Some(summary);
                if self.input_closed && meta.pending_splices == 0 && !meta.released {
                    self.spool.remove(obj_id);
                    meta.released = true;
                }
                Ok(summary)
            }
            Err(err) => {
                if let Some(failure) = ObjectFailure::from_error(&err) {
                    self.objects.entry(obj_id).or_default().failure = Some(failure);
                }
                Err(err)
            }
        }
    }

    /// Abort `obj_id`, immediately freeing its RAM/disk storage and causing any
    /// scheduled splice referencing it to return [`RichError::ObjectAborted`].
    pub fn abort_object(&mut self, obj_id: u64, reason: impl Into<String>) {
        self.spool.remove(obj_id);
        let meta = self.objects.entry(obj_id).or_default();
        meta.finalized = None;
        meta.released = true;
        meta.failure = Some(ObjectFailure::Aborted(reason.into()));
    }

    /// Apply a decoded App-to-`oxssh` [`RichRecord`] directly to this splice engine.
    pub fn apply_record(&mut self, record: RichRecord) -> Result<()> {
        match record {
            RichRecord::StreamData { bytes } => {
                self.push_stream_data(bytes);
                Ok(())
            }
            RichRecord::ObjOpen {
                obj_id,
                total_len,
                mode,
                codec,
                deps,
                ..
            } => {
                if mode != ObjectDeliveryMode::Splice {
                    return Err(RichError::ProtocolViolation(format!(
                        "SpliceEngine only accepts ObjectDeliveryMode::Splice (got {mode:?})"
                    )));
                }
                self.open_object(obj_id, total_len, codec, deps)
            }
            RichRecord::ObjData {
                obj_id,
                offset,
                bytes,
            } => self.feed_object_chunk(obj_id, offset, bytes),
            RichRecord::Splice {
                obj_id,
                offset,
                len,
            } => self.push_splice(obj_id, offset, len),
            RichRecord::ObjEnd { obj_id, blake3 } => {
                self.finish_object(obj_id, blake3)?;
                Ok(())
            }
            RichRecord::ObjAbort { obj_id, reason } => {
                self.abort_object(obj_id, reason);
                Ok(())
            }
            RichRecord::BatchHint {
                remaining_objects,
                remaining_bytes,
            } => {
                self.last_batch_hint = Some((remaining_objects, remaining_bytes));
                Ok(())
            }
            other => Err(RichError::ProtocolViolation(format!(
                "unsupported record for SpliceEngine: {}",
                other.kind_name()
            ))),
        }
    }

    /// Signal that no further `push_stream_data` or `push_splice` directives will arrive.
    /// Immediately releases any finalized objects with zero remaining queued splices.
    pub fn finish_input(&mut self) {
        self.input_closed = true;
        let to_release: Vec<u64> = self
            .objects
            .iter()
            .filter(|(_, m)| m.finalized.is_some() && m.pending_splices == 0 && !m.released)
            .map(|(&id, _)| id)
            .collect();
        for id in to_release {
            self.spool.remove(id);
            if let Some(m) = self.objects.get_mut(&id) {
                m.released = true;
            }
        }
    }

    /// Explicitly release a spooled object (for partial-splice callers that do not splice
    /// up to the object's final byte and have not called [`Self::finish_input`]).
    pub fn release_object(&mut self, obj_id: u64) -> bool {
        let removed = self.spool.remove(obj_id);
        if let Some(meta) = self.objects.get_mut(&obj_id) {
            meta.released = true;
        }
        removed
    }

    /// Drain up to `max_bytes` of contiguous ready output in exact declared order.
    ///
    /// Stops immediately at the first `Splice` whose target object has not yet been
    /// finalized and verified. Automatically removes spooled objects from
    /// [`BoundedObjectSpool`] as soon as all their scheduled splices have been drained.
    pub fn drain_ready(&mut self, max_bytes: usize) -> Result<Vec<Bytes>> {
        let mut out = Vec::new();
        let mut budget = max_bytes;

        while let Some(front) = self.queue.front_mut() {
            match front {
                OutputOp::StreamData(bytes) => {
                    if bytes.is_empty() {
                        self.queue.pop_front();
                        continue;
                    }
                    if budget == 0 {
                        break;
                    }
                    if bytes.len() <= budget {
                        budget -= bytes.len();
                        let Some(OutputOp::StreamData(chunk)) = self.queue.pop_front() else {
                            unreachable!();
                        };
                        out.push(chunk);
                    } else {
                        let head = bytes.split_to(budget);
                        out.push(head);
                        break;
                    }
                }
                OutputOp::Splice {
                    obj_id,
                    offset,
                    len,
                } => {
                    let obj_id = *obj_id;
                    let cur_offset = *offset;
                    let cur_len = *len;

                    let (failure, finalized, opened, released) = match self.objects.get(&obj_id) {
                        Some(m) => (m.failure.clone(), m.finalized, m.opened, m.released),
                        None => (None, None, false, false),
                    };

                    if let Some(fail) = failure {
                        return Err(fail.to_error(obj_id));
                    }
                    if released {
                        return Err(RichError::ObjectNotFound(obj_id));
                    }
                    let Some(summary) = finalized else {
                        if self.input_closed && !opened {
                            return Err(RichError::ObjectNotFound(obj_id));
                        }
                        // Preserve strict declared order: stop at first unverified object.
                        break;
                    };

                    let end = cur_offset.checked_add(cur_len).ok_or_else(|| {
                        RichError::InvalidField("Splice offset + len overflows u64".into())
                    })?;
                    if end > summary.total_len {
                        return Err(RichError::RangeOutOfBounds {
                            obj_id,
                            offset: cur_offset,
                            len: cur_len,
                            available: summary.total_len,
                        });
                    }

                    if cur_len == 0 {
                        self.queue.pop_front();
                        self.record_splice_completion(obj_id, summary.total_len);
                        continue;
                    }

                    if budget == 0 {
                        break;
                    }

                    let take = usize::try_from(cur_len)
                        .map(|n| n.min(budget))
                        .unwrap_or(budget);
                    let chunk = self.spool.read_range(obj_id, cur_offset, take as u64)?;
                    out.push(chunk);
                    budget -= take;

                    let new_offset = cur_offset + take as u64;
                    let new_len = cur_len - take as u64;

                    if let Some(meta) = self.objects.get_mut(&obj_id) {
                        meta.drained_ranges.insert(cur_offset, new_offset);
                        meta.max_drained_end = meta.max_drained_end.max(new_offset);
                    }

                    if new_len == 0 {
                        self.queue.pop_front();
                        self.record_splice_completion(obj_id, summary.total_len);
                    } else if let Some(OutputOp::Splice { offset, len, .. }) =
                        self.queue.front_mut()
                    {
                        *offset = new_offset;
                        *len = new_len;
                        break;
                    }
                }
            }
        }

        Ok(out)
    }

    fn record_splice_completion(&mut self, obj_id: u64, total_len: u64) {
        let should_release = if let Some(meta) = self.objects.get_mut(&obj_id) {
            meta.pending_splices = meta.pending_splices.saturating_sub(1);
            meta.pending_splices == 0
                && !meta.released
                && (meta.drained_ranges.covers_full(total_len)
                    || meta.max_drained_end == total_len
                    || self.input_closed)
        } else {
            false
        };

        if should_release {
            self.spool.remove(obj_id);
            if let Some(meta) = self.objects.get_mut(&obj_id) {
                meta.released = true;
            }
        }
    }
}
