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

mod object_failure;
mod splice_engine_drain_ready;
mod splice_engine_new;
