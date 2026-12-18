//! Quota-bounded RAM-to-disk object spool with out-of-order writes, BLAKE3
//! integrity verification, and streaming `ZstdFrames` decompression with
//! decompression-bomb protection.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::{Bytes, BytesMut};
use zstd::stream::raw::{DParameter, Decoder as RawZstdDecoder, InBuffer, Operation, OutBuffer};

use crate::error::{Result, RichError};
use crate::protocol::ObjectCodec;

static SPOOL_DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

const STREAM_DECODE_BUF_BYTES: usize = 32 * 1024;
const HASH_READ_CHUNK_BYTES: usize = 64 * 1024;

/// Configuration for [`BoundedObjectSpool`].
#[derive(Debug, Clone)]
pub struct SpoolConfig {
    /// Maximum total bytes held in RAM across all spooled objects before spilling to disk.
    pub ram_budget_bytes: u64,
    /// Hard maximum total bytes permitted on disk inside the private temporary spool directory.
    /// Set to `0` for strict RAM-only operation.
    pub spool_quota_bytes: u64,
    /// Optional parent directory under which the private `0700` spool directory is created.
    /// Defaults to `std::env::temp_dir()`.
    pub spool_parent_dir: Option<PathBuf>,
    /// Hard maximum logical (decompressed) byte length for any single object.
    pub max_object_bytes: u64,
    /// Maximum expansion ratio (`decompressed / compressed`) permitted during `ZstdFrames`
    /// decompression once output reaches `min_ratio_check_bytes`. Set to `0` to disable the
    /// ratio check (retaining `max_object_bytes`).
    pub max_expansion_ratio: u32,
    /// Minimum decompressed byte count before enforcing `max_expansion_ratio` so small
    /// highly compressible files are not false-positived.
    pub min_ratio_check_bytes: u64,
    /// Maximum Zstd `windowLog` accepted by the streaming decoder (`22` = 4 MiB window).
    pub max_zstd_window_log: u32,
}

/// Live accounting snapshot for [`BoundedObjectSpool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SpoolStats {
    pub ram_used_bytes: u64,
    pub disk_used_bytes: u64,
    pub object_count: usize,
    pub spilled_object_count: usize,
}

/// Verified metadata returned when an object is finalized via [`BoundedObjectSpool::finish_object`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectSummary {
    pub obj_id: u64,
    pub total_len: u64,
    pub blake3: [u8; 32],
}

/// Coalescing set of disjoint, non-adjacent half-open byte ranges `[start, end)`.
#[derive(Debug, Clone, Default)]
pub(crate) struct IntervalSet {
    ranges: BTreeMap<u64, u64>,
    total_bytes: u64,
}

/// Non-overlapping in-RAM byte segments keyed by starting offset.
#[derive(Debug, Default)]
struct RamExtents {
    segments: BTreeMap<u64, Bytes>,
    total_bytes: u64,
}

/// On-disk backing file for a single spilled object inside the private spool directory.
struct DiskBacking {
    path: PathBuf,
    file: Option<File>,
    accounted_bytes: u64,
}

enum ObjectStorage {
    Ram(RamExtents),
    Disk(DiskBacking),
}

enum PendingCompressed {
    Ram(RamExtents),
    Disk {
        backing: DiskBacking,
        ranges: IntervalSet,
    },
}

struct ZstdStreamState {
    decoder: RawZstdDecoder<'static>,
    at_frame_boundary: bool,
    compressed_cursor: u64,
    compressed_consumed: u64,
    decompressed_cursor: u64,
    pending_compressed: PendingCompressed,
    hasher: blake3::Hasher,
}

struct SpoolObject {
    obj_id: u64,
    declared_total_len: Option<u64>,
    codec: ObjectCodec,
    logical_ranges: IntervalSet,
    storage: ObjectStorage,
    zstd_state: Option<ZstdStreamState>,
    access_seq: u64,
    finalized: Option<ObjectSummary>,
    failed: bool,
}

/// Manages per-object byte storage in RAM up to `ram_budget_bytes` and spills
/// cleanly to a private `0700` temporary spool directory bounded by `spool_quota_bytes`.
///
/// The temporary spool directory and all spilled object files are automatically deleted
/// when this value is dropped.
pub struct BoundedObjectSpool {
    config: SpoolConfig,
    objects: BTreeMap<u64, SpoolObject>,
    spool_dir: Option<PathBuf>,
    ram_used_bytes: u64,
    disk_used_bytes: u64,
    access_counter: u64,
}

#[cfg(test)]
mod tests;

mod compress_zstd_frames;
pub use compress_zstd_frames::*;
mod disk_backing;
mod interval_set;
mod ram_extents;

impl ObjectStorage {
    fn ram_bytes(&self) -> u64 {
        match self {
            Self::Ram(ram) => ram.total_bytes(),
            Self::Disk(_) => 0,
        }
    }

    fn disk_bytes(&self) -> u64 {
        match self {
            Self::Ram(_) => 0,
            Self::Disk(disk) => disk.accounted_bytes,
        }
    }

    fn is_disk(&self) -> bool {
        matches!(self, Self::Disk(_))
    }

    fn read_range(&self, obj_id: u64, offset: u64, len: usize) -> Result<Bytes> {
        match self {
            Self::Ram(ram) => ram.read_range(obj_id, offset, len),
            Self::Disk(disk) => disk.read_range(offset, len),
        }
    }
}

mod pending_compressed;

impl ZstdStreamState {
    fn new(max_window_log: u32) -> Result<Self> {
        let mut decoder =
            RawZstdDecoder::new().map_err(|err| RichError::DecompressionFailed(err.to_string()))?;
        decoder
            .set_parameter(DParameter::WindowLogMax(max_window_log))
            .map_err(|err| RichError::DecompressionFailed(err.to_string()))?;
        Ok(Self {
            decoder,
            at_frame_boundary: true,
            compressed_cursor: 0,
            compressed_consumed: 0,
            decompressed_cursor: 0,
            pending_compressed: PendingCompressed::default(),
            hasher: blake3::Hasher::new(),
        })
    }
}

impl SpoolObject {
    fn total_ram_bytes(&self) -> u64 {
        let pending = self
            .zstd_state
            .as_ref()
            .map(|z| z.pending_compressed.ram_bytes())
            .unwrap_or(0);
        self.storage.ram_bytes() + pending
    }

    fn total_disk_bytes(&self) -> u64 {
        let pending = self
            .zstd_state
            .as_ref()
            .map(|z| z.pending_compressed.disk_bytes())
            .unwrap_or(0);
        self.storage.disk_bytes() + pending
    }
}

mod bounded_object_spool_decode_contiguous_zstd;
mod bounded_object_spool_ensure_spool_dir;
mod bounded_object_spool_finish_object;
mod bounded_object_spool_new;
mod bounded_object_spool_write_logical_bytes;
