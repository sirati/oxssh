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

impl Default for SpoolConfig {
    fn default() -> Self {
        Self {
            ram_budget_bytes: 16 * 1024 * 1024,
            spool_quota_bytes: 256 * 1024 * 1024,
            spool_parent_dir: None,
            max_object_bytes: 256 * 1024 * 1024,
            max_expansion_ratio: 1024,
            min_ratio_check_bytes: 128 * 1024,
            max_zstd_window_log: 22,
        }
    }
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

/// Compress `data` into independent concatenated Zstd frames of at most `frame_size`
/// uncompressed bytes each (suitable for [`ObjectCodec::ZstdFrames`]).
pub fn compress_zstd_frames(data: &[u8], frame_size: usize, level: i32) -> Result<Bytes> {
    if frame_size == 0 {
        return Err(RichError::InvalidField(
            "compress_zstd_frames frame_size must be > 0".into(),
        ));
    }
    if data.is_empty() {
        return Ok(Bytes::new());
    }
    let mut out = Vec::new();
    for chunk in data.chunks(frame_size) {
        let mut encoder = zstd::stream::write::Encoder::new(&mut out, level)
            .map_err(|err| RichError::DecompressionFailed(err.to_string()))?;
        encoder
            .set_pledged_src_size(Some(chunk.len() as u64))
            .map_err(|err| RichError::DecompressionFailed(err.to_string()))?;
        encoder.write_all(chunk)?;
        encoder.finish()?;
    }
    Ok(Bytes::from(out))
}

/// Coalescing set of disjoint, non-adjacent half-open byte ranges `[start, end)`.
#[derive(Debug, Clone, Default)]
pub(crate) struct IntervalSet {
    ranges: BTreeMap<u64, u64>,
    total_bytes: u64,
}

impl IntervalSet {
    pub(crate) fn insert(&mut self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }

        let merge_start = match self.ranges.range(..=start).next_back() {
            Some((&s, &e)) if e >= start => s,
            _ => start,
        };

        let mut merged_end = end;
        let mut removed_len = 0u64;
        let mut to_remove = Vec::new();

        for (&s, &e) in self.ranges.range(merge_start..=end) {
            to_remove.push(s);
            removed_len += e - s;
            if e > merged_end {
                merged_end = e;
            }
        }

        for k in to_remove {
            self.ranges.remove(&k);
        }

        self.ranges.insert(merge_start, merged_end);
        let new_span = merged_end - merge_start;
        let added = new_span - removed_len;
        self.total_bytes += added;
        added
    }

    pub(crate) fn contains_range(&self, start: u64, end: u64) -> bool {
        if start == end {
            return true;
        }
        if start > end {
            return false;
        }
        match self.ranges.range(..=start).next_back() {
            Some((&_s, &e)) => e >= end,
            None => false,
        }
    }

    pub(crate) fn covers_full(&self, len: u64) -> bool {
        len == 0 || self.contains_range(0, len)
    }

    pub(crate) fn contiguous_prefix(&self) -> u64 {
        self.ranges.get(&0).copied().unwrap_or(0)
    }

    pub(crate) fn contiguous_from(&self, offset: u64) -> u64 {
        match self.ranges.range(..=offset).next_back() {
            Some((&_s, &e)) if e > offset => e,
            _ => offset,
        }
    }

    pub(crate) fn max_end(&self) -> u64 {
        self.ranges
            .iter()
            .next_back()
            .map(|(&_s, &e)| e)
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Compute how many bytes in `[start, end)` are not yet covered, without mutating.
    pub(crate) fn uncovered_bytes(&self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let mut covered = 0u64;
        let first_start = match self.ranges.range(..=start).next_back() {
            Some((&s, &e)) if e > start => s,
            _ => start,
        };
        for (&s, &e) in self.ranges.range(first_start..end) {
            let ov_start = s.max(start);
            let ov_end = e.min(end);
            if ov_end > ov_start {
                covered += ov_end - ov_start;
            }
        }
        (end - start) - covered
    }
}

/// Non-overlapping in-RAM byte segments keyed by starting offset.
#[derive(Debug, Default)]
struct RamExtents {
    segments: BTreeMap<u64, Bytes>,
    total_bytes: u64,
}

impl RamExtents {
    fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    fn insert(&mut self, offset: u64, data: Bytes) -> u64 {
        if data.is_empty() {
            return 0;
        }
        let new_start = offset;
        let new_len = data.len() as u64;
        let new_end = new_start + new_len;
        let old_total = self.total_bytes;

        // Fast path: completely disjoint from predecessor and successor.
        let pred_ok = match self.segments.range(..=new_start).next_back() {
            Some((&s, seg)) => s + seg.len() as u64 <= new_start,
            None => true,
        };
        let succ_ok = match self.segments.range(new_start..).next() {
            Some((&s, _)) => s >= new_end,
            None => true,
        };

        if pred_ok && succ_ok {
            self.segments.insert(new_start, data);
            self.total_bytes += new_len;
            return new_len;
        }

        // General path: split or trim any overlapping segments so segments remain disjoint.
        if let Some((&s, seg)) = self.segments.range(..new_start).next_back()
            && s + seg.len() as u64 > new_start
        {
            let existing = self.segments.remove(&s).expect("segment exists");
            let existing_len = existing.len() as u64;
            self.total_bytes -= existing_len;

            let left_len = (new_start - s) as usize;
            if left_len > 0 {
                let left = existing.slice(..left_len);
                self.total_bytes += left.len() as u64;
                self.segments.insert(s, left);
            }
            if s + existing_len > new_end {
                let right_off = (new_end - s) as usize;
                let right = existing.slice(right_off..);
                self.total_bytes += right.len() as u64;
                self.segments.insert(new_end, right);
            }
        }

        let overlapped_keys: Vec<u64> = self
            .segments
            .range(new_start..new_end)
            .map(|(&k, _)| k)
            .collect();
        for k in overlapped_keys {
            let existing = self.segments.remove(&k).expect("segment exists");
            let existing_len = existing.len() as u64;
            self.total_bytes -= existing_len;
            if k + existing_len > new_end {
                let right_off = (new_end - k) as usize;
                let right = existing.slice(right_off..);
                self.total_bytes += right.len() as u64;
                self.segments.insert(new_end, right);
            }
        }

        self.total_bytes += new_len;
        self.segments.insert(new_start, data);
        self.total_bytes.saturating_sub(old_total)
    }

    fn read_range(&self, obj_id: u64, offset: u64, len: usize) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let target_end = offset + len as u64;
        let Some((&first_start, first_seg)) = self.segments.range(..=offset).next_back() else {
            return Err(RichError::MissingObjectRange {
                obj_id,
                offset,
                len: len as u64,
            });
        };
        let first_end = first_start + first_seg.len() as u64;
        if first_end >= target_end {
            let rel_start = (offset - first_start) as usize;
            return Ok(first_seg.slice(rel_start..rel_start + len));
        }

        let mut out = BytesMut::with_capacity(len);
        let mut cursor = offset;
        for (&seg_start, seg) in self.segments.range(first_start..) {
            if seg_start > cursor {
                return Err(RichError::MissingObjectRange {
                    obj_id,
                    offset: cursor,
                    len: target_end - cursor,
                });
            }
            let seg_end = seg_start + seg.len() as u64;
            if seg_end <= cursor {
                continue;
            }
            let rel_start = (cursor - seg_start) as usize;
            let take = (seg_end.min(target_end) - cursor) as usize;
            out.extend_from_slice(&seg[rel_start..rel_start + take]);
            cursor += take as u64;
            if cursor == target_end {
                return Ok(out.freeze());
            }
        }

        Err(RichError::MissingObjectRange {
            obj_id,
            offset: cursor,
            len: target_end - cursor,
        })
    }

    /// Discard any buffered bytes strictly before `cursor` (trimming any segment
    /// straddling `cursor`), returning the number of RAM bytes freed.
    fn discard_up_to(&mut self, cursor: u64) -> u64 {
        let mut freed = 0u64;
        let stale_keys: Vec<u64> = self.segments.range(..cursor).map(|(&k, _)| k).collect();
        for k in stale_keys {
            let seg = self.segments.remove(&k).expect("segment exists");
            let seg_len = seg.len() as u64;
            let seg_end = k + seg_len;
            self.total_bytes -= seg_len;
            freed += seg_len;
            if seg_end > cursor {
                let skip = (cursor - k) as usize;
                let tail = seg.slice(skip..);
                let tail_len = tail.len() as u64;
                self.total_bytes += tail_len;
                freed -= tail_len;
                self.segments.insert(cursor, tail);
            }
        }
        freed
    }

    /// Pop the next contiguous chunk starting at `cursor` (discarding any stale
    /// bytes before `cursor`). Returns `(Option<chunk>, total_ram_bytes_freed)`.
    fn take_at(&mut self, cursor: u64) -> (Option<Bytes>, u64) {
        let mut freed = self.discard_up_to(cursor);
        let Some(owned) = self.segments.remove(&cursor) else {
            return (None, freed);
        };
        let seg_len = owned.len() as u64;
        self.total_bytes -= seg_len;
        freed += seg_len;
        (Some(owned), freed)
    }
}

/// On-disk backing file for a single spilled object inside the private spool directory.
struct DiskBacking {
    path: PathBuf,
    file: Option<File>,
    accounted_bytes: u64,
}

impl DiskBacking {
    fn create(path: PathBuf) -> Result<Self> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path)?;
        Ok(Self {
            path,
            file: Some(file),
            accounted_bytes: 0,
        })
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| RichError::InvalidField("spool file closed".into()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            file.write_all_at(data, offset)?;
        }
        #[cfg(not(unix))]
        {
            use std::io::{Seek, SeekFrom};
            let mut f = file;
            f.seek(SeekFrom::Start(offset))?;
            f.write_all(data)?;
        }
        Ok(())
    }

    fn read_range(&self, offset: u64, len: usize) -> Result<Bytes> {
        if len == 0 {
            return Ok(Bytes::new());
        }
        let file = self
            .file
            .as_ref()
            .ok_or_else(|| RichError::InvalidField("spool file closed".into()))?;
        let mut buf = vec![0u8; len];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            file.read_exact_at(&mut buf, offset)?;
        }
        #[cfg(not(unix))]
        {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = file;
            f.seek(SeekFrom::Start(offset))?;
            f.read_exact(&mut buf)?;
        }
        Ok(Bytes::from(buf))
    }
}

impl Drop for DiskBacking {
    fn drop(&mut self) {
        self.file.take();
        let _ = std::fs::remove_file(&self.path);
    }
}

enum ObjectStorage {
    Ram(RamExtents),
    Disk(DiskBacking),
}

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

enum PendingCompressed {
    Ram(RamExtents),
    Disk {
        backing: DiskBacking,
        ranges: IntervalSet,
    },
}

impl Default for PendingCompressed {
    fn default() -> Self {
        Self::Ram(RamExtents::default())
    }
}

impl PendingCompressed {
    fn ram_bytes(&self) -> u64 {
        match self {
            Self::Ram(ram) => ram.total_bytes(),
            Self::Disk { .. } => 0,
        }
    }

    fn disk_bytes(&self) -> u64 {
        match self {
            Self::Ram(_) => 0,
            Self::Disk { backing, .. } => backing.accounted_bytes,
        }
    }

    fn has_unconsumed(&self, cursor: u64) -> bool {
        match self {
            Self::Ram(ram) => ram.total_bytes() > 0,
            Self::Disk { ranges, .. } => ranges.max_end() > cursor,
        }
    }

    fn clear(&mut self) -> (u64, u64) {
        let old_ram = self.ram_bytes();
        let old_disk = self.disk_bytes();
        *self = Self::Ram(RamExtents::default());
        (old_ram, old_disk)
    }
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

impl BoundedObjectSpool {
    /// Construct a new bounded object spool with the given configuration.
    pub fn new(config: SpoolConfig) -> Result<Self> {
        if config.max_object_bytes == 0 {
            return Err(RichError::InvalidField(
                "SpoolConfig.max_object_bytes must be > 0".into(),
            ));
        }
        Ok(Self {
            config,
            objects: BTreeMap::new(),
            spool_dir: None,
            ram_used_bytes: 0,
            disk_used_bytes: 0,
            access_counter: 0,
        })
    }

    /// Active spool configuration.
    pub fn config(&self) -> &SpoolConfig {
        &self.config
    }

    /// Path to the private `0700` temporary spool directory once at least one object
    /// has spilled to disk.
    pub fn spool_dir(&self) -> Option<&Path> {
        self.spool_dir.as_deref()
    }

    /// Current RAM and disk usage snapshot.
    pub fn stats(&self) -> SpoolStats {
        let spilled_object_count = self
            .objects
            .values()
            .filter(|o| o.storage.is_disk())
            .count();
        SpoolStats {
            ram_used_bytes: self.ram_used_bytes,
            disk_used_bytes: self.disk_used_bytes,
            object_count: self.objects.len(),
            spilled_object_count,
        }
    }

    /// Register a new object in the spool.
    pub fn open_object(
        &mut self,
        obj_id: u64,
        total_len: Option<u64>,
        codec: ObjectCodec,
    ) -> Result<()> {
        if self.objects.contains_key(&obj_id) {
            return Err(RichError::ObjectAlreadyExists(obj_id));
        }
        if let Some(len) = total_len
            && len > self.config.max_object_bytes
        {
            return Err(RichError::DecompressionBomb {
                decompressed: len,
                compressed: 0,
                max_bytes: self.config.max_object_bytes,
                max_ratio: self.config.max_expansion_ratio,
            });
        }

        let zstd_state = match codec {
            ObjectCodec::ZstdFrames { frame_size } => {
                if frame_size == 0 || frame_size > crate::protocol::MAX_ZSTD_FRAME_SIZE {
                    return Err(RichError::InvalidField(format!(
                        "invalid ZstdFrames frame_size {frame_size}"
                    )));
                }
                Some(ZstdStreamState::new(self.config.max_zstd_window_log)?)
            }
            ObjectCodec::Raw | ObjectCodec::Precompressed => None,
        };

        self.access_counter += 1;
        let obj = SpoolObject {
            obj_id,
            declared_total_len: total_len,
            codec,
            logical_ranges: IntervalSet::default(),
            storage: ObjectStorage::Ram(RamExtents::default()),
            zstd_state,
            access_seq: self.access_counter,
            finalized: None,
            failed: false,
        };
        self.objects.insert(obj_id, obj);
        Ok(())
    }

    /// Write a chunk of bytes for `obj_id` at byte `offset`.
    ///
    /// For [`ObjectCodec::Raw`] and [`ObjectCodec::Precompressed`], `offset` is the
    /// logical byte offset (arbitrary out-of-order writes supported).
    ///
    /// For [`ObjectCodec::ZstdFrames`], `offset` is the byte offset in the compressed
    /// concatenated-frame stream; contiguous compressed prefixes are streamed through the
    /// Zstd decoder immediately while enforcing `max_object_bytes` and `max_expansion_ratio`.
    pub fn write_at(&mut self, obj_id: u64, offset: u64, bytes: Bytes) -> Result<()> {
        let codec = {
            let obj = self
                .objects
                .get(&obj_id)
                .ok_or(RichError::ObjectNotFound(obj_id))?;
            if obj.failed {
                return Err(RichError::ObjectAborted {
                    obj_id,
                    reason: "object previously failed validation".into(),
                });
            }
            if obj.finalized.is_some() {
                return Err(RichError::ObjectAlreadyFinalized(obj_id));
            }
            obj.codec
        };

        if bytes.is_empty() {
            return Ok(());
        }

        offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| RichError::InvalidField("write_at offset + len overflows u64".into()))?;

        match codec {
            ObjectCodec::Raw | ObjectCodec::Precompressed => {
                self.write_logical_bytes(obj_id, offset, bytes)
            }
            ObjectCodec::ZstdFrames { .. } => self.write_zstd_chunk(obj_id, offset, bytes),
        }
    }

    /// Read a contiguous logical byte range `[offset..offset+len)` from `obj_id`.
    pub fn read_range(&self, obj_id: u64, offset: u64, len: u64) -> Result<Bytes> {
        let obj = self
            .objects
            .get(&obj_id)
            .ok_or(RichError::ObjectNotFound(obj_id))?;
        if obj.failed {
            return Err(RichError::ObjectAborted {
                obj_id,
                reason: "object previously failed validation".into(),
            });
        }
        let end = offset.checked_add(len).ok_or_else(|| {
            RichError::InvalidField("read_range offset + len overflows u64".into())
        })?;
        if let Some(summary) = obj.finalized
            && end > summary.total_len
        {
            return Err(RichError::RangeOutOfBounds {
                obj_id,
                offset,
                len,
                available: summary.total_len,
            });
        }
        if !obj.logical_ranges.contains_range(offset, end) {
            return Err(RichError::MissingObjectRange {
                obj_id,
                offset,
                len,
            });
        }
        let len_usize = usize::try_from(len).map_err(|_| {
            RichError::InvalidField("read_range length exceeds platform usize".into())
        })?;
        obj.storage.read_range(obj_id, offset, len_usize)
    }

    /// Verify completeness, clean frame termination (for `ZstdFrames`), declared length,
    /// and exact BLAKE3 digest for `obj_id`.
    ///
    /// On a BLAKE3 mismatch, all stored bytes for `obj_id` are immediately purged and the
    /// object is marked failed so corrupt bytes can never be read.
    pub fn finish_object(
        &mut self,
        obj_id: u64,
        expected_blake3: Option<[u8; 32]>,
    ) -> Result<ObjectSummary> {
        let is_zstd = {
            let obj = self
                .objects
                .get(&obj_id)
                .ok_or(RichError::ObjectNotFound(obj_id))?;
            if obj.failed {
                return Err(RichError::ObjectAborted {
                    obj_id,
                    reason: "object previously failed validation".into(),
                });
            }
            if let Some(summary) = obj.finalized {
                if let Some(expected) = expected_blake3
                    && expected != summary.blake3
                {
                    return Err(RichError::IntegrityMismatch {
                        obj_id,
                        expected,
                        actual: summary.blake3,
                    });
                }
                return Ok(summary);
            }
            obj.zstd_state.is_some()
        };

        let (final_len, actual_hash) = if is_zstd {
            let obj = self
                .objects
                .get(&obj_id)
                .ok_or(RichError::ObjectNotFound(obj_id))?;
            let z = obj.zstd_state.as_ref().expect("zstd state present");
            if z.pending_compressed.has_unconsumed(z.compressed_cursor) {
                return Err(RichError::MissingObjectRange {
                    obj_id,
                    offset: z.compressed_cursor,
                    len: 1,
                });
            }
            if !z.at_frame_boundary {
                return Err(RichError::DecompressionFailed(format!(
                    "object {obj_id} ended mid-zstd-frame"
                )));
            }
            let len = z.decompressed_cursor;
            if let Some(expected_len) = obj.declared_total_len
                && len != expected_len
            {
                return Err(RichError::LengthMismatch {
                    obj_id,
                    expected: expected_len,
                    actual: len,
                });
            }
            let hash = *z.hasher.finalize().as_bytes();
            (len, hash)
        } else {
            let obj = self
                .objects
                .get(&obj_id)
                .ok_or(RichError::ObjectNotFound(obj_id))?;
            let max_end = obj.logical_ranges.max_end();
            let final_len = match obj.declared_total_len {
                Some(expected_len) => {
                    if max_end > expected_len {
                        return Err(RichError::LengthMismatch {
                            obj_id,
                            expected: expected_len,
                            actual: max_end,
                        });
                    }
                    if !obj.logical_ranges.covers_full(expected_len) {
                        let prefix = obj.logical_ranges.contiguous_prefix();
                        return Err(RichError::MissingObjectRange {
                            obj_id,
                            offset: prefix,
                            len: expected_len - prefix,
                        });
                    }
                    expected_len
                }
                None => {
                    let prefix = obj.logical_ranges.contiguous_prefix();
                    if prefix != max_end {
                        return Err(RichError::MissingObjectRange {
                            obj_id,
                            offset: prefix,
                            len: max_end - prefix,
                        });
                    }
                    max_end
                }
            };

            let mut hasher = blake3::Hasher::new();
            let mut cursor = 0u64;
            while cursor < final_len {
                let take = (final_len - cursor).min(HASH_READ_CHUNK_BYTES as u64) as usize;
                let chunk = obj.storage.read_range(obj_id, cursor, take)?;
                hasher.update(&chunk);
                cursor += take as u64;
            }
            let hash = *hasher.finalize().as_bytes();
            (final_len, hash)
        };

        if let Some(expected) = expected_blake3
            && actual_hash != expected
        {
            self.purge_and_mark_failed(obj_id);
            return Err(RichError::IntegrityMismatch {
                obj_id,
                expected,
                actual: actual_hash,
            });
        }

        let summary = ObjectSummary {
            obj_id,
            total_len: final_len,
            blake3: actual_hash,
        };
        if let Some(obj) = self.objects.get_mut(&obj_id) {
            obj.finalized = Some(summary);
            // Release decoder buffers once finalized.
            if let Some(mut z) = obj.zstd_state.take() {
                let (freed_ram, freed_disk) = z.pending_compressed.clear();
                self.ram_used_bytes = self.ram_used_bytes.saturating_sub(freed_ram);
                self.disk_used_bytes = self.disk_used_bytes.saturating_sub(freed_disk);
            }
        }
        Ok(summary)
    }

    /// Remove `obj_id` from the spool, immediately reclaiming its RAM and disk quota
    /// and unlinking any spilled file.
    pub fn remove(&mut self, obj_id: u64) -> bool {
        let Some(obj) = self.objects.remove(&obj_id) else {
            return false;
        };
        self.ram_used_bytes = self.ram_used_bytes.saturating_sub(obj.total_ram_bytes());
        self.disk_used_bytes = self.disk_used_bytes.saturating_sub(obj.total_disk_bytes());
        drop(obj);
        true
    }

    /// Returns `true` if `obj_id` is currently tracked in the spool.
    pub fn contains(&self, obj_id: u64) -> bool {
        self.objects.contains_key(&obj_id)
    }

    /// Returns `true` if `obj_id` has been finalized and verified.
    pub fn is_finalized(&self, obj_id: u64) -> bool {
        self.objects
            .get(&obj_id)
            .is_some_and(|o| o.finalized.is_some())
    }

    /// Returns `true` if `obj_id` is currently backed by a spilled disk file.
    pub fn is_spilled(&self, obj_id: u64) -> bool {
        self.objects
            .get(&obj_id)
            .is_some_and(|o| o.storage.is_disk())
    }

    /// Returns the verified final summary for `obj_id` once finalized.
    pub fn object_summary(&self, obj_id: u64) -> Option<ObjectSummary> {
        self.objects.get(&obj_id).and_then(|o| o.finalized)
    }

    /// Returns `true` if the logical range `[offset..offset+len)` is fully populated.
    pub fn has_range(&self, obj_id: u64, offset: u64, len: u64) -> bool {
        let Some(end) = offset.checked_add(len) else {
            return false;
        };
        self.objects
            .get(&obj_id)
            .is_some_and(|o| !o.failed && o.logical_ranges.contains_range(offset, end))
    }

    /// Returns the verified length of `obj_id` if finalized, or its contiguous prefix length.
    pub fn object_len(&self, obj_id: u64) -> Option<u64> {
        self.objects.get(&obj_id).map(|o| {
            o.finalized
                .map(|s| s.total_len)
                .unwrap_or_else(|| o.logical_ranges.contiguous_prefix())
        })
    }

    // Sparse compressed staging consumes tree nodes even before logical bytes exist.
    // Return true when the next in-memory write must spill instead.
    fn check_extent_limits(&self) -> Result<bool> {
        let mut ranges = 0usize;
        let mut segments = 0usize;
        for object in self.objects.values() {
            ranges += object.logical_ranges.ranges.len();
            if let ObjectStorage::Ram(ram) = &object.storage {
                segments += ram.segments.len();
            }
            if let Some(z) = &object.zstd_state {
                match &z.pending_compressed {
                    PendingCompressed::Ram(ram) => segments += ram.segments.len(),
                    PendingCompressed::Disk { ranges: staged, .. } => ranges += staged.ranges.len(),
                }
            }
        }
        if ranges >= 131_072 {
            return Err(RichError::ProtocolViolation(
                "too many sparse object extents".into(),
            ));
        }
        Ok(segments >= 65_536)
    }

    fn write_logical_bytes(&mut self, obj_id: u64, offset: u64, bytes: Bytes) -> Result<()> {
        let end = offset + bytes.len() as u64;
        let (declared_total_len, uncovered, is_disk) = {
            let obj = self
                .objects
                .get(&obj_id)
                .ok_or(RichError::ObjectNotFound(obj_id))?;
            (
                obj.declared_total_len,
                obj.logical_ranges.uncovered_bytes(offset, end),
                obj.storage.is_disk(),
            )
        };

        if end > self.config.max_object_bytes {
            return Err(RichError::RangeOutOfBounds {
                obj_id,
                offset,
                len: bytes.len() as u64,
                available: self.config.max_object_bytes,
            });
        }
        if let Some(decl) = declared_total_len
            && end > decl
        {
            return Err(RichError::LengthMismatch {
                obj_id,
                expected: decl,
                actual: end,
            });
        }

        if self.check_extent_limits()? && !is_disk {
            self.spill_object_to_disk(obj_id)?;
        }
        self.access_counter += 1;
        let tick = self.access_counter;

        if !is_disk {
            // Ensure RAM budget can absorb `uncovered` new bytes, spilling LRU objects if needed.
            if self.ram_used_bytes.saturating_add(uncovered) > self.config.ram_budget_bytes {
                self.ensure_ram_headroom(uncovered, Some(obj_id))?;
            }

            // If still over RAM budget (e.g., this single write or object exceeds `ram_budget_bytes`),
            // spill `obj_id` itself to disk before writing directly to its disk backing.
            if self.ram_used_bytes.saturating_add(uncovered) > self.config.ram_budget_bytes {
                self.spill_object_to_disk(obj_id)?;
            }
        }

        let is_disk_now = self
            .objects
            .get(&obj_id)
            .map(|o| o.storage.is_disk())
            .unwrap_or(false);

        if is_disk_now {
            if self.disk_used_bytes.saturating_add(uncovered) > self.config.spool_quota_bytes {
                return Err(RichError::SpoolQuotaExceeded {
                    requested: uncovered,
                    available: self
                        .config
                        .spool_quota_bytes
                        .saturating_sub(self.disk_used_bytes),
                    quota: self.config.spool_quota_bytes,
                });
            }
            let obj = self
                .objects
                .get_mut(&obj_id)
                .ok_or(RichError::ObjectNotFound(obj_id))?;
            obj.access_seq = tick;
            if let ObjectStorage::Disk(disk) = &mut obj.storage {
                disk.write_at(offset, &bytes)?;
                let added = obj.logical_ranges.insert(offset, end);
                disk.accounted_bytes += added;
                self.disk_used_bytes += added;
            }
        } else {
            let obj = self
                .objects
                .get_mut(&obj_id)
                .ok_or(RichError::ObjectNotFound(obj_id))?;
            obj.access_seq = tick;
            if let ObjectStorage::Ram(ram) = &mut obj.storage {
                let added_ram = ram.insert(offset, bytes);
                obj.logical_ranges.insert(offset, end);
                self.ram_used_bytes += added_ram;
            }
        }
        Ok(())
    }

    fn write_zstd_chunk(&mut self, obj_id: u64, offset: u64, bytes: Bytes) -> Result<()> {
        let compressed_cursor = {
            let obj = self
                .objects
                .get(&obj_id)
                .ok_or(RichError::ObjectNotFound(obj_id))?;
            obj.zstd_state
                .as_ref()
                .expect("zstd state present")
                .compressed_cursor
        };

        let chunk_end = offset + bytes.len() as u64;
        if chunk_end <= compressed_cursor {
            // Already consumed duplicate/retransmitted compressed bytes.
            return Ok(());
        }

        // Trim any already-consumed prefix.
        let (eff_offset, eff_bytes) = if offset < compressed_cursor {
            let skip = (compressed_cursor - offset) as usize;
            (compressed_cursor, bytes.slice(skip..))
        } else {
            (offset, bytes)
        };

        if eff_offset == compressed_cursor {
            // Fast path: chunk extends the contiguous compressed prefix directly.
            if let Err(err) = self.decode_contiguous_zstd(obj_id, &eff_bytes) {
                // The decoder may already have consumed bytes before storage failed.
                self.purge_and_mark_failed(obj_id);
                return Err(err);
            }
        } else {
            // Out-of-order compressed chunk: stage in RAM or spill pending compressed data to disk.
            let eff_end = eff_offset + eff_bytes.len() as u64;
            let is_pending_disk = {
                let obj = self
                    .objects
                    .get(&obj_id)
                    .ok_or(RichError::ObjectNotFound(obj_id))?;
                let z = obj.zstd_state.as_ref().expect("zstd state present");
                matches!(z.pending_compressed, PendingCompressed::Disk { .. })
            };

            if self.check_extent_limits()? && !is_pending_disk {
                self.spill_pending_compressed_to_disk(obj_id)?;
            } else if !is_pending_disk {
                let add_est = eff_bytes.len() as u64;
                if self.ram_used_bytes.saturating_add(add_est) > self.config.ram_budget_bytes {
                    self.ensure_ram_headroom(add_est, None)?;
                }
                if self.ram_used_bytes.saturating_add(add_est) > self.config.ram_budget_bytes {
                    self.spill_pending_compressed_to_disk(obj_id)?;
                }
            }

            let is_pending_disk_now = {
                let obj = self
                    .objects
                    .get(&obj_id)
                    .ok_or(RichError::ObjectNotFound(obj_id))?;
                let z = obj.zstd_state.as_ref().expect("zstd state present");
                matches!(z.pending_compressed, PendingCompressed::Disk { .. })
            };

            if is_pending_disk_now {
                let uncovered = {
                    let obj = self
                        .objects
                        .get(&obj_id)
                        .ok_or(RichError::ObjectNotFound(obj_id))?;
                    let z = obj.zstd_state.as_ref().expect("zstd state present");
                    if let PendingCompressed::Disk { ranges, .. } = &z.pending_compressed {
                        ranges.uncovered_bytes(eff_offset, eff_end)
                    } else {
                        0
                    }
                };
                if self.disk_used_bytes.saturating_add(uncovered) > self.config.spool_quota_bytes {
                    return Err(RichError::SpoolQuotaExceeded {
                        requested: uncovered,
                        available: self
                            .config
                            .spool_quota_bytes
                            .saturating_sub(self.disk_used_bytes),
                        quota: self.config.spool_quota_bytes,
                    });
                }
                let obj = self
                    .objects
                    .get_mut(&obj_id)
                    .ok_or(RichError::ObjectNotFound(obj_id))?;
                let z = obj.zstd_state.as_mut().expect("zstd state present");
                if let PendingCompressed::Disk { backing, ranges } = &mut z.pending_compressed {
                    backing.write_at(eff_offset, &eff_bytes)?;
                    let added = ranges.insert(eff_offset, eff_end);
                    backing.accounted_bytes += added;
                    self.disk_used_bytes += added;
                }
            } else {
                let obj = self
                    .objects
                    .get_mut(&obj_id)
                    .ok_or(RichError::ObjectNotFound(obj_id))?;
                let z = obj.zstd_state.as_mut().expect("zstd state present");
                if let PendingCompressed::Ram(ram) = &mut z.pending_compressed {
                    let added = ram.insert(eff_offset, eff_bytes);
                    self.ram_used_bytes += added;
                }
            }
            return Ok(());
        }

        // Drain any newly contiguous staged compressed chunks.
        loop {
            let next_chunk = {
                let obj = self
                    .objects
                    .get_mut(&obj_id)
                    .ok_or(RichError::ObjectNotFound(obj_id))?;
                let z = obj.zstd_state.as_mut().expect("zstd state present");
                match &mut z.pending_compressed {
                    PendingCompressed::Ram(ram) => {
                        let (seg, freed) = ram.take_at(z.compressed_cursor);
                        self.ram_used_bytes = self.ram_used_bytes.saturating_sub(freed);
                        seg
                    }
                    PendingCompressed::Disk { backing, ranges } => {
                        let avail_end = ranges.contiguous_from(z.compressed_cursor);
                        if avail_end > z.compressed_cursor {
                            let take = (avail_end - z.compressed_cursor)
                                .min(HASH_READ_CHUNK_BYTES as u64)
                                as usize;
                            let seg = backing.read_range(z.compressed_cursor, take)?;
                            Some(seg)
                        } else {
                            None
                        }
                    }
                }
            };

            let Some(seg) = next_chunk else {
                // Reclaim spilled pending file as soon as all staged bytes have been consumed.
                if let Some(obj) = self.objects.get_mut(&obj_id)
                    && let Some(z) = obj.zstd_state.as_mut()
                    && matches!(z.pending_compressed, PendingCompressed::Disk { .. })
                    && !z.pending_compressed.has_unconsumed(z.compressed_cursor)
                {
                    let (freed_ram, freed_disk) = z.pending_compressed.clear();
                    self.ram_used_bytes = self.ram_used_bytes.saturating_sub(freed_ram);
                    self.disk_used_bytes = self.disk_used_bytes.saturating_sub(freed_disk);
                }
                break;
            };

            if let Err(err) = self.decode_contiguous_zstd(obj_id, &seg) {
                // The decoder may already have consumed bytes before storage failed.
                self.purge_and_mark_failed(obj_id);
                return Err(err);
            }
        }

        Ok(())
    }

    fn decode_contiguous_zstd(&mut self, obj_id: u64, compressed: &[u8]) -> Result<()> {
        let mut in_pos = 0usize;
        let mut out_buf = [0u8; STREAM_DECODE_BUF_BYTES];

        loop {
            let (
                produced,
                consumed,
                remaining,
                decomp_offset,
                new_total,
                compressed_consumed,
                decl_len,
            ) = {
                let obj = self
                    .objects
                    .get_mut(&obj_id)
                    .ok_or(RichError::ObjectNotFound(obj_id))?;
                let decl_len = obj.declared_total_len;
                let z = obj.zstd_state.as_mut().expect("zstd state present");

                let in_slice = &compressed[in_pos..];
                let mut in_b = InBuffer::around(in_slice);
                let mut out_b = OutBuffer::around(&mut out_buf);
                let remaining = z
                    .decoder
                    .run(&mut in_b, &mut out_b)
                    .map_err(|err| RichError::DecompressionFailed(err.to_string()))?;

                let consumed = in_b.pos();
                let produced = out_b.pos();
                z.compressed_consumed += consumed as u64;
                if consumed > 0 || produced > 0 {
                    z.at_frame_boundary = remaining == 0;
                }
                if remaining == 0 && (consumed > 0 || produced > 0) {
                    z.decoder
                        .reinit()
                        .map_err(|err| RichError::DecompressionFailed(err.to_string()))?;
                }

                let decomp_offset = z.decompressed_cursor;
                let new_total = decomp_offset.checked_add(produced as u64).ok_or(
                    RichError::DecompressionBomb {
                        decompressed: u64::MAX,
                        compressed: z.compressed_consumed,
                        max_bytes: self.config.max_object_bytes,
                        max_ratio: self.config.max_expansion_ratio,
                    },
                )?;

                (
                    produced,
                    consumed,
                    remaining,
                    decomp_offset,
                    new_total,
                    z.compressed_consumed,
                    decl_len,
                )
            };

            in_pos += consumed;

            if produced > 0 {
                // Enforce decompression-bomb limits BEFORE committing output to storage.
                if new_total > self.config.max_object_bytes {
                    return Err(RichError::DecompressionBomb {
                        decompressed: new_total,
                        compressed: compressed_consumed,
                        max_bytes: self.config.max_object_bytes,
                        max_ratio: self.config.max_expansion_ratio,
                    });
                }
                if self.config.max_expansion_ratio > 0
                    && new_total >= self.config.min_ratio_check_bytes
                {
                    let ratio_cap = compressed_consumed
                        .max(1)
                        .saturating_mul(u64::from(self.config.max_expansion_ratio));
                    if new_total > ratio_cap {
                        return Err(RichError::DecompressionBomb {
                            decompressed: new_total,
                            compressed: compressed_consumed,
                            max_bytes: self.config.max_object_bytes,
                            max_ratio: self.config.max_expansion_ratio,
                        });
                    }
                }
                if let Some(expected_len) = decl_len
                    && new_total > expected_len
                {
                    return Err(RichError::LengthMismatch {
                        obj_id,
                        expected: expected_len,
                        actual: new_total,
                    });
                }

                let chunk = Bytes::copy_from_slice(&out_buf[..produced]);
                self.write_logical_bytes(obj_id, decomp_offset, chunk.clone())?;

                if let Some(obj) = self.objects.get_mut(&obj_id)
                    && let Some(z) = obj.zstd_state.as_mut()
                {
                    z.hasher.update(&chunk);
                    z.decompressed_cursor = new_total;
                }
            }

            if in_pos >= compressed.len() && produced < out_buf.len() {
                break;
            }
            if consumed == 0 && produced == 0 {
                if in_pos < compressed.len() && remaining > 0 {
                    return Err(RichError::DecompressionFailed(
                        "zstd decoder made zero progress on remaining input".into(),
                    ));
                }
                break;
            }
        }

        if let Some(obj) = self.objects.get_mut(&obj_id)
            && let Some(z) = obj.zstd_state.as_mut()
        {
            z.compressed_cursor += compressed.len() as u64;
        }
        Ok(())
    }

    fn ensure_ram_headroom(&mut self, needed: u64, prefer_keep: Option<u64>) -> Result<()> {
        while self.ram_used_bytes.saturating_add(needed) > self.config.ram_budget_bytes {
            // Prefer spilling the oldest RAM-resident object other than `prefer_keep`.
            let victim = self
                .objects
                .values()
                .filter(|o| {
                    !o.storage.is_disk()
                        && o.storage.ram_bytes() > 0
                        && Some(o.obj_id) != prefer_keep
                })
                .min_by_key(|o| o.access_seq)
                .map(|o| o.obj_id)
                .or_else(|| {
                    prefer_keep.and_then(|id| {
                        self.objects
                            .get(&id)
                            .filter(|o| !o.storage.is_disk() && o.storage.ram_bytes() > 0)
                            .map(|o| o.obj_id)
                    })
                });

            let Some(victim_id) = victim else {
                break;
            };
            self.spill_object_to_disk(victim_id)?;
        }
        Ok(())
    }

    fn spill_object_to_disk(&mut self, obj_id: u64) -> Result<()> {
        let bytes_to_spill = {
            let obj = self
                .objects
                .get(&obj_id)
                .ok_or(RichError::ObjectNotFound(obj_id))?;
            if obj.storage.is_disk() {
                return Ok(());
            }
            obj.storage.ram_bytes()
        };

        if self.config.spool_quota_bytes == 0
            || self.disk_used_bytes.saturating_add(bytes_to_spill) > self.config.spool_quota_bytes
        {
            return Err(RichError::SpoolQuotaExceeded {
                requested: bytes_to_spill,
                available: self
                    .config
                    .spool_quota_bytes
                    .saturating_sub(self.disk_used_bytes),
                quota: self.config.spool_quota_bytes,
            });
        }

        let dir = self.ensure_spool_dir()?;
        let file_path = dir.join(format!("obj_{obj_id}.spool"));
        let mut disk = DiskBacking::create(file_path)?;

        let obj = self
            .objects
            .get_mut(&obj_id)
            .ok_or(RichError::ObjectNotFound(obj_id))?;
        if let ObjectStorage::Ram(ram) = &obj.storage {
            for (&off, seg) in &ram.segments {
                disk.write_at(off, seg)?;
            }
        }
        disk.accounted_bytes = bytes_to_spill;
        obj.storage = ObjectStorage::Disk(disk);

        self.ram_used_bytes = self.ram_used_bytes.saturating_sub(bytes_to_spill);
        self.disk_used_bytes += bytes_to_spill;
        Ok(())
    }

    fn spill_pending_compressed_to_disk(&mut self, obj_id: u64) -> Result<()> {
        let bytes_to_spill = {
            let obj = self
                .objects
                .get(&obj_id)
                .ok_or(RichError::ObjectNotFound(obj_id))?;
            let z = obj.zstd_state.as_ref().expect("zstd state present");
            if matches!(z.pending_compressed, PendingCompressed::Disk { .. }) {
                return Ok(());
            }
            z.pending_compressed.ram_bytes()
        };

        if self.config.spool_quota_bytes == 0
            || self.disk_used_bytes.saturating_add(bytes_to_spill) > self.config.spool_quota_bytes
        {
            return Err(RichError::SpoolQuotaExceeded {
                requested: bytes_to_spill,
                available: self
                    .config
                    .spool_quota_bytes
                    .saturating_sub(self.disk_used_bytes),
                quota: self.config.spool_quota_bytes,
            });
        }

        let dir = self.ensure_spool_dir()?;
        let file_path = dir.join(format!("obj_{obj_id}.zst.spool"));
        let mut backing = DiskBacking::create(file_path)?;
        let mut ranges = IntervalSet::default();

        let obj = self
            .objects
            .get_mut(&obj_id)
            .ok_or(RichError::ObjectNotFound(obj_id))?;
        let z = obj.zstd_state.as_mut().expect("zstd state present");
        if let PendingCompressed::Ram(ram) = &z.pending_compressed {
            for (&off, seg) in &ram.segments {
                backing.write_at(off, seg)?;
                ranges.insert(off, off + seg.len() as u64);
            }
        }
        backing.accounted_bytes = bytes_to_spill;
        z.pending_compressed = PendingCompressed::Disk { backing, ranges };

        self.ram_used_bytes = self.ram_used_bytes.saturating_sub(bytes_to_spill);
        self.disk_used_bytes += bytes_to_spill;
        Ok(())
    }

    fn ensure_spool_dir(&mut self) -> Result<PathBuf> {
        if let Some(dir) = &self.spool_dir {
            return Ok(dir.clone());
        }

        let parent = self
            .config
            .spool_parent_dir
            .clone()
            .unwrap_or_else(std::env::temp_dir);
        if !parent.exists() {
            std::fs::create_dir_all(&parent)?;
        }

        let pid = std::process::id();
        for attempt in 0..32u32 {
            let seq = SPOOL_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let now_ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let mut hasher = blake3::Hasher::new();
            hasher.update(&pid.to_le_bytes());
            hasher.update(&seq.to_le_bytes());
            hasher.update(&now_ns.to_le_bytes());
            hasher.update(&attempt.to_le_bytes());
            let hash = hasher.finalize();
            let suffix = &hash.to_hex()[..16];
            let candidate = parent.join(format!("oxssh-rich-spool-{pid}-{suffix}"));

            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => {
                    self.spool_dir = Some(candidate.clone());
                    return Ok(candidate);
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(RichError::Io(err)),
            }
        }

        Err(RichError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique private spool directory",
        )))
    }

    fn purge_and_mark_failed(&mut self, obj_id: u64) {
        if let Some(obj) = self.objects.get_mut(&obj_id) {
            let old_ram = obj.total_ram_bytes();
            let old_disk = obj.total_disk_bytes();
            obj.storage = ObjectStorage::Ram(RamExtents::default());
            obj.logical_ranges = IntervalSet::default();
            if let Some(z) = obj.zstd_state.as_mut() {
                z.pending_compressed.clear();
            }
            obj.zstd_state = None;
            obj.finalized = None;
            obj.failed = true;
            self.ram_used_bytes = self.ram_used_bytes.saturating_sub(old_ram);
            self.disk_used_bytes = self.disk_used_bytes.saturating_sub(old_disk);
        }
    }
}

impl Drop for BoundedObjectSpool {
    fn drop(&mut self) {
        // Close and unlink all spilled object files before removing the spool directory.
        self.objects.clear();
        self.ram_used_bytes = 0;
        self.disk_used_bytes = 0;
        if let Some(dir) = self.spool_dir.take() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_zstd_output_cannot_be_committed() {
        let compressed = compress_zstd_frames(b"abcd", 4, 1).unwrap();
        for staged in [false, true] {
            let mut spool = BoundedObjectSpool::new(SpoolConfig {
                ram_budget_bytes: 1,
                spool_quota_bytes: 0,
                ..Default::default()
            })
            .unwrap();
            spool
                .open_object(1, None, ObjectCodec::ZstdFrames { frame_size: 4 })
                .unwrap();
            let split = compressed.len() - usize::from(staged);
            if staged {
                spool
                    .write_at(1, split as u64, compressed.slice(split..))
                    .unwrap();
            }
            assert!(matches!(
                spool.write_at(1, 0, compressed.slice(..split)),
                Err(RichError::SpoolQuotaExceeded { .. })
            ));
            assert!(matches!(
                spool.finish_object(1, None),
                Err(RichError::ObjectAborted { .. })
            ));
            assert_eq!(spool.stats().ram_used_bytes, 0);
        }
    }

    #[test]
    fn pending_zstd_segments_share_the_ram_extent_limit() {
        let mut spool = BoundedObjectSpool::new(SpoolConfig::default()).unwrap();
        spool
            .open_object(1, None, ObjectCodec::ZstdFrames { frame_size: 4 })
            .unwrap();
        for offset in 1..=65_536 {
            spool
                .write_at(1, offset * 2, Bytes::from_static(b"x"))
                .unwrap();
        }
        assert!(spool.check_extent_limits().unwrap());
    }

    #[test]
    fn interval_set_merges_overlaps_and_adjacent_ranges() {
        let mut set = IntervalSet::default();
        assert_eq!(set.insert(10, 20), 10);
        assert_eq!(set.insert(0, 5), 5);
        assert_eq!(set.contiguous_prefix(), 5);
        assert_eq!(set.uncovered_bytes(0, 20), 5);

        // Bridge the gap with overlap on both ends.
        assert_eq!(set.insert(3, 12), 5);
        assert_eq!(set.contiguous_prefix(), 20);
        assert_eq!(set.total_bytes(), 20);
        assert!(set.covers_full(20));

        // Duplicate insert adds zero bytes.
        assert_eq!(set.insert(2, 18), 0);
        assert_eq!(set.total_bytes(), 20);
        assert_eq!(set.uncovered_bytes(0, 25), 5);
    }

    #[test]
    fn ram_extents_handles_overlaps_splits_and_multi_segment_reads() {
        let mut ram = RamExtents::default();
        assert_eq!(ram.insert(0, Bytes::from_static(b"abcdefghij")), 10);
        // Overwrite middle [3..7) with "XXXX".
        assert_eq!(ram.insert(3, Bytes::from_static(b"XXXX")), 0);
        assert_eq!(ram.total_bytes(), 10);
        assert_eq!(
            ram.read_range(1, 0, 10).unwrap(),
            Bytes::from_static(b"abcXXXXhij")
        );
        // Extend across boundary [8..13) with "12345".
        assert_eq!(ram.insert(8, Bytes::from_static(b"12345")), 3);
        assert_eq!(ram.total_bytes(), 13);
        assert_eq!(
            ram.read_range(1, 0, 13).unwrap(),
            Bytes::from_static(b"abcXXXXh12345")
        );
    }

    #[test]
    fn zstd_out_of_order_pending_spills_under_tiny_ram_budget() {
        let mut x = 0x1234_5678_9abc_def1u64;
        let mut raw = Vec::with_capacity(64 * 1024);
        for _ in 0..(64 * 1024) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            raw.push((x >> 56) as u8);
        }
        let compressed = compress_zstd_frames(&raw, 32 * 1024, 3).unwrap();
        assert!(compressed.len() > 20_000);

        // RAM budget is tiny (4 KiB), forcing out-of-order compressed staging AND decompressed
        // logical bytes onto disk cleanly.
        let mut spool = BoundedObjectSpool::new(SpoolConfig {
            ram_budget_bytes: 4 * 1024,
            spool_quota_bytes: 2 * 1024 * 1024,
            max_object_bytes: 2 * 1024 * 1024,
            ..SpoolConfig::default()
        })
        .unwrap();

        spool
            .open_object(
                1,
                Some(raw.len() as u64),
                ObjectCodec::ZstdFrames {
                    frame_size: 32 * 1024,
                },
            )
            .unwrap();

        // Feed tail chunks first (each > 4 KiB RAM budget).
        let mid = compressed.len() / 2;
        spool
            .write_at(1, mid as u64, compressed.slice(mid..))
            .unwrap();
        assert!(spool.stats().ram_used_bytes <= 4 * 1024);
        assert!(spool.stats().disk_used_bytes > 0);

        // Now feed prefix chunk -> drains staged disk compressed data through decoder.
        spool.write_at(1, 0, compressed.slice(..mid)).unwrap();
        let summary = spool
            .finish_object(1, Some(*blake3::hash(&raw).as_bytes()))
            .unwrap();
        assert_eq!(summary.total_len, raw.len() as u64);
        assert_eq!(
            spool.read_range(1, 0, raw.len() as u64).unwrap(),
            Bytes::from(raw)
        );
        assert!(spool.remove(1));
        assert_eq!(spool.stats().ram_used_bytes, 0);
        assert_eq!(spool.stats().disk_used_bytes, 0);
    }

    #[test]
    fn zstd_overlapping_out_of_order_chunks_discard_stale_pending_ram() {
        let raw = b"overlapping compressed chunks test data repeated ".repeat(200);
        let compressed = compress_zstd_frames(&raw, 4096, 3).unwrap();
        assert!(compressed.len() > 40);

        let mut spool = BoundedObjectSpool::new(SpoolConfig::default()).unwrap();
        spool
            .open_object(
                1,
                Some(raw.len() as u64),
                ObjectCodec::ZstdFrames { frame_size: 4096 },
            )
            .unwrap();

        // Stage a small middle slice out of order, then send a wider prefix that completely
        // subsumes it.
        spool.write_at(1, 10, compressed.slice(10..20)).unwrap();
        spool.write_at(1, 0, compressed.slice(0..30)).unwrap();
        spool.write_at(1, 30, compressed.slice(30..)).unwrap();

        let summary = spool
            .finish_object(1, Some(*blake3::hash(&raw).as_bytes()))
            .unwrap();
        assert_eq!(summary.total_len, raw.len() as u64);
        assert_eq!(
            spool.read_range(1, 0, raw.len() as u64).unwrap(),
            Bytes::from(raw)
        );
        assert!(spool.remove(1));
        assert_eq!(spool.stats().ram_used_bytes, 0);
    }
}
