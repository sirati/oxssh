//! Double-sided 2D rectangular block motion-compensation codec (`D4_unified_sota`)
//! and universal local-terminal client decoder.
//!
//! Architecture (empirically selected across 200x60 terminal workloads: **9.12x vs raw**,
//! **3.01x vs plain ANSI diff**, ~0.75 ms/frame on 200x60, zero false ops on adversarial cuts):
//! - **Shared splitmix64 per-cell & per-row hashes** for O(1) unchanged-row skipping.
//! - **Tier 1 (< 20 us):** Whole-row Heckel / Histogram exact vertical scroll fast path.
//! - **Tier 2 (`O(W*H)`):** L2-resident 384 KiB open-addressed epoch-cleared `FlatHashIndex`
//!   (`16,384 x 24 B` slots, `B_max = 8`, stride-2 smart-filtered 4-cell shingles),
//!   inverse-frequency Hough `(dx, dy)` voting (`K = 8`), byte-cost-weighted 1D Kadane +
//!   path-compressed Union-Find spans + recursive negative-valley splitting (carves out
//!   mutating `htop` middle columns and static split dividers cleanly).
//! - **Immutable snapshot copy semantics** (`apply_block_copies`) so overlapping scrolls
//!   and diagonal moves are always order-independent, with wide-glyph boundary repair.
//! - **Universal `ClientScreenDecoder`:** executes `BlockCopyOp`s locally against its
//!   shadow `ScreenSnapshot`, applies `residual_ansi`, and lowers to universal standard ANSI
//!   (`DECSTBM` + `SU`/`SD` + explicit 1-based `\x1b[1;{rows}r` reset, never `REP`/`DECCRA`/`DECSLRM`).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero locks, cross-platform.

use std::fmt;

use alacritty_terminal::vte::ansi::{
    Attr, ClearMode, CursorShape as AnsiCursorShape, CursorStyle, Handler, KeyboardModes,
    KeyboardModesApplyBehavior, LineClearMode, NamedPrivateMode, PrivateMode, Processor,
};
use oxssh_core::{MAX_FRAME_BYTES, WindowSize};
use serde::{Deserialize, Serialize};

use crate::diff::{
    PrimaryDiffOpts, PrimaryMeta, SYNC_OUTPUT_BEGIN, SYNC_OUTPUT_END, active_max_row,
    render_ansi_diff_between_opts, render_full_clear_and_paint, render_primary_mode_only_sync,
    render_primary_scroll_preserving_diff, render_primary_viewport_repaint,
};
use crate::overlay::{
    FloatingOverlay, OverlayHit, OverlayKind, OverlayRect, compose_snapshot_with_overlay,
};
use crate::snapshot::{
    CellStyle, CursorShape, MAX_SCREEN_AXIS, MAX_SCREEN_CELLS, ScreenSnapshot, SnapshotCell,
    TermColor, clamp_window_size, unicode_char_width,
};

/// Wire format version byte for [`MotionDiffFrame::encode`] / [`MotionDiffFrame::decode`].
const MOTION_FRAME_VERSION: u8 = 1;
/// Hard safety cap on number of block copy operations per frame.
const MAX_BLOCK_COPY_OPS: usize = 512;

fn valid_dimensions(cols: u16, rows: u16) -> bool {
    (1..=MAX_SCREEN_AXIS).contains(&cols)
        && (1..=MAX_SCREEN_AXIS).contains(&rows)
        && usize::from(cols) * usize::from(rows) <= MAX_SCREEN_CELLS
}

fn scrollback_limit(cols: usize) -> usize {
    (MAX_SCREEN_CELLS / cols.max(1)).min(16_384)
}

// L2-resident flat open-addressed shingle hash table (`16,384 x 24 B = 384 KiB`).
const TABLE_BITS: usize = 14;
const TABLE_SIZE: usize = 1 << TABLE_BITS;
const TABLE_MASK: usize = TABLE_SIZE - 1;
const SOTA_BUCKET_CAP: usize = 8;

// Epoch-cleared Hough displacement voting table (`2,048` slots).
const VOTE_SIZE: usize = 2048;
const VOTE_MASK: usize = VOTE_SIZE - 1;

/// Maximum top `(dx, dy)` candidate motion vectors evaluated per frame.
const MAX_CANDIDATE_VECTORS: usize = 8;
/// Maximum number of non-overlapping block copies emitted per frame.
const MAX_EMITTED_BLOCKS: usize = 16;

/// Rectangular 2D block copy executed against the previous frame snapshot (12 wire bytes).
///
/// Uses snapshot copy semantics: every [`BlockCopyOp`] in a [`MotionDiffFrame`] reads
/// from the immutable pre-frame snapshot and writes to the destination snapshot, so
/// overlapping source/destination regions (scrolling panes, diagonally shifted windows)
/// are always order-independent and corruption-free.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlockCopyOp {
    pub src_col: u16,
    pub src_row: u16,
    pub dst_col: u16,
    pub dst_row: u16,
    pub width: u16,
    pub height: u16,
}

impl BlockCopyOp {
    /// Returns `true` when both source and destination rectangles fit strictly inside `cols x rows`.
    #[inline]
    #[must_use]
    pub const fn in_bounds(self, cols: u16, rows: u16) -> bool {
        if self.width == 0 || self.height == 0 {
            return false;
        }
        let Some(sr) = self.src_col.checked_add(self.width) else {
            return false;
        };
        let Some(sb) = self.src_row.checked_add(self.height) else {
            return false;
        };
        let Some(dr) = self.dst_col.checked_add(self.width) else {
            return false;
        };
        let Some(db) = self.dst_row.checked_add(self.height) else {
            return false;
        };
        sr <= cols && sb <= rows && dr <= cols && db <= rows
    }
}

/// Wire frame for OxSSH's double-sided 2D motion-compensated terminal codec.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MotionDiffFrame {
    /// When `true`, the receiver resets its shadow buffer to `(cols, rows)` before applying `residual_ansi`.
    pub full_resync: bool,
    pub cols: u16,
    pub rows: u16,
    pub is_alt_screen: bool,
    /// Arbitrary 2D rectangular copies executed locally against the receiver's shadow buffer.
    pub block_copies: Vec<BlockCopyOp>,
    /// Minimal ANSI delta applied after `block_copies` to patch mutated/new cells and modes.
    pub residual_ansi: Vec<u8>,
    /// Verbatim non-grid escape sequences (queries, OSC, DCS/Sixel, APC/Kitty graphics, BEL,
    /// `modifyOtherKeys`, custom private/ANSI modes) emitted straight to the local terminal
    /// immediately after grid/cursor synchronization.
    #[serde(default)]
    pub passthrough_ansi: Vec<u8>,
}

impl MotionDiffFrame {
    /// Encode this frame into OxSSH's compact little-endian binary wire representation.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        encode_motion_frame(self)
    }

    /// Decode a [`MotionDiffFrame`] from bytes produced by [`Self::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, MotionCodecError> {
        decode_motion_frame(bytes)
    }

    /// Exact wire byte length of this frame when encoded via [`Self::encode`].
    #[inline]
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        let op_count = self.block_copies.len().min(MAX_BLOCK_COPY_OPS);
        let passthrough_wire = if self.passthrough_ansi.is_empty() {
            0
        } else {
            4 + self.passthrough_ansi.len()
        };
        11 + op_count * 12 + self.residual_ansi.len() + passthrough_wire
    }
}

/// Decoding errors returned by [`MotionDiffFrame::decode`] / [`decode_motion_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MotionCodecError {
    Truncated,
    UnsupportedVersion(u8),
    InvalidDimensions(u16, u16),
    TooManyBlockOps(usize),
    FrameTooLarge(usize),
    InvalidBlockCopy(BlockCopyOp),
    TrailingBytes(usize),
}

impl fmt::Display for MotionCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated motion diff frame"),
            Self::UnsupportedVersion(v) => write!(f, "unsupported motion frame version {v}"),
            Self::InvalidDimensions(cols, rows) => write!(f, "invalid motion grid: {cols}x{rows}"),
            Self::TooManyBlockOps(n) => write!(f, "too many block copy ops: {n}"),
            Self::FrameTooLarge(n) => write!(f, "motion frame residual exceeds limit: {n} bytes"),
            Self::InvalidBlockCopy(op) => write!(f, "out-of-bounds block copy op: {op:?}"),
            Self::TrailingBytes(n) => write!(f, "unexpected {n} trailing bytes in motion frame"),
        }
    }
}

impl std::error::Error for MotionCodecError {}

/// Encode a [`MotionDiffFrame`] into a compact little-endian binary wire representation.
///
/// Layout:
/// - `[0]` version (`1`) in high nibble (`<< 4`), flags in low nibble (`bit 0`: `full_resync`, `bit 1`: `is_alt_screen`, `bit 2`: `has_passthrough`)
/// - `[1..3]` `cols: u16` LE
/// - `[3..5]` `rows: u16` LE
/// - `[5..7]` `block_copies.len(): u16` LE
/// - `[7..7 + 12*N]` `BlockCopyOp` entries (6 x `u16` LE each)
/// - `[..+4]` `residual_ansi.len(): u32` LE
/// - `[..]` `residual_ansi` bytes
/// - optional (only when `bit 2` is set): `passthrough_ansi.len(): u32` LE + `passthrough_ansi` bytes
#[must_use]
pub fn encode_motion_frame(frame: &MotionDiffFrame) -> Vec<u8> {
    let op_count = frame.block_copies.len().min(MAX_BLOCK_COPY_OPS);
    let has_passthrough = !frame.passthrough_ansi.is_empty();
    let total_len = frame.encoded_len();
    let mut out = Vec::with_capacity(total_len);

    let mut header = MOTION_FRAME_VERSION << 4;
    if frame.full_resync {
        header |= 0x01;
    }
    if frame.is_alt_screen {
        header |= 0x02;
    }
    if has_passthrough {
        header |= 0x04;
    }
    out.push(header);
    out.extend_from_slice(&frame.cols.to_le_bytes());
    out.extend_from_slice(&frame.rows.to_le_bytes());
    out.extend_from_slice(&(op_count as u16).to_le_bytes());

    for op in frame.block_copies.iter().take(op_count) {
        out.extend_from_slice(&op.src_col.to_le_bytes());
        out.extend_from_slice(&op.src_row.to_le_bytes());
        out.extend_from_slice(&op.dst_col.to_le_bytes());
        out.extend_from_slice(&op.dst_row.to_le_bytes());
        out.extend_from_slice(&op.width.to_le_bytes());
        out.extend_from_slice(&op.height.to_le_bytes());
    }

    out.extend_from_slice(&(frame.residual_ansi.len() as u32).to_le_bytes());
    out.extend_from_slice(&frame.residual_ansi);
    if has_passthrough {
        out.extend_from_slice(&(frame.passthrough_ansi.len() as u32).to_le_bytes());
        out.extend_from_slice(&frame.passthrough_ansi);
    }
    out
}

/// Decode a [`MotionDiffFrame`] from bytes produced by [`encode_motion_frame`].
pub fn decode_motion_frame(bytes: &[u8]) -> Result<MotionDiffFrame, MotionCodecError> {
    if bytes.len() < 11 {
        return Err(MotionCodecError::Truncated);
    }

    let header = bytes[0];
    let version = header >> 4;
    if version != MOTION_FRAME_VERSION {
        return Err(MotionCodecError::UnsupportedVersion(version));
    }
    let full_resync = (header & 0x01) != 0;
    let is_alt_screen = (header & 0x02) != 0;
    let has_passthrough = (header & 0x04) != 0;

    let cols = u16::from_le_bytes([bytes[1], bytes[2]]);
    let rows = u16::from_le_bytes([bytes[3], bytes[4]]);
    if !valid_dimensions(cols, rows) {
        return Err(MotionCodecError::InvalidDimensions(cols, rows));
    }
    let op_count = usize::from(u16::from_le_bytes([bytes[5], bytes[6]]));
    if op_count > MAX_BLOCK_COPY_OPS {
        return Err(MotionCodecError::TooManyBlockOps(op_count));
    }

    let ops_end = 7usize
        .checked_add(op_count * 12)
        .ok_or(MotionCodecError::Truncated)?;
    let len_end = ops_end.checked_add(4).ok_or(MotionCodecError::Truncated)?;
    if bytes.len() < len_end {
        return Err(MotionCodecError::Truncated);
    }

    let mut block_copies = Vec::with_capacity(op_count);
    let mut offset = 7;
    for _ in 0..op_count {
        let op = BlockCopyOp {
            src_col: u16::from_le_bytes([bytes[offset], bytes[offset + 1]]),
            src_row: u16::from_le_bytes([bytes[offset + 2], bytes[offset + 3]]),
            dst_col: u16::from_le_bytes([bytes[offset + 4], bytes[offset + 5]]),
            dst_row: u16::from_le_bytes([bytes[offset + 6], bytes[offset + 7]]),
            width: u16::from_le_bytes([bytes[offset + 8], bytes[offset + 9]]),
            height: u16::from_le_bytes([bytes[offset + 10], bytes[offset + 11]]),
        };
        offset += 12;

        if !op.in_bounds(cols, rows) {
            return Err(MotionCodecError::InvalidBlockCopy(op));
        }
        block_copies.push(op);
    }

    let residual_len = u32::from_le_bytes([
        bytes[ops_end],
        bytes[ops_end + 1],
        bytes[ops_end + 2],
        bytes[ops_end + 3],
    ]) as usize;
    if residual_len > MAX_FRAME_BYTES {
        return Err(MotionCodecError::FrameTooLarge(residual_len));
    }

    let residual_end = len_end
        .checked_add(residual_len)
        .ok_or(MotionCodecError::Truncated)?;
    if bytes.len() < residual_end {
        return Err(MotionCodecError::Truncated);
    }
    let residual_ansi = &bytes[len_end..residual_end];

    let (passthrough_ansi, expected_total) = if has_passthrough {
        let pt_len_end = residual_end
            .checked_add(4)
            .ok_or(MotionCodecError::Truncated)?;
        if bytes.len() < pt_len_end {
            return Err(MotionCodecError::Truncated);
        }
        let pt_len = u32::from_le_bytes([
            bytes[residual_end],
            bytes[residual_end + 1],
            bytes[residual_end + 2],
            bytes[residual_end + 3],
        ]) as usize;
        if pt_len > MAX_FRAME_BYTES {
            return Err(MotionCodecError::FrameTooLarge(pt_len));
        }
        let pt_end = pt_len_end
            .checked_add(pt_len)
            .ok_or(MotionCodecError::Truncated)?;
        if bytes.len() < pt_end {
            return Err(MotionCodecError::Truncated);
        }
        (&bytes[pt_len_end..pt_end], pt_end)
    } else {
        (&[][..], residual_end)
    };

    if bytes.len() > expected_total {
        return Err(MotionCodecError::TrailingBytes(bytes.len() - expected_total));
    }

    Ok(MotionDiffFrame {
        full_resync,
        cols,
        rows,
        is_alt_screen,
        block_copies,
        residual_ansi: residual_ansi.to_vec(),
        passthrough_ansi: passthrough_ansi.to_vec(),
    })
}

/// Apply `ops` onto `prev` using immutable snapshot copy semantics.
///
/// Every copy reads from `prev` (before any copy in `ops`) and writes to the output
/// clone, making self-overlapping scrolls and diagonal moves order-independent and safe,
/// while repairing any orphaned wide-glyph half along copied rectangle edges.
#[must_use]
pub fn apply_block_copies(prev: &ScreenSnapshot, ops: &[BlockCopyOp]) -> ScreenSnapshot {
    let mut out = prev.clone();
    if ops.is_empty() {
        return out;
    }
    let cols = usize::from(prev.cols);

    for &op in ops {
        if !op.in_bounds(prev.cols, prev.rows) {
            continue;
        }
        let sc = usize::from(op.src_col);
        let sr = usize::from(op.src_row);
        let dc = usize::from(op.dst_col);
        let dr = usize::from(op.dst_row);
        let w = usize::from(op.width);
        let h = usize::from(op.height);

        for dy in 0..h {
            let src_start = (sr + dy) * cols + sc;
            let dst_start = (dr + dy) * cols + dc;
            out.cells[dst_start..dst_start + w]
                .copy_from_slice(&prev.cells[src_start..src_start + w]);

            // Wide-glyph boundary hygiene: never leave an orphaned wide half adjacent to the copied rect.
            let dst_row_base = (dr + dy) * cols;
            if dc > 0 && out.cells[dst_row_base + dc - 1].wide && !out.cells[dst_start].wide_spacer
            {
                out.cells[dst_row_base + dc - 1] = SnapshotCell::default();
            }
            if out.cells[dst_start].wide_spacer
                && (dc == 0 || !out.cells[dst_row_base + dc - 1].wide)
            {
                out.cells[dst_start] = SnapshotCell::default();
            }
            let right_edge = dc + w - 1;
            if out.cells[dst_row_base + right_edge].wide
                && (right_edge + 1 >= cols || !out.cells[dst_row_base + right_edge + 1].wide_spacer)
            {
                out.cells[dst_row_base + right_edge] = SnapshotCell::default();
            }
            if right_edge + 1 < cols
                && out.cells[dst_row_base + right_edge + 1].wide_spacer
                && !out.cells[dst_row_base + right_edge].wide
            {
                out.cells[dst_row_base + right_edge + 1] = SnapshotCell::default();
            }
        }
    }

    out
}

// ============================================================================
// D4_unified_sota: Reusable Zero-Alloc-Per-Frame L2-Resident Motion Workspace
// ============================================================================

/// Compact 24-byte slot (`16,384 x 24 B = 384 KiB`, L2-resident) with O(1) epoch clearing.
#[derive(Clone, Copy)]
struct FlatBucket {
    epoch: u16,
    len: u8,
    overflowed: u8,
    tag: u32,
    coords: [u16; SOTA_BUCKET_CAP],
}

impl Default for FlatBucket {
    fn default() -> Self {
        Self {
            epoch: 0,
            len: 0,
            overflowed: 0,
            tag: 0,
            coords: [0; SOTA_BUCKET_CAP],
        }
    }
}

struct FlatHashIndex {
    slots: Vec<FlatBucket>,
    epoch: u16,
}

impl FlatHashIndex {
    fn new() -> Self {
        Self {
            slots: vec![FlatBucket::default(); TABLE_SIZE],
            epoch: 1,
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 {
            for s in &mut self.slots {
                s.epoch = 0;
            }
            self.epoch = 1;
        }
    }

    #[inline]
    fn insert_idx(&mut self, key: u64, linear_idx: u16) {
        let mut idx = (key as usize) & TABLE_MASK;
        let tag = (key >> 32) as u32;
        for _ in 0..12 {
            let slot = &mut self.slots[idx];
            if slot.epoch != self.epoch {
                slot.epoch = self.epoch;
                slot.tag = tag;
                slot.len = 1;
                slot.overflowed = 0;
                slot.coords[0] = linear_idx;
                return;
            }
            if slot.tag == tag {
                if slot.overflowed == 0 {
                    let l = usize::from(slot.len);
                    if l < SOTA_BUCKET_CAP {
                        slot.coords[l] = linear_idx;
                        slot.len += 1;
                    } else {
                        slot.overflowed = 1;
                    }
                }
                return;
            }
            idx = (idx + 1) & TABLE_MASK;
        }
    }

    #[inline]
    fn get(&self, key: u64) -> Option<&[u16]> {
        let mut idx = (key as usize) & TABLE_MASK;
        let tag = (key >> 32) as u32;
        for _ in 0..12 {
            let slot = &self.slots[idx];
            if slot.epoch != self.epoch {
                return None;
            }
            if slot.tag == tag {
                if slot.overflowed != 0 {
                    return None;
                }
                return Some(&slot.coords[..usize::from(slot.len)]);
            }
            idx = (idx + 1) & TABLE_MASK;
        }
        None
    }
}

#[derive(Clone, Copy, Default)]
struct VoteSlot {
    epoch: u32,
    dx: i16,
    dy: i16,
    count: u32,
}

struct VoteTable {
    votes: Vec<VoteSlot>,
    vote_epoch: u32,
    vote_keys: Vec<usize>,
}

impl VoteTable {
    fn new() -> Self {
        Self {
            votes: vec![VoteSlot::default(); VOTE_SIZE],
            vote_epoch: 1,
            vote_keys: Vec::with_capacity(256),
        }
    }

    #[inline]
    fn clear(&mut self) {
        self.vote_epoch = self.vote_epoch.wrapping_add(1);
        if self.vote_epoch == 0 {
            for s in &mut self.votes {
                s.epoch = 0;
            }
            self.vote_epoch = 1;
        }
        self.vote_keys.clear();
    }

    #[inline]
    fn add_weighted(&mut self, dx: i16, dy: i16, weight: u32) {
        let packed = ((dx as u16 as u32) << 16) | (dy as u16 as u32);
        let mut idx = (packed.wrapping_mul(0x9e37_79b1) >> 21) as usize & VOTE_MASK;
        for _ in 0..16 {
            let slot = &mut self.votes[idx];
            if slot.epoch != self.vote_epoch {
                slot.epoch = self.vote_epoch;
                slot.dx = dx;
                slot.dy = dy;
                slot.count = weight;
                self.vote_keys.push(idx);
                return;
            }
            if slot.dx == dx && slot.dy == dy {
                slot.count = slot.count.saturating_add(weight);
                return;
            }
            idx = (idx + 1) & VOTE_MASK;
        }
    }
}

/// Reusable zero-lock scratch workspace for [`D4_unified_sota`](detect_block_copies_with_workspace).
///
/// Held inside [`crate::diff::ScreenDiffEngine`] so consecutive frames incur zero hash-table
/// allocations and stay resident in CPU L2 cache (~384 KiB table).
pub struct MotionWorkspace {
    index: FlatHashIndex,
    vote_table: VoteTable,
    prev_hashes: Vec<u64>,
    curr_hashes: Vec<u64>,
    prev_blank: Vec<bool>,
    curr_blank: Vec<bool>,
    prev_row_hashes: Vec<u64>,
    curr_row_hashes: Vec<u64>,
    prev_row_blank: Vec<bool>,
    curr_row_blank: Vec<bool>,
    row_dirty: Vec<usize>,
    old_map: Vec<i32>,
    claimed: Vec<bool>,
    gain_grid: Vec<i16>,
}

impl Default for MotionWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

impl MotionWorkspace {
    /// Allocate a fresh L2-resident workspace.
    #[must_use]
    pub fn new() -> Self {
        Self {
            index: FlatHashIndex::new(),
            vote_table: VoteTable::new(),
            prev_hashes: Vec::new(),
            curr_hashes: Vec::new(),
            prev_blank: Vec::new(),
            curr_blank: Vec::new(),
            prev_row_hashes: Vec::new(),
            curr_row_hashes: Vec::new(),
            prev_row_blank: Vec::new(),
            curr_row_blank: Vec::new(),
            row_dirty: Vec::new(),
            old_map: Vec::new(),
            claimed: Vec::new(),
            gain_grid: Vec::new(),
        }
    }
}

#[inline]
const fn is_low_entropy_repeat_char(ch: char) -> bool {
    matches!(ch, ' ' | '─' | '│' | '═' | '║' | '-' | '=' | '_' | '.')
}

/// 4-cell smart-filtered shingle hash: prunes all-blank shingles and uniform low-entropy
/// chrome runs (whitespace, box borders, dashed rules) while preserving data & Braille runs.
#[inline]
fn shingle4_smart(
    cells: &[SnapshotCell],
    hashes: &[u64],
    blanks: &[bool],
    base: usize,
) -> Option<u64> {
    if blanks[base] && blanks[base + 1] && blanks[base + 2] && blanks[base + 3] {
        return None;
    }
    let h0 = hashes[base];
    let h1 = hashes[base + 1];
    let h2 = hashes[base + 2];
    let h3 = hashes[base + 3];
    if h0 == h1 && h1 == h2 && h2 == h3 && is_low_entropy_repeat_char(cells[base].ch) {
        return None;
    }
    let x = h0 ^ h1.rotate_left(13) ^ h2.rotate_left(29) ^ h3.rotate_left(47);
    Some(x.wrapping_mul(0x9e37_79b9_7f4a_7c15))
}

/// Tier 1 (< 20 us): Whole-row Heckel / Histogram exact vertical scroll detector.
///
/// Computes per-row hashes from precomputed cell hashes, pairs unique non-blank row
/// anchors, grows contiguous hunks forward & backward across repeated/blank rows, and
/// returns full-width [`BlockCopyOp`]s whenever `resolved_dirty >= 45%` of `dirty_total`.
fn tier1_heckel_row_fast_path(
    ws: &mut MotionWorkspace,
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
    dirty_total: usize,
) -> Option<(Vec<BlockCopyOp>, i32)> {
    let cols = usize::from(curr.cols);
    let rows = usize::from(curr.rows);
    if rows < 3 || cols == 0 {
        return None;
    }

    ws.prev_row_hashes.resize(rows, 0);
    ws.curr_row_hashes.resize(rows, 0);
    ws.prev_row_blank.resize(rows, false);
    ws.curr_row_blank.resize(rows, false);

    let mut dirty_rows = 0usize;
    for r in 0..rows {
        let base = r * cols;
        let mut ph = 0xcbf2_9ce4_8422_2325u64;
        let mut ch = 0xcbf2_9ce4_8422_2325u64;
        let mut pb = true;
        let mut cb = true;
        for c in 0..cols {
            let i = base + c;
            if !ws.prev_blank[i] {
                pb = false;
                ph ^= ws.prev_hashes[i];
                ph = ph.rotate_left(13).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
            if !ws.curr_blank[i] {
                cb = false;
                ch ^= ws.curr_hashes[i];
                ch = ch.rotate_left(13).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
        }
        ws.prev_row_hashes[r] = ph;
        ws.curr_row_hashes[r] = ch;
        ws.prev_row_blank[r] = pb;
        ws.curr_row_blank[r] = cb;
        if ws.row_dirty[r] > 0 {
            dirty_rows += 1;
        }
    }

    if dirty_rows < 2 {
        return None;
    }

    ws.old_map.clear();
    ws.old_map.resize(rows, -1);

    // Heckel Pass 1: unique non-blank row anchors.
    for dr in 0..rows {
        if ws.curr_row_blank[dr] || ws.row_dirty[dr] == 0 {
            continue;
        }
        let target_h = ws.curr_row_hashes[dr];
        let mut prev_match: i32 = -1;
        let mut prev_cnt = 0u32;
        for sr in 0..rows {
            if !ws.prev_row_blank[sr] && ws.prev_row_hashes[sr] == target_h {
                prev_cnt += 1;
                prev_match = sr as i32;
                if prev_cnt > 1 {
                    break;
                }
            }
        }
        if prev_cnt == 1 && prev_match as usize != dr {
            let mut curr_cnt = 0u32;
            for cr in 0..rows {
                if !ws.curr_row_blank[cr] && ws.curr_row_hashes[cr] == target_h {
                    curr_cnt += 1;
                    if curr_cnt > 1 {
                        break;
                    }
                }
            }
            if curr_cnt == 1
                && prev.row_cells(prev_match as u16) == curr.row_cells(dr as u16)
            {
                ws.old_map[dr] = prev_match;
            }
        }
    }

    // Heckel Pass 2: grow contiguous hunks forward & backward across repeated/blank rows.
    for dr in 1..rows {
        if ws.old_map[dr] < 0 && ws.old_map[dr - 1] >= 0 {
            let cand_sr = ws.old_map[dr - 1] as usize + 1;
            if cand_sr < rows
                && ws.prev_row_hashes[cand_sr] == ws.curr_row_hashes[dr]
                && prev.row_cells(cand_sr as u16) == curr.row_cells(dr as u16)
            {
                ws.old_map[dr] = cand_sr as i32;
            }
        }
    }
    for dr in (0..rows.saturating_sub(1)).rev() {
        if ws.old_map[dr] < 0 && ws.old_map[dr + 1] > 0 {
            let cand_sr = ws.old_map[dr + 1] as usize - 1;
            if ws.prev_row_hashes[cand_sr] == ws.curr_row_hashes[dr]
                && prev.row_cells(cand_sr as u16) == curr.row_cells(dr as u16)
            {
                ws.old_map[dr] = cand_sr as i32;
            }
        }
    }

    // Extract maximal contiguous shifted bands.
    let mut ops = Vec::new();
    let mut resolved_dirty = 0usize;
    let mut est_savings = 0i32;
    let mut dr = 0usize;
    while dr < rows {
        if ws.old_map[dr] < 0 || ws.old_map[dr] as usize == dr {
            dr += 1;
            continue;
        }
        let delta = dr as i32 - ws.old_map[dr];
        let start_dr = dr;
        let start_sr = ws.old_map[dr] as usize;
        while dr + 1 < rows
            && ws.old_map[dr + 1] >= 0
            && (dr + 1) as i32 - ws.old_map[dr + 1] == delta
        {
            dr += 1;
        }
        let height = dr - start_dr + 1;
        let mut band_dirty = 0usize;
        for rr in start_dr..=dr {
            band_dirty += ws.row_dirty[rr];
        }
        if band_dirty >= 16 {
            ops.push(BlockCopyOp {
                src_col: 0,
                src_row: start_sr as u16,
                dst_col: 0,
                dst_row: start_dr as u16,
                width: cols as u16,
                height: height as u16,
            });
            resolved_dirty += band_dirty;
            est_savings += (band_dirty as i32) * 2 - 12;
        }
        dr += 1;
    }

    if !ops.is_empty() && resolved_dirty * 100 >= dirty_total * 45 {
        Some((ops, est_savings))
    } else {
        None
    }
}

/// Detect exact full-width vertical scroll bands `(top, bottom, delta)` using Tier 1 Heckel
/// row-hash matching (used by pure-ANSI `ScreenDiffEngine::render_diff` fast path!).
pub(crate) fn tier1_heckel_vertical_scroll_bands(
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
    prev_row_hashes: &[u64],
    curr_row_hashes: &[u64],
) -> Vec<(u16, u16, i32)> {
    let cols = usize::from(curr.cols);
    let rows = usize::from(curr.rows);
    if rows < 3 || cols == 0 || prev_row_hashes.len() != rows || curr_row_hashes.len() != rows {
        return Vec::new();
    }

    let mut prev_blank = vec![false; rows];
    let mut curr_blank = vec![false; rows];
    let mut row_dirty = vec![false; rows];
    let mut dirty_rows = 0usize;

    for r in 0..rows {
        let pr = &prev.cells[r * cols..(r + 1) * cols];
        let cr = &curr.cells[r * cols..(r + 1) * cols];
        prev_blank[r] = pr.iter().all(SnapshotCell::is_blank_default);
        curr_blank[r] = cr.iter().all(SnapshotCell::is_blank_default);
        let dirty = prev_row_hashes[r] != curr_row_hashes[r] || pr != cr;
        row_dirty[r] = dirty;
        if dirty {
            dirty_rows += 1;
        }
    }
    if dirty_rows < 2 {
        return Vec::new();
    }

    let mut old_map = vec![-1i32; rows];
    for dr in 0..rows {
        if curr_blank[dr] || !row_dirty[dr] {
            continue;
        }
        let target_h = curr_row_hashes[dr];
        let mut prev_match = -1i32;
        let mut prev_cnt = 0u32;
        for sr in 0..rows {
            if !prev_blank[sr] && prev_row_hashes[sr] == target_h {
                prev_cnt += 1;
                prev_match = sr as i32;
                if prev_cnt > 1 {
                    break;
                }
            }
        }
        if prev_cnt == 1 && prev_match as usize != dr {
            let mut curr_cnt = 0u32;
            for cr in 0..rows {
                if !curr_blank[cr] && curr_row_hashes[cr] == target_h {
                    curr_cnt += 1;
                    if curr_cnt > 1 {
                        break;
                    }
                }
            }
            if curr_cnt == 1 && prev.row_cells(prev_match as u16) == curr.row_cells(dr as u16) {
                old_map[dr] = prev_match;
            }
        }
    }

    for dr in 1..rows {
        if old_map[dr] < 0 && old_map[dr - 1] >= 0 {
            let cand_sr = old_map[dr - 1] as usize + 1;
            if cand_sr < rows
                && prev_row_hashes[cand_sr] == curr_row_hashes[dr]
                && prev.row_cells(cand_sr as u16) == curr.row_cells(dr as u16)
            {
                old_map[dr] = cand_sr as i32;
            }
        }
    }
    for dr in (0..rows.saturating_sub(1)).rev() {
        if old_map[dr] < 0 && old_map[dr + 1] > 0 {
            let cand_sr = old_map[dr + 1] as usize - 1;
            if prev_row_hashes[cand_sr] == curr_row_hashes[dr]
                && prev.row_cells(cand_sr as u16) == curr.row_cells(dr as u16)
            {
                old_map[dr] = cand_sr as i32;
            }
        }
    }

    // Convert maximal shifted runs into non-overlapping `DECSTBM` scroll regions `(top, bottom, delta)`.
    let mut used = vec![false; rows];
    let mut bands = Vec::new();
    let mut dr = 0usize;
    while dr < rows {
        if old_map[dr] < 0 || old_map[dr] as usize == dr {
            dr += 1;
            continue;
        }
        let delta = dr as i32 - old_map[dr];
        let start_dr = dr;
        while dr + 1 < rows
            && old_map[dr + 1] >= 0
            && (dr + 1) as i32 - old_map[dr + 1] == delta
        {
            dr += 1;
        }
        let k = delta.unsigned_abs() as usize;
        let (top, bottom) = if delta < 0 {
            (start_dr, dr + k)
        } else {
            (start_dr.saturating_sub(k), dr)
        };
        if bottom < rows
            && top < bottom
            && k <= (bottom - top).div_ceil(2)
            && !used[top..=bottom].iter().any(|&u| u)
        {
            for slot in &mut used[top..=bottom] {
                *slot = true;
            }
            bands.push((top as u16, bottom as u16, delta));
        }
        dr += 1;
    }

    bands.sort_by_key(|b| b.0);
    bands
}

/// Detect displaced 2D rectangular blocks between `prev` and `next` using `D4_unified_sota`
/// with a caller-owned reusable [`MotionWorkspace`] (zero per-frame hash-table allocations).
///
/// Returns `(ops, total_estimated_byte_savings)`.
pub fn detect_block_copies_with_workspace(
    ws: &mut MotionWorkspace,
    prev: &ScreenSnapshot,
    next: &ScreenSnapshot,
) -> (Vec<BlockCopyOp>, i32) {
    if prev.cols != next.cols || prev.rows != next.rows || prev.alt_screen != next.alt_screen {
        return (Vec::new(), 0);
    }
    let cols = usize::from(next.cols);
    let rows = usize::from(next.rows);
    let n = cols * rows;
    if cols < 4 || rows == 0 {
        return (Vec::new(), 0);
    }

    // Single linear dirty scan.
    ws.row_dirty.clear();
    ws.row_dirty.resize(rows, 0);
    let mut dirty_total = 0usize;
    for r in 0..rows {
        let base = r * cols;
        let mut rd = 0usize;
        for c in 0..cols {
            if prev.cells[base + c] != next.cells[base + c] {
                rd += 1;
            }
        }
        ws.row_dirty[r] = rd;
        dirty_total += rd;
    }
    if dirty_total < 16 {
        return (Vec::new(), 0);
    }

    // Single linear pass: precompute splitmix64 cell hashes + blank flags ONCE (shared by Tier 1 & Tier 2).
    ws.prev_hashes.resize(n, 0);
    ws.curr_hashes.resize(n, 0);
    ws.prev_blank.resize(n, false);
    ws.curr_blank.resize(n, false);
    for i in 0..n {
        let p = &prev.cells[i];
        let c = &next.cells[i];
        let pb = p.is_blank_default();
        let cb = c.is_blank_default();
        ws.prev_blank[i] = pb;
        ws.curr_blank[i] = cb;
        ws.prev_hashes[i] = if pb { 0 } else { p.fast_hash() };
        ws.curr_hashes[i] = if cb { 0 } else { c.fast_hash() };
    }

    // Tier 1 (< 20 us): 1D whole-row Heckel / Histogram exact vertical scroll fast path.
    if let Some((ops, est_sav)) = tier1_heckel_row_fast_path(ws, prev, next, dirty_total) {
        return (ops, est_sav);
    }

    // Guard linear `u16` coordinate packing for ultra-rare giant screens (> 65,535 cells).
    if n > usize::from(u16::MAX) {
        return (Vec::new(), 0);
    }

    // Tier 2: Stride-2 smart-filtered 4-cell shingle indexing into 384 KiB L2-resident FlatHashIndex.
    ws.index.clear();
    for r in 0..rows {
        let base = r * cols;
        let mut c = 0usize;
        while c + 4 <= cols {
            if let Some(h) =
                shingle4_smart(&prev.cells, &ws.prev_hashes, &ws.prev_blank, base + c)
            {
                ws.index.insert_idx(h, (base + c) as u16);
            }
            c += 2;
        }
    }

    // Inverse-frequency-weighted Generalized Hough `(dx, dy)` voting on dirty 4-cell shingles in `next`.
    ws.vote_table.clear();
    for r in 0..rows {
        if ws.row_dirty[r] == 0 {
            continue;
        }
        let base = r * cols;
        let mut c = 0usize;
        while c + 4 <= cols {
            let idx = base + c;
            if ws.prev_hashes[idx] == ws.curr_hashes[idx]
                && ws.prev_hashes[idx + 1] == ws.curr_hashes[idx + 1]
                && ws.prev_hashes[idx + 2] == ws.curr_hashes[idx + 2]
                && ws.prev_hashes[idx + 3] == ws.curr_hashes[idx + 3]
            {
                c += 1;
                continue;
            }
            if let Some(h) = shingle4_smart(&next.cells, &ws.curr_hashes, &ws.curr_blank, idx)
                && let Some(coords) = ws.index.get(h)
            {
                let weight = (16 / coords.len() as u32).max(1);
                for &lin in coords {
                    let sc = (usize::from(lin) % cols) as i16;
                    let sr = (usize::from(lin) / cols) as i16;
                    let dx = c as i16 - sc;
                    let dy = r as i16 - sr;
                    if dx != 0 || dy != 0 {
                        ws.vote_table.add_weighted(dx, dy, weight);
                    }
                }
            }
            c += 1;
        }
    }

    if ws.vote_table.vote_keys.is_empty() {
        return (Vec::new(), 0);
    }

    let mut top_vecs: Vec<((i32, i32), u32)> = ws
        .vote_table
        .vote_keys
        .iter()
        .map(|&k| {
            let s = ws.vote_table.votes[k];
            ((i32::from(s.dx), i32::from(s.dy)), s.count)
        })
        .filter(|&(_, cnt)| cnt >= 12)
        .collect();
    top_vecs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_vecs.truncate(MAX_CANDIDATE_VECTORS);

    ws.claimed.clear();
    ws.claimed.resize(n, false);
    ws.gain_grid.resize(n, 0);

    let mut ops = Vec::new();
    let mut total_est_savings = 0i32;

    for ((dx, dy), _) in top_vecs {
        if ops.len() >= MAX_EMITTED_BLOCKS {
            break;
        }
        let rects = extract_rects_unified(prev, next, dx, dy, &ws.claimed, &mut ws.gain_grid);
        for (op, est_sav) in rects {
            if ops.len() >= MAX_EMITTED_BLOCKS {
                break;
            }
            if mark_rect_if_unclaimed(&mut ws.claimed, cols, op) {
                total_est_savings += est_sav;
                ops.push(op);
            }
        }
    }

    (ops, total_est_savings)
}

/// Detect displaced 2D rectangular blocks between `prev` and `next` using `D4_unified_sota`.
///
/// For hot loops, prefer holding a [`MotionWorkspace`] and calling
/// [`detect_block_copies_with_workspace`] (or [`crate::diff::ScreenDiffEngine::render_motion_frame`]).
#[must_use]
pub fn detect_block_copies(prev: &ScreenSnapshot, next: &ScreenSnapshot) -> Vec<BlockCopyOp> {
    let mut ws = MotionWorkspace::new();
    detect_block_copies_with_workspace(&mut ws, prev, next).0
}

/// Linear `O(W*H)` byte-cost-weighted extractor: 1D Kadane spans, path-compressed Union-Find,
/// outer trimming, and recursive negative-valley splitting (carves out noisy `htop` middle
/// columns and static split dividers cleanly).
fn extract_rects_unified(
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
    dx: i32,
    dy: i32,
    claimed: &[bool],
    gain_grid: &mut [i16],
) -> Vec<(BlockCopyOp, i32)> {
    let cols = usize::from(curr.cols);
    let rows = usize::from(curr.rows);
    let r_start = dy.max(0) as usize;
    let r_end = (rows as i32 + dy.min(0)).max(0) as usize;
    let c_start = dx.max(0) as usize;
    let c_end = (cols as i32 + dx.min(0)).max(0) as usize;
    if r_start >= r_end || c_start >= c_end {
        return Vec::new();
    }

    let n_rows = r_end - r_start;
    let mut spans: Vec<(usize, usize, usize)> = Vec::with_capacity(n_rows * 2);
    let mut row_span_range: Vec<(usize, usize)> = vec![(0, 0); n_rows];

    for dr in r_start..r_end {
        let sr = (dr as i32 - dy) as usize;
        let base = dr * cols;
        let pd = &prev.cells[base..base + cols];
        let nd = &curr.cells[base..base + cols];
        let ps = &prev.cells[sr * cols..(sr + 1) * cols];
        let cl = &claimed[base..base + cols];
        let grow = &mut gain_grid[base..base + cols];

        let span_begin = spans.len();
        let mut run_start = c_start;
        let mut run_score = 0i32;
        let mut best_score = 0i32;
        let mut best_span: Option<(usize, usize)> = None;
        let mut prev_style = None;

        for dc in c_start..c_end {
            let sc = (dc as i32 - dx) as usize;
            let g: i16 = if cl[dc] {
                -4000
            } else {
                let is_dirty = pd[dc] != nd[dc];
                let is_match = ps[sc] == nd[dc];
                let style_diff = prev_style != Some(nd[dc].style);
                match (is_dirty, is_match) {
                    (true, true) => {
                        if nd[dc].is_blank_default() {
                            1
                        } else {
                            nd[dc].approx_emit_bytes(style_diff).max(2) as i16
                        }
                    }
                    (false, true) => 0,
                    // Small tie-break penalty prevents cross-pane bleeding across 1-cell dividers.
                    (true, false) => -1,
                    // Clobbering an already-clean cell forces a residual repaint + CUP jump.
                    (false, false) => -(nd[dc].approx_emit_bytes(style_diff).max(3) + 4) as i16,
                }
            };
            grow[dc] = g;
            prev_style = Some(nd[dc].style);

            let gi = i32::from(g);
            if run_score + gi <= 0 {
                if best_score >= 8
                    && let Some((a, b)) = best_span
                    && b - a + 1 >= 3
                {
                    spans.push((dr, a, b));
                }
                run_score = 0;
                best_score = 0;
                best_span = None;
                run_start = dc + 1;
            } else {
                run_score += gi;
                if run_score > best_score {
                    best_score = run_score;
                    best_span = Some((run_start, dc));
                }
            }
        }
        if best_score >= 8
            && let Some((a, b)) = best_span
            && b - a + 1 >= 3
        {
            spans.push((dr, a, b));
        }
        row_span_range[dr - r_start] = (span_begin, spans.len());
    }

    if spans.is_empty() {
        return Vec::new();
    }

    // O(N) adjacent-row connected components via path-compressed Union-Find.
    let m = spans.len();
    let mut parent: Vec<usize> = (0..m).collect();
    fn find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    fn union(p: &mut [usize], a: usize, b: usize) {
        let ra = find(p, a);
        let rb = find(p, b);
        if ra != rb {
            p[rb] = ra;
        }
    }

    for ri in 1..n_rows {
        let (a0, a1) = row_span_range[ri - 1];
        let (b0, b1) = row_span_range[ri];
        for (i, &(_, ac0, ac1)) in spans.iter().enumerate().take(a1).skip(a0) {
            for (j, &(_, bc0, bc1)) in spans.iter().enumerate().take(b1).skip(b0) {
                if bc0 <= ac1 + 1 && ac0 <= bc1 + 1 {
                    union(&mut parent, i, j);
                }
            }
        }
    }

    let mut bboxes: Vec<(usize, usize, usize, usize, bool)> =
        vec![(usize::MAX, 0, usize::MAX, 0, false); m];
    for (i, &(r, c0, c1)) in spans.iter().enumerate().take(m) {
        let root = find(&mut parent, i);
        let b = &mut bboxes[root];
        b.0 = b.0.min(r);
        b.1 = b.1.max(r);
        b.2 = b.2.min(c0);
        b.3 = b.3.max(c1);
        b.4 = true;
    }

    let mut results = Vec::new();
    for (min_r, max_r, min_c, max_c, active) in bboxes {
        if !active {
            continue;
        }
        split_and_emit_rect(
            prev,
            curr,
            dx,
            dy,
            claimed,
            gain_grid,
            min_c,
            max_c,
            min_r,
            max_r,
            3,
            &mut results,
        );
    }
    results
}

#[allow(clippy::too_many_arguments)]
fn split_and_emit_rect(
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
    dx: i32,
    dy: i32,
    claimed: &[bool],
    gain_grid: &[i16],
    mut min_c: usize,
    mut max_c: usize,
    mut min_r: usize,
    mut max_r: usize,
    depth: u8,
    out: &mut Vec<(BlockCopyOp, i32)>,
) {
    let cols = usize::from(curr.cols);

    let row_sum = |r: usize, c0: usize, c1: usize| -> i32 {
        let base = r * cols;
        let mut s = 0i32;
        for c in c0..=c1 {
            s += i32::from(gain_grid[base + c]);
        }
        s
    };
    let col_sum = |c: usize, r0: usize, r1: usize| -> i32 {
        let mut s = 0i32;
        for r in r0..=r1 {
            s += i32::from(gain_grid[r * cols + c]);
        }
        s
    };

    // Trim non-positive outer rows and columns tightly.
    loop {
        let mut trimmed = false;
        while min_r < max_r && row_sum(min_r, min_c, max_c) <= 0 {
            min_r += 1;
            trimmed = true;
        }
        while max_r > min_r && row_sum(max_r, min_c, max_c) <= 0 {
            max_r -= 1;
            trimmed = true;
        }
        while min_c < max_c && col_sum(min_c, min_r, max_r) <= 0 {
            min_c += 1;
            trimmed = true;
        }
        while max_c > min_c && col_sum(max_c, min_r, max_r) <= 0 {
            max_c -= 1;
            trimmed = true;
        }
        if !trimmed {
            break;
        }
    }

    let width = max_c - min_c + 1;
    let height = max_r - min_r + 1;
    if width < 3 || height == 0 {
        return;
    }

    // Recursively split along interior negative column or row valleys (loss > 24 B)
    // to carve out noisy `htop` middle columns and static pane dividers.
    if depth > 0 {
        let mut best_c_valley: Option<(usize, usize, i32)> = None;
        if width >= 10 {
            let mut run_s = min_c + 3;
            let mut run_neg = 0i32;
            let mut best_neg = 0i32;
            let mut best_span: Option<(usize, usize)> = None;
            for c in (min_c + 3)..=(max_c - 3) {
                let neg = -col_sum(c, min_r, max_r);
                if run_neg + neg <= 0 {
                    run_neg = 0;
                    run_s = c + 1;
                } else {
                    run_neg += neg;
                    if run_neg > best_neg {
                        best_neg = run_neg;
                        best_span = Some((run_s, c));
                    }
                }
            }
            if best_neg > 24
                && let Some((v0, v1)) = best_span
            {
                best_c_valley = Some((v0, v1, best_neg));
            }
        }

        let mut best_r_valley: Option<(usize, usize, i32)> = None;
        if height >= 6 {
            let mut run_s = min_r + 1;
            let mut run_neg = 0i32;
            let mut best_neg = 0i32;
            let mut best_span: Option<(usize, usize)> = None;
            for r in (min_r + 1)..=(max_r - 1) {
                let neg = -row_sum(r, min_c, max_c);
                if run_neg + neg <= 0 {
                    run_neg = 0;
                    run_s = r + 1;
                } else {
                    run_neg += neg;
                    if run_neg > best_neg {
                        best_neg = run_neg;
                        best_span = Some((run_s, r));
                    }
                }
            }
            if best_neg > 24
                && let Some((v0, v1)) = best_span
            {
                best_r_valley = Some((v0, v1, best_neg));
            }
        }

        match (best_c_valley, best_r_valley) {
            (Some((v0, v1, cn)), Some((_, _, rn))) if cn >= rn => {
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    min_c,
                    v0 - 1,
                    min_r,
                    max_r,
                    depth - 1,
                    out,
                );
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    v1 + 1,
                    max_c,
                    min_r,
                    max_r,
                    depth - 1,
                    out,
                );
                return;
            }
            (Some((v0, v1, _)), None) => {
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    min_c,
                    v0 - 1,
                    min_r,
                    max_r,
                    depth - 1,
                    out,
                );
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    v1 + 1,
                    max_c,
                    min_r,
                    max_r,
                    depth - 1,
                    out,
                );
                return;
            }
            (_, Some((v0, v1, _))) => {
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    min_c,
                    max_c,
                    min_r,
                    v0 - 1,
                    depth - 1,
                    out,
                );
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    min_c,
                    max_c,
                    v1 + 1,
                    max_r,
                    depth - 1,
                    out,
                );
                return;
            }
            (None, None) => {}
        }
    }

    // Validate exact byte savings & non-blank match ratio on final tightened rectangle.
    let mut est_byte_savings = 0i32;
    let mut matched_nb = 0usize;
    let mut total_nb = 0usize;
    let mut before_dirty = 0i32;
    let mut after_dirty = 0i32;

    for dr in min_r..=max_r {
        let sr = (dr as i32 - dy) as usize;
        let base = dr * cols;
        for dc in min_c..=max_c {
            if claimed[base + dc] {
                return;
            }
            est_byte_savings += i32::from(gain_grid[base + dc]);
            let sc = (dc as i32 - dx) as usize;
            let p_dst = &prev.cells[base + dc];
            let p_src = &prev.cells[sr * cols + sc];
            let n_dst = &curr.cells[base + dc];
            let src_nb = !p_src.is_blank_default();
            let dst_nb = !n_dst.is_blank_default();
            if src_nb || dst_nb {
                total_nb += 1;
                if p_src == n_dst {
                    matched_nb += 1;
                }
            }
            if p_dst != n_dst {
                before_dirty += 1;
            }
            if p_src != n_dst {
                after_dirty += 1;
            }
        }
    }

    if total_nb == 0
        || (before_dirty - after_dirty) < 12
        || est_byte_savings < 24
        || (matched_nb as f64 / total_nb as f64) < 0.45
    {
        return;
    }

    let op = BlockCopyOp {
        src_col: (min_c as i32 - dx) as u16,
        src_row: (min_r as i32 - dy) as u16,
        dst_col: min_c as u16,
        dst_row: min_r as u16,
        width: width as u16,
        height: height as u16,
    };
    if op.in_bounds(prev.cols, prev.rows) {
        out.push((op, est_byte_savings - 12));
    }
}

fn mark_rect_if_unclaimed(claimed: &mut [bool], cols: usize, op: BlockCopyOp) -> bool {
    let dc = usize::from(op.dst_col);
    let dr = usize::from(op.dst_row);
    let w = usize::from(op.width);
    let h = usize::from(op.height);

    for r in dr..dr + h {
        for c in dc..dc + w {
            if claimed[r * cols + c] {
                return false;
            }
        }
    }
    for r in dr..dr + h {
        for c in dc..dc + w {
            claimed[r * cols + c] = true;
        }
    }
    true
}

// ============================================================================
// Client-side Double-Sided Decoder + Universal Local Terminal Lowering
// ============================================================================

/// Client-side double-sided terminal decoder for [`MotionDiffFrame`] streams.
///
#[derive(Debug, Clone)]
enum OverlayRenderMode {
    /// True in-place compositing over the live screen: background cells outside the
    /// overlay rectangle continue rendering remote updates unchanged!
    InPlace {
        min_row: u16,
        max_row_excl: u16,
        screen_row_offset: u16,
        rect: OverlayRect,
        prev_displayed: ScreenSnapshot,
    },
    /// Lossless `\x1b[?1049h` / `\x1b[?1049l` modal fallback used ONLY for `HelpModal` (`~?`)
    /// on fresh primary screens before enough SSH-owned rows exist to overlay without touching
    /// unseen pre-SSH local terminal lines.
    AltScreenModal {
        rect: OverlayRect,
        displayed: ScreenSnapshot,
        saved_primary_before: ScreenSnapshot,
    },
}

#[derive(Debug, Clone)]
struct ActiveOverlayState {
    overlay: FloatingOverlay,
    mode: OverlayRenderMode,
}

/// Maintains the client's shadow [`ScreenSnapshot`], executes incoming 2D
/// [`BlockCopyOp`]s locally with zero network bytes for the copied region,
/// patches `residual_ansi` onto the shadow snapshot, and emits clean universal
/// standard ANSI (using `DECSTBM`/`SU`/`SD` with explicit `\x1b[1;{rows}r` reset
/// for full-width scrolls and standard cursor/SGR writes for sub-width regions —
/// zero `REP`, `DECCRA`, or unprobed `DECSLRM`) for any real local terminal emulator.
pub struct ClientScreenDecoder {
    shadow: ScreenSnapshot,
    saved_primary: Option<ScreenSnapshot>,
    parser: Processor,
    /// Optional mirror of what is actually displayed on the user's local terminal when
    /// out-of-band local rendering (`LocalReadline`) temporarily diverges from `shadow`.
    /// `self.shadow` always remains bit-exact with the server's last emitted frame so
    /// incoming `BlockCopyOp`s and `residual_ansi` stay 100% consistent.
    local_display: Option<ScreenSnapshot>,
    local_saved_primary: Option<ScreenSnapshot>,
    local_scrolled_out: Vec<Vec<SnapshotCell>>,
    local_cleared_screen: bool,
    local_parser: Processor,
    local_style: CellStyle,
    local_input_needs_wrap: bool,
    local_style_dirty: bool,
    /// When `true`, primary-screen rendering uses scroll-preserving relative ANSI
    /// (zero `\x1b[2J`, zero absolute row `CUP`, zero `DL`/`IL`) so pre-SSH screen
    /// content and negative-line scrollback are preserved 100%.
    primary_relative_mode: bool,
    /// Highest logical line index (in current `shadow` viewport coordinates; may briefly
    /// exceed `rows - 1` if `LocalReadline` scrolled ahead of the server) currently
    /// allocated on the user's local primary screen.
    primary_local_max_line: usize,
    /// Local terminal primary screen state saved when entering alt-screen (`\x1b[?1049h`).
    rendered_saved_primary: Option<ScreenSnapshot>,
    saved_primary_local_max_line: usize,
    saved_primary_relative_mode: bool,
    /// Whether this decoder has already rendered to the local primary screen at least once.
    ever_initialized_primary: bool,
    /// Set on primary-screen `resize()` so the immediately following post-resize `full_resync`
    /// updates `self.shadow` without re-dumping duplicate lines or emitting `\x1b[2J`.
    pending_primary_resize_resync: bool,
    synchronized_output: bool,
    initialized: bool,
    active_overlay: Option<ActiveOverlayState>,
}

impl ClientScreenDecoder {
    /// Create a new decoder initialized to a blank screen of `size`.
    #[must_use]
    pub fn new(size: WindowSize) -> Self {
        let (cols, rows) = clamp_window_size(size);
        Self {
            shadow: ScreenSnapshot::blank(cols, rows),
            saved_primary: None,
            parser: Processor::new(),
            local_display: None,
            local_saved_primary: None,
            local_scrolled_out: Vec::new(),
            local_cleared_screen: false,
            local_parser: Processor::new(),
            local_style: CellStyle::default(),
            local_input_needs_wrap: false,
            local_style_dirty: false,
            primary_relative_mode: true,
            primary_local_max_line: 0,
            rendered_saved_primary: None,
            saved_primary_local_max_line: 0,
            saved_primary_relative_mode: true,
            ever_initialized_primary: false,
            pending_primary_resize_resync: false,
            synchronized_output: true,
            initialized: false,
            active_overlay: None,
        }
    }

    /// Returns `true` once at least one server frame has been decoded into `self.shadow`.
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Builder toggle for wrapping emitted local-terminal updates in Synchronized Output (`?2026h`/`?2026l`).
    #[must_use]
    pub fn with_synchronized_output(mut self, enabled: bool) -> Self {
        self.synchronized_output = enabled;
        self
    }

    /// Enable or disable Synchronized Output wrapping for local terminal output.
    pub fn set_synchronized_output(&mut self, enabled: bool) {
        self.synchronized_output = enabled;
    }

    /// Borrow the client's current decoded shadow [`ScreenSnapshot`].
    #[must_use]
    pub const fn snapshot(&self) -> &ScreenSnapshot {
        &self.shadow
    }

    /// Returns `true` when any floating client overlay (`~?` popup or `~S` stats HUD) is open.
    #[must_use]
    pub const fn has_active_overlay(&self) -> bool {
        self.active_overlay.is_some()
    }

    /// Return the kind of currently active floating overlay, if any.
    #[must_use]
    pub fn active_overlay_kind(&self) -> Option<OverlayKind> {
        self.active_overlay.as_ref().map(|st| st.overlay.kind)
    }

    /// Return the active overlay's 0-based rectangle in **real terminal viewport coordinates**.
    #[must_use]
    pub fn active_overlay_rect_screen(&self) -> Option<OverlayRect> {
        self.active_overlay.as_ref().map(|st| match &st.mode {
            OverlayRenderMode::InPlace {
                rect,
                screen_row_offset,
                ..
            } => rect.offset_rows(*screen_row_offset),
            OverlayRenderMode::AltScreenModal { rect, .. } => *rect,
        })
    }

    /// Returns `true` when the active overlay is displayed on a temporary `\x1b[?1049h` modal.
    #[must_use]
    pub fn overlay_uses_alt_screen_modal(&self) -> bool {
        matches!(
            self.active_overlay,
            Some(ActiveOverlayState {
                mode: OverlayRenderMode::AltScreenModal { .. },
                ..
            })
        )
    }

    /// Returns `true` when a one-shot local CPR (`\x1b[6n`) cursor-row probe is helpful to
    /// calibrate mouse coordinates on a partially filled relative primary screen.
    #[must_use]
    pub fn needs_cpr_for_overlay(&self) -> bool {
        self.initialized
            && !self.shadow.alt_screen
            && self.primary_relative_mode
            && (self.primary_local_max_line + 1 < usize::from(self.shadow.rows))
    }

    /// Hit-test a 0-based `(screen_col, screen_row)` mouse coordinate against the active overlay.
    #[must_use]
    pub fn hit_test_overlay(&self, screen_col: u16, screen_row: u16) -> OverlayHit {
        let Some(rect) = self.active_overlay_rect_screen() else {
            return OverlayHit::Outside;
        };
        rect.hit_test(screen_col, screen_row)
    }

    /// Compute safe vertical band `(min_row, max_row_excl, screen_row_offset)` for in-place
    /// overlay compositing on the current screen.
    fn compute_inplace_band(&self, cpr_cursor_row_0based: Option<u16>) -> (u16, u16, u16) {
        let rows = self.shadow.rows;
        let full_viewport = self.shadow.alt_screen
            || !self.primary_relative_mode
            || (self.primary_local_max_line + 1 >= usize::from(rows));
        if full_viewport {
            return (0, rows, 0);
        }
        let owned_rows = (self.primary_local_max_line + 1).min(usize::from(rows)) as u16;
        if let Some(real_cur_row) = cpr_cursor_row_0based {
            let screen_row_offset = real_cur_row.saturating_sub(self.shadow.cursor.row);
            // Everything from `shadow` row 0 down to the bottom of the terminal is either
            // SSH-owned (`0..owned_rows`) or blank space below the prompt (`owned_rows..safe_rows`).
            let safe_rows = rows.saturating_sub(screen_row_offset).max(owned_rows);
            (0, safe_rows.min(rows), screen_row_offset)
        } else {
            (0, owned_rows.max(1), 0)
        }
    }

    /// Render a pure diff between two same-dimension snapshots on the current screen mode
    /// (zero scroll-off, zero `\x1b[2J`, zero scroll hints across overlay cells).
    fn render_inplace_snapshot_diff(
        &mut self,
        from_snap: &ScreenSnapshot,
        to_snap: &ScreenSnapshot,
        synchronized_output: bool,
        force_unknown_style: bool,
    ) -> Vec<u8> {
        if self.shadow.alt_screen || !self.primary_relative_mode {
            render_ansi_diff_between_opts(
                from_snap,
                to_snap,
                None,
                synchronized_output,
                false,
                true,
                force_unknown_style,
            )
        } else {
            let rows = usize::from(self.shadow.rows);
            let prev_rows: Vec<&[SnapshotCell]> = (0..rows)
                .map(|r| from_snap.row_cells(r as u16).expect("valid row"))
                .collect();
            let after_rows: Vec<&[SnapshotCell]> = (0..rows)
                .map(|r| to_snap.row_cells(r as u16).expect("valid row"))
                .collect();
            let prev_cursor_line = usize::from(from_snap.cursor.row);
            let prev_max = self.primary_local_max_line.max(prev_cursor_line);
            let prev_meta = PrimaryMeta::from_snapshot(from_snap);
            let curr_meta = PrimaryMeta::from_snapshot(to_snap);
            let (bytes, new_max) = render_primary_scroll_preserving_diff(
                &prev_rows,
                prev_cursor_line,
                from_snap.cursor.col,
                prev_max,
                &prev_meta,
                &after_rows,
                usize::from(to_snap.cursor.row),
                to_snap.cursor.col,
                &curr_meta,
                PrimaryDiffOpts {
                    viewport_rows: rows,
                    synchronized_output,
                    enable_horizontal_shift: false,
                    wrap_cursor_hide: true,
                    force_unknown_style,
                    force_reanchor_col: force_unknown_style,
                    emit_all_modes: false,
                    prefix: b"",
                    prefix_resets_cursor: false,
                    prefix_invalidates_style: false,
                },
            );
            self.primary_local_max_line = new_max;
            bytes
        }
    }

    /// Open (or replace) a floating client overlay on top of the live terminal buffer.
    ///
    /// Returns the minimal ANSI bytes to paint the overlay cleanly onto the local terminal.
    pub fn show_overlay(
        &mut self,
        overlay: FloatingOverlay,
        cpr_cursor_row_0based: Option<u16>,
    ) -> Vec<u8> {
        if !self.initialized {
            return Vec::new();
        }
        let mut out = Vec::new();
        if self.active_overlay.is_some() {
            out.extend_from_slice(&self.dismiss_overlay());
        }

        let base_displayed = self
            .local_display
            .clone()
            .unwrap_or_else(|| self.shadow.clone());
        let force_unknown_style = self.local_display.is_some() || self.local_style_dirty;

        let rows = self.shadow.rows;
        let full_viewport = self.shadow.alt_screen
            || !self.primary_relative_mode
            || (self.primary_local_max_line + 1 >= usize::from(rows));
        let (min_row, max_row_excl, screen_row_offset) =
            self.compute_inplace_band(cpr_cursor_row_0based);
        let safe_h = max_row_excl.saturating_sub(min_row);
        let desired_h = overlay.desired_height(rows);

        // For `HelpModal` (`~?`) on a partially filled primary screen where fewer safe rows exist
        // than the modal height (cursor near bottom of a terminal filled with pre-SSH output),
        // use a lossless temporary `\x1b[?1049h` modal so pre-SSH lines above the prompt are
        // never overwritten. Whenever `safe_h >= desired_h`, use full live-background `InPlace`!
        if overlay.kind == OverlayKind::HelpModal && !full_viewport && safe_h < desired_h {
            let mut modal_base = ScreenSnapshot::blank(self.shadow.cols, self.shadow.rows);
            modal_base.alt_screen = true;
            let Some((composed, rect)) =
                compose_snapshot_with_overlay(&modal_base, &overlay, 0, rows)
            else {
                return out;
            };
            out.extend_from_slice(&render_full_clear_and_paint(
                &composed,
                self.synchronized_output,
            ));
            self.active_overlay = Some(ActiveOverlayState {
                overlay,
                mode: OverlayRenderMode::AltScreenModal {
                    rect,
                    displayed: composed,
                    saved_primary_before: self.shadow.clone(),
                },
            });
            return out;
        }

        let Some((composed, rect)) =
            compose_snapshot_with_overlay(&self.shadow, &overlay, min_row, max_row_excl)
        else {
            return out;
        };

        out.extend_from_slice(&self.render_inplace_snapshot_diff(
            &base_displayed,
            &composed,
            self.synchronized_output,
            force_unknown_style,
        ));
        self.clear_local_tracking();
        self.active_overlay = Some(ActiveOverlayState {
            overlay,
            mode: OverlayRenderMode::InPlace {
                min_row,
                max_row_excl,
                screen_row_offset,
                rect,
                prev_displayed: composed,
            },
        });
        out
    }

    /// Update the active overlay's content (e.g. live 500 ms RTT/packet-drop refresh), preserving
    /// its dragged anchor and emitting only changed cells with zero flicker.
    pub fn update_overlay(&mut self, mut next_overlay: FloatingOverlay) -> Vec<u8> {
        let Some(mut state) = self.active_overlay.take() else {
            return Vec::new();
        };
        if next_overlay.anchor.is_none() {
            next_overlay.anchor = state.overlay.anchor;
        }
        match state.mode {
            OverlayRenderMode::InPlace {
                min_row,
                mut max_row_excl,
                screen_row_offset,
                prev_displayed,
                ..
            } => {
                // Allow a compact badge on a fresh primary shell to auto-expand smoothly once
                // enough SSH-owned rows have accumulated!
                let owned_rows =
                    (self.primary_local_max_line + 1).min(usize::from(self.shadow.rows)) as u16;
                if self.shadow.alt_screen || !self.primary_relative_mode {
                    max_row_excl = self.shadow.rows;
                } else {
                    max_row_excl = max_row_excl.max(owned_rows).min(self.shadow.rows);
                }
                let Some((composed, rect)) = compose_snapshot_with_overlay(
                    &self.shadow,
                    &next_overlay,
                    min_row,
                    max_row_excl,
                ) else {
                    let target = self.shadow.clone();
                    let restore = self.render_inplace_snapshot_diff(
                        &prev_displayed,
                        &target,
                        self.synchronized_output,
                        false,
                    );
                    return restore;
                };
                let bytes = self.render_inplace_snapshot_diff(
                    &prev_displayed,
                    &composed,
                    self.synchronized_output,
                    false,
                );
                state.overlay = next_overlay;
                state.mode = OverlayRenderMode::InPlace {
                    min_row,
                    max_row_excl,
                    screen_row_offset,
                    rect,
                    prev_displayed: composed,
                };
                self.active_overlay = Some(state);
                bytes
            }
            OverlayRenderMode::AltScreenModal {
                displayed,
                saved_primary_before,
                ..
            } => {
                let mut modal_base = ScreenSnapshot::blank(self.shadow.cols, self.shadow.rows);
                modal_base.alt_screen = true;
                let Some((composed, rect)) = compose_snapshot_with_overlay(
                    &modal_base,
                    &next_overlay,
                    0,
                    self.shadow.rows,
                ) else {
                    self.active_overlay = Some(ActiveOverlayState {
                        overlay: state.overlay,
                        mode: OverlayRenderMode::AltScreenModal {
                            rect: OverlayRect {
                                col: 0,
                                row: 0,
                                width: 0,
                                height: 0,
                                close_col_start: 0,
                                close_col_end: 0,
                                compact_single_line: false,
                            },
                            displayed,
                            saved_primary_before,
                        },
                    });
                    return Vec::new();
                };
                let bytes = render_ansi_diff_between_opts(
                    &displayed,
                    &composed,
                    None,
                    self.synchronized_output,
                    false,
                    true,
                    false,
                );
                self.active_overlay = Some(ActiveOverlayState {
                    overlay: next_overlay,
                    mode: OverlayRenderMode::AltScreenModal {
                        rect,
                        displayed: composed,
                        saved_primary_before,
                    },
                });
                bytes
            }
        }
    }

    /// Move the active floating overlay to `(screen_col, screen_row)` (0-based viewport top-left)
    /// during mouse dragging, restoring uncovered background cells in one atomic frame.
    pub fn move_overlay_to(&mut self, screen_col: u16, screen_row: u16) -> Vec<u8> {
        let Some(ref mut state) = self.active_overlay else {
            return Vec::new();
        };
        let local_row = match &state.mode {
            OverlayRenderMode::InPlace {
                screen_row_offset, ..
            } => screen_row.saturating_sub(*screen_row_offset),
            OverlayRenderMode::AltScreenModal { .. } => screen_row,
        };
        let mut next = state.overlay.clone();
        next.anchor = Some((screen_col, local_row));
        self.update_overlay(next)
    }

    /// Dismiss the active floating overlay and restore every covered cell, cursor state, and
    /// remote mouse-tracking mode losslessly from `self.shadow`.
    pub fn dismiss_overlay(&mut self) -> Vec<u8> {
        let Some(state) = self.active_overlay.take() else {
            return Vec::new();
        };
        match state.mode {
            OverlayRenderMode::InPlace { prev_displayed, .. } => {
                let target = self.shadow.clone();
                self.render_inplace_snapshot_diff(
                    &prev_displayed,
                    &target,
                    self.synchronized_output,
                    false,
                )
            }
            OverlayRenderMode::AltScreenModal {
                displayed,
                saved_primary_before,
                ..
            } => {
                let mut out = Vec::new();
                if self.synchronized_output {
                    out.extend_from_slice(SYNC_OUTPUT_BEGIN);
                }
                // Restore original mouse modes before leaving temporary alt-screen.
                if displayed.modes.mouse_drag && !self.shadow.modes.mouse_drag {
                    out.extend_from_slice(b"\x1b[?1002l");
                }
                if displayed.modes.sgr_mouse && !self.shadow.modes.sgr_mouse {
                    out.extend_from_slice(b"\x1b[?1006l");
                }
                out.extend_from_slice(b"\x1b[?1049l");

                if self.shadow.alt_screen {
                    // Remote entered alt-screen while modal was open: paint remote alt-screen now.
                    out.extend_from_slice(&render_full_clear_and_paint(&self.shadow, false));
                } else if self.shadow != saved_primary_before {
                    if self.primary_relative_mode
                        && saved_primary_before.cols == self.shadow.cols
                        && saved_primary_before.rows == self.shadow.rows
                    {
                        let rows = usize::from(self.shadow.rows);
                        let prev_rows: Vec<&[SnapshotCell]> = (0..rows)
                            .map(|r| saved_primary_before.row_cells(r as u16).expect("valid row"))
                            .collect();
                        let after_rows: Vec<&[SnapshotCell]> = (0..rows)
                            .map(|r| self.shadow.row_cells(r as u16).expect("valid row"))
                            .collect();
                        let prev_cursor_line = usize::from(saved_primary_before.cursor.row);
                        let prev_max = self.primary_local_max_line.max(prev_cursor_line);
                        let prev_meta = PrimaryMeta::from_snapshot(&saved_primary_before);
                        let curr_meta = PrimaryMeta::from_snapshot(&self.shadow);
                        let (diff, new_max) = render_primary_scroll_preserving_diff(
                            &prev_rows,
                            prev_cursor_line,
                            saved_primary_before.cursor.col,
                            prev_max,
                            &prev_meta,
                            &after_rows,
                            usize::from(self.shadow.cursor.row),
                            self.shadow.cursor.col,
                            &curr_meta,
                            PrimaryDiffOpts {
                                viewport_rows: rows,
                                synchronized_output: false,
                                enable_horizontal_shift: false,
                                wrap_cursor_hide: true,
                                force_unknown_style: true,
                                force_reanchor_col: true,
                                emit_all_modes: true,
                                prefix: b"",
                                prefix_resets_cursor: false,
                                prefix_invalidates_style: false,
                            },
                        );
                        self.primary_local_max_line = new_max;
                        out.extend_from_slice(&diff);
                    } else {
                        out.extend_from_slice(&render_primary_viewport_repaint(
                            &self.shadow,
                            false,
                            false,
                        ));
                    }
                } else if self.shadow.cursor.visible {
                    out.extend_from_slice(b"\x1b[?25h");
                }
                if self.synchronized_output {
                    out.extend_from_slice(SYNC_OUTPUT_END);
                }
                out
            }
        }
    }

    /// Return minimal teardown ANSI to disable overlay-activated mouse tracking / temporary
    /// alt-screen if the session terminates abruptly (e.g. `Enter ~.`).
    #[must_use]
    pub fn emergency_teardown_overlay_ansi(&self) -> Vec<u8> {
        let Some(ref state) = self.active_overlay else {
            return Vec::new();
        };
        let mut out = Vec::new();
        match &state.mode {
            OverlayRenderMode::InPlace { prev_displayed, .. } => {
                if prev_displayed.modes.mouse_drag && !self.shadow.modes.mouse_drag {
                    out.extend_from_slice(b"\x1b[?1002l");
                }
                if prev_displayed.modes.sgr_mouse && !self.shadow.modes.sgr_mouse {
                    out.extend_from_slice(b"\x1b[?1006l");
                }
                out.extend_from_slice(b"\x1b[?25h");
            }
            OverlayRenderMode::AltScreenModal { displayed, .. } => {
                if displayed.modes.mouse_drag {
                    out.extend_from_slice(b"\x1b[?1002l");
                }
                if displayed.modes.sgr_mouse {
                    out.extend_from_slice(b"\x1b[?1006l");
                }
                out.extend_from_slice(b"\x1b[?1049l\x1b[?25h");
            }
        }
        out
    }

    /// Record ANSI bytes written directly to the user's local terminal (e.g. by
    /// `LocalReadline`) without mutating the server-authoritative `self.shadow`.
    ///
    /// The next [`Self::decode`] diffs from this tracked local display state to the
    /// new authoritative `self.shadow`, preventing cursor drift, stale characters,
    /// and lost prompt colors.
    pub fn note_local_output(&mut self, ansi_bytes: &[u8]) {
        if ansi_bytes.is_empty() || !self.initialized {
            return;
        }
        if let Some(ActiveOverlayState {
            mode: OverlayRenderMode::InPlace {
                ref mut prev_displayed,
                ..
            },
            ..
        }) = self.active_overlay
        {
            let mut tmp_saved = self.saved_primary.clone();
            let mut applier = SnapshotAnsiApplier::new(prev_displayed, &mut tmp_saved);
            let mut parser: Processor = Processor::new();
            parser.advance(&mut applier, ansi_bytes);
            applier.finish();
            self.local_style_dirty = true;
            return;
        }
        if self.local_display.is_none() {
            self.local_display = Some(self.shadow.clone());
            self.local_saved_primary = self.saved_primary.clone();
            self.local_scrolled_out.clear();
            self.local_cleared_screen = false;
            self.local_parser = Processor::new();
            self.local_style = CellStyle::default();
            self.local_input_needs_wrap = false;
        }
        let Some(display) = self.local_display.as_mut() else {
            return;
        };
        let mut applier = SnapshotAnsiApplier::with_state(
            display,
            &mut self.local_saved_primary,
            self.local_style,
            self.local_input_needs_wrap,
        );
        self.local_parser.advance(&mut applier, ansi_bytes);
        self.local_style = applier.style;
        self.local_input_needs_wrap = applier.input_needs_wrap;
        if applier.saw_explicit_clear {
            self.local_cleared_screen = true;
            self.local_scrolled_out.clear();
        }
        if !applier.scrolled_out.is_empty() {
            self.local_scrolled_out.extend(applier.scrolled_out);
            let limit = scrollback_limit(usize::from(display.cols));
            let excess = self.local_scrolled_out.len().saturating_sub(limit);
            self.local_scrolled_out.drain(..excess);
        }
        if !display.alt_screen && !self.local_cleared_screen {
            let cur_logical = self.local_scrolled_out.len() + usize::from(display.cursor.row);
            self.primary_local_max_line = self.primary_local_max_line.max(cur_logical);
        }
        self.local_style_dirty = true;
    }

    fn clear_local_tracking(&mut self) {
        self.local_display = None;
        self.local_saved_primary = None;
        self.local_scrolled_out.clear();
        self.local_cleared_screen = false;
        self.local_parser = Processor::new();
        self.local_style = CellStyle::default();
        self.local_input_needs_wrap = false;
        self.local_style_dirty = false;
    }

    /// Resize the client shadow buffer.
    ///
    /// On alt-screen or absolute viewport mode, forces the next frame to repaint cleanly.
    /// On scroll-preserving primary screen, records `pending_primary_resize_resync` so the
    /// local terminal's already-reflowed lines and scrollback are preserved without clearing
    /// or duplicating rows.
    pub fn resize(&mut self, size: WindowSize) {
        let (cols, rows) = clamp_window_size(size);
        if self.shadow.cols != cols || self.shadow.rows != rows {
            let was_primary_relative =
                self.initialized && !self.shadow.alt_screen && self.primary_relative_mode;
            self.shadow = ScreenSnapshot::blank(cols, rows);
            self.saved_primary = None;
            self.rendered_saved_primary = None;
            self.clear_local_tracking();
            self.pending_primary_resize_resync = was_primary_relative;
            self.initialized = false;
        }
    }

    /// Decode a wire-encoded [`MotionDiffFrame`] and return universal ANSI bytes for the local terminal.
    pub fn decode_bytes(&mut self, bytes: &[u8]) -> Result<Vec<u8>, MotionCodecError> {
        let frame = decode_motion_frame(bytes)?;
        Ok(self.decode(&frame))
    }

    /// Apply a [`MotionDiffFrame`] to the local shadow buffer and emit clean universal ANSI
    /// transforming the user's real local terminal into the exact decoded screen.
    /// Invalid or oversized in-memory frames leave the decoder unchanged.
    pub fn decode(&mut self, frame: &MotionDiffFrame) -> Vec<u8> {
        if !valid_dimensions(frame.cols, frame.rows)
            || frame.block_copies.len() > MAX_BLOCK_COPY_OPS
            || frame
                .block_copies
                .iter()
                .any(|op| !op.in_bounds(frame.cols, frame.rows))
            || frame.residual_ansi.len() > MAX_FRAME_BYTES
            || frame.passthrough_ansi.len() > MAX_FRAME_BYTES
        {
            return Vec::new();
        }
        if let Some(overlay_state) = self.active_overlay.take() {
            return self.decode_with_active_overlay(frame, overlay_state);
        }
        self.decode_without_overlay(frame)
    }

    fn decode_with_active_overlay(
        &mut self,
        frame: &MotionDiffFrame,
        overlay_state: ActiveOverlayState,
    ) -> Vec<u8> {
        match overlay_state.mode {
            OverlayRenderMode::AltScreenModal {
                rect,
                displayed,
                saved_primary_before,
            } => {
                // Update authoritative `self.shadow` silently in memory while temporary modal is
                // displayed; changes flush seamlessly the instant the modal is dismissed.
                let dims_changed = self.shadow.cols != frame.cols || self.shadow.rows != frame.rows;
                if frame.full_resync || dims_changed {
                    self.shadow = ScreenSnapshot::blank(frame.cols, frame.rows);
                    self.saved_primary = None;
                }
                if !frame.block_copies.is_empty() && !dims_changed && !frame.full_resync {
                    self.shadow = apply_block_copies(&self.shadow, &frame.block_copies);
                }
                if !frame.residual_ansi.is_empty() {
                    let mut applier =
                        SnapshotAnsiApplier::new(&mut self.shadow, &mut self.saved_primary);
                    self.parser.advance(&mut applier, &frame.residual_ansi);
                    applier.finish();
                }
                self.shadow.alt_screen = frame.is_alt_screen;
                self.initialized = true;
                if dims_changed {
                    let mut modal_base = ScreenSnapshot::blank(frame.cols, frame.rows);
                    modal_base.alt_screen = true;
                    if let Some((composed, next_rect)) = compose_snapshot_with_overlay(
                        &modal_base,
                        &overlay_state.overlay,
                        0,
                        frame.rows,
                    ) {
                        let out = render_full_clear_and_paint(&composed, self.synchronized_output);
                        self.active_overlay = Some(ActiveOverlayState {
                            overlay: overlay_state.overlay,
                            mode: OverlayRenderMode::AltScreenModal {
                                rect: next_rect,
                                displayed: composed,
                                saved_primary_before,
                            },
                        });
                        return out;
                    }
                }
                self.active_overlay = Some(ActiveOverlayState {
                    overlay: overlay_state.overlay,
                    mode: OverlayRenderMode::AltScreenModal {
                        rect,
                        displayed,
                        saved_primary_before,
                    },
                });
                Vec::new()
            }
            OverlayRenderMode::InPlace {
                min_row,
                mut max_row_excl,
                mut screen_row_offset,
                rect: prev_rect,
                prev_displayed,
            } => {
                let dims_changed = self.shadow.cols != frame.cols || self.shadow.rows != frame.rows;
                let before = self.shadow.clone();
                let before_alt = before.alt_screen;
                let mut overlay = overlay_state.overlay;

                // Fast path: same dimensions, same screen (alt or primary), no full resync.
                if !dims_changed && !frame.full_resync && before_alt == frame.is_alt_screen {
                    if !frame.block_copies.is_empty() {
                        self.shadow = apply_block_copies(&self.shadow, &frame.block_copies);
                    }
                    let mut scrolled_out: Vec<Vec<SnapshotCell>> = Vec::new();
                    let mut saw_abs_cup = false;
                    let mut saw_explicit_clear = false;
                    let mut saw_clear_saved = false;
                    if !frame.residual_ansi.is_empty() {
                        let mut applier =
                            SnapshotAnsiApplier::new(&mut self.shadow, &mut self.saved_primary);
                        self.parser.advance(&mut applier, &frame.residual_ansi);
                        applier.finish();
                        scrolled_out = applier.scrolled_out.into();
                        saw_abs_cup = applier.saw_abs_cup;
                        saw_explicit_clear = applier.saw_explicit_clear;
                        saw_clear_saved = applier.saw_clear_saved;
                    }
                    self.shadow.alt_screen = frame.is_alt_screen;
                    self.initialized = true;

                    let force_unknown_style = std::mem::take(&mut self.local_style_dirty);

                    if self.shadow.alt_screen || !self.primary_relative_mode {
                        let Some((next_displayed, next_rect)) = compose_snapshot_with_overlay(
                            &self.shadow,
                            &overlay,
                            0,
                            self.shadow.rows,
                        ) else {
                            let mut out = render_ansi_diff_between_opts(
                                &prev_displayed,
                                &self.shadow,
                                None,
                                self.synchronized_output,
                                false,
                                true,
                                force_unknown_style,
                            );
                            if !frame.passthrough_ansi.is_empty() {
                                out.extend_from_slice(&frame.passthrough_ansi);
                            }
                            return out;
                        };
                        let mut out = render_ansi_diff_between_opts(
                            &prev_displayed,
                            &next_displayed,
                            None,
                            self.synchronized_output,
                            false,
                            true,
                            force_unknown_style,
                        );
                        if !frame.passthrough_ansi.is_empty() {
                            out.extend_from_slice(&frame.passthrough_ansi);
                        }
                        self.active_overlay = Some(ActiveOverlayState {
                            overlay,
                            mode: OverlayRenderMode::InPlace {
                                min_row: 0,
                                max_row_excl: self.shadow.rows,
                                screen_row_offset: 0,
                                rect: next_rect,
                                prev_displayed: next_displayed,
                            },
                        });
                        return out;
                    }

                    // Primary relative mode!
                    if !frame.block_copies.is_empty() || saw_abs_cup {
                        self.primary_relative_mode = false;
                        let Some((next_displayed, next_rect)) = compose_snapshot_with_overlay(
                            &self.shadow,
                            &overlay,
                            0,
                            self.shadow.rows,
                        ) else {
                            let mut out = render_ansi_diff_between_opts(
                                &prev_displayed,
                                &self.shadow,
                                None,
                                self.synchronized_output,
                                false,
                                true,
                                force_unknown_style,
                            );
                            if !frame.passthrough_ansi.is_empty() {
                                out.extend_from_slice(&frame.passthrough_ansi);
                            }
                            return out;
                        };
                        let mut out = render_ansi_diff_between_opts(
                            &prev_displayed,
                            &next_displayed,
                            None,
                            self.synchronized_output,
                            false,
                            true,
                            force_unknown_style,
                        );
                        if !frame.passthrough_ansi.is_empty() {
                            out.extend_from_slice(&frame.passthrough_ansi);
                        }
                        self.active_overlay = Some(ActiveOverlayState {
                            overlay,
                            mode: OverlayRenderMode::InPlace {
                                min_row: 0,
                                max_row_excl: self.shadow.rows,
                                screen_row_offset: 0,
                                rect: next_rect,
                                prev_displayed: next_displayed,
                            },
                        });
                        return out;
                    }

                    if scrolled_out.is_empty() && !saw_explicit_clear && !saw_clear_saved {
                        // Primary update without shadow overflow: track whether newly appended
                        // lines scrolled a partially filled terminal upward (`overflow > 0`), so
                        // we keep the overlay visually pinned at the exact same screen coordinate
                        // while fixing the lines that moved upward into native scrollback!
                        let owned = (self.primary_local_max_line + 1)
                            .max(active_max_row(&self.shadow) + 1)
                            .max(usize::from(self.shadow.cursor.row) + 1)
                            .min(usize::from(self.shadow.rows)) as u16;
                        let overflow = screen_row_offset
                            .saturating_add(owned)
                            .saturating_sub(self.shadow.rows);
                        if overflow > 0 {
                            screen_row_offset = screen_row_offset.saturating_sub(overflow);
                            // Keep overlay pinned visually in place as background rows scroll up!
                            let pinned_col = overlay
                                .anchor
                                .map(|(c, _)| c)
                                .unwrap_or(prev_rect.col);
                            let pinned_row = overlay
                                .anchor
                                .map(|(_, r)| r)
                                .unwrap_or(prev_rect.row)
                                .saturating_add(overflow);
                            overlay.anchor = Some((pinned_col, pinned_row));
                        }
                        max_row_excl = max_row_excl.max(owned).min(self.shadow.rows);
                        if owned >= self.shadow.rows {
                            screen_row_offset = 0;
                            max_row_excl = self.shadow.rows;
                        }
                        let Some((next_displayed, next_rect)) = compose_snapshot_with_overlay(
                            &self.shadow,
                            &overlay,
                            min_row,
                            max_row_excl,
                        ) else {
                            let target = self.shadow.clone();
                            let mut out = self.render_inplace_snapshot_diff(
                                &prev_displayed,
                                &target,
                                self.synchronized_output,
                                force_unknown_style,
                            );
                            if !frame.passthrough_ansi.is_empty() {
                                out.extend_from_slice(&frame.passthrough_ansi);
                            }
                            return out;
                        };
                        let mut out = self.render_inplace_snapshot_diff(
                            &prev_displayed,
                            &next_displayed,
                            self.synchronized_output,
                            force_unknown_style,
                        );
                        if !frame.passthrough_ansi.is_empty() {
                            out.extend_from_slice(&frame.passthrough_ansi);
                        }
                        self.active_overlay = Some(ActiveOverlayState {
                            overlay,
                            mode: OverlayRenderMode::InPlace {
                                min_row,
                                max_row_excl,
                                screen_row_offset,
                                rect: next_rect,
                                prev_displayed: next_displayed,
                            },
                        });
                        return out;
                    }

                    // Primary scroll-off or explicit clear occurred while overlay is open!
                    // Execute atomically inside ONE `?2026h ... ?2026l` frame so ZERO overlay
                    // border characters can ever scroll into local scrollback history:
                    //   1. Restore overlay area (`prev_displayed -> before`)
                    //   2. Scroll/update primary screen (`before -> self.shadow` with `scrolled_out`)
                    //   3. Re-composite overlay on top (`self.shadow -> next_displayed`)
                    let mut out = Vec::new();
                    if self.synchronized_output {
                        out.extend_from_slice(SYNC_OUTPUT_BEGIN);
                    }
                    out.extend_from_slice(&self.render_inplace_snapshot_diff(
                        &prev_displayed,
                        &before,
                        false,
                        force_unknown_style,
                    ));

                    let rows = usize::from(self.shadow.rows);
                    let cols = usize::from(self.shadow.cols);
                    let blank_row = vec![SnapshotCell::default(); cols];
                    let prev_meta = PrimaryMeta::from_snapshot(&before);
                    let curr_meta = PrimaryMeta::from_snapshot(&self.shadow);
                    if saw_explicit_clear {
                        let mut prefix = Vec::with_capacity(16);
                        if saw_clear_saved {
                            prefix.extend_from_slice(b"\x1b[3J");
                        }
                        prefix.extend_from_slice(b"\x1b[m\x1b[2J\x1b[H");
                        let prev_rows: Vec<&[SnapshotCell]> = vec![blank_row.as_slice(); rows];
                        let after_rows: Vec<&[SnapshotCell]> = (0..rows)
                            .map(|r| self.shadow.row_cells(r as u16).expect("valid row"))
                            .collect();
                        let (diff, new_max) = render_primary_scroll_preserving_diff(
                            &prev_rows,
                            0,
                            0,
                            0,
                            &prev_meta,
                            &after_rows,
                            usize::from(self.shadow.cursor.row),
                            self.shadow.cursor.col,
                            &curr_meta,
                            PrimaryDiffOpts {
                                viewport_rows: rows,
                                synchronized_output: false,
                                enable_horizontal_shift: false,
                                wrap_cursor_hide: true,
                                force_unknown_style: false,
                                force_reanchor_col: false,
                                emit_all_modes: false,
                                prefix: &prefix,
                                prefix_resets_cursor: true,
                                prefix_invalidates_style: false,
                            },
                        );
                        self.primary_local_max_line = new_max;
                        screen_row_offset = 0;
                        out.extend_from_slice(&diff);
                    } else {
                        let prev_rows: Vec<&[SnapshotCell]> = (0..rows)
                            .map(|r| before.row_cells(r as u16).expect("valid row"))
                            .collect();
                        let mut after_rows: Vec<&[SnapshotCell]> =
                            Vec::with_capacity(scrolled_out.len() + rows);
                        for row in &scrolled_out {
                            after_rows.push(row.as_slice());
                        }
                        for r in 0..rows {
                            after_rows.push(self.shadow.row_cells(r as u16).expect("valid row"));
                        }
                        let prev_cursor_line = usize::from(before.cursor.row);
                        let prev_max = self.primary_local_max_line.max(prev_cursor_line);
                        let curr_cursor_line =
                            scrolled_out.len() + usize::from(self.shadow.cursor.row);
                        let prefix: &[u8] = if saw_clear_saved { b"\x1b[3J" } else { b"" };
                        let (diff, new_max) = render_primary_scroll_preserving_diff(
                            &prev_rows,
                            prev_cursor_line,
                            before.cursor.col,
                            prev_max,
                            &prev_meta,
                            &after_rows,
                            curr_cursor_line,
                            self.shadow.cursor.col,
                            &curr_meta,
                            PrimaryDiffOpts {
                                viewport_rows: rows,
                                synchronized_output: false,
                                enable_horizontal_shift: true,
                                wrap_cursor_hide: true,
                                force_unknown_style: false,
                                force_reanchor_col: false,
                                emit_all_modes: false,
                                prefix,
                                prefix_resets_cursor: false,
                                prefix_invalidates_style: false,
                            },
                        );
                        self.primary_local_max_line = new_max.saturating_sub(scrolled_out.len());
                        if !scrolled_out.is_empty() {
                            screen_row_offset = 0;
                        }
                        out.extend_from_slice(&diff);
                    }

                    let next_max_excl = if screen_row_offset == 0 {
                        self.shadow.rows
                    } else {
                        max_row_excl
                            .max(
                                (self.primary_local_max_line + 1)
                                    .min(usize::from(self.shadow.rows))
                                    as u16,
                            )
                            .min(self.shadow.rows)
                    };
                    if let Some((next_displayed, next_rect)) = compose_snapshot_with_overlay(
                        &self.shadow,
                        &overlay,
                        min_row,
                        next_max_excl,
                    ) {
                        out.extend_from_slice(&self.render_inplace_snapshot_diff(
                            &self.shadow.clone(),
                            &next_displayed,
                            false,
                            false,
                        ));
                        self.active_overlay = Some(ActiveOverlayState {
                            overlay,
                            mode: OverlayRenderMode::InPlace {
                                min_row,
                                max_row_excl: next_max_excl,
                                screen_row_offset,
                                rect: next_rect,
                                prev_displayed: next_displayed,
                            },
                        });
                    }
                    if self.synchronized_output {
                        out.extend_from_slice(SYNC_OUTPUT_END);
                    }
                    if !frame.passthrough_ansi.is_empty() {
                        out.extend_from_slice(&frame.passthrough_ansi);
                    }
                    return out;
                }

                // Transition path (`alt_screen` switch, `dims_changed`, or `full_resync`):
                // cleanly restore the old screen before switching, run normal decode, then
                // re-composite the overlay cleanly onto the new screen!
                let mut out = Vec::new();
                if !dims_changed {
                    out.extend_from_slice(&self.render_inplace_snapshot_diff(
                        &prev_displayed,
                        &before,
                        self.synchronized_output,
                        false,
                    ));
                }
                out.extend_from_slice(&self.decode_without_overlay(frame));
                let cpr_hint = if !self.shadow.alt_screen
                    && self.primary_relative_mode
                    && screen_row_offset > 0
                {
                    Some(screen_row_offset.saturating_add(self.shadow.cursor.row))
                } else {
                    None
                };
                out.extend_from_slice(&self.show_overlay(overlay, cpr_hint));
                out
            }
        }
    }

    fn decode_without_overlay(&mut self, frame: &MotionDiffFrame) -> Vec<u8> {
        let dims_changed = self.shadow.cols != frame.cols || self.shadow.rows != frame.rows;
        let was_initialized = self.initialized;
        let before = self.shadow.clone();
        let before_alt = before.alt_screen;
        let resize_resync = std::mem::take(&mut self.pending_primary_resize_resync);

        let keep_local_for_live_primary_resync = frame.full_resync
            && was_initialized
            && !dims_changed
            && !frame.is_alt_screen
            && self.primary_relative_mode;

        if frame.full_resync || dims_changed {
            self.shadow = ScreenSnapshot::blank(frame.cols, frame.rows);
            self.saved_primary = None;
            if !keep_local_for_live_primary_resync {
                self.clear_local_tracking();
            }
        }

        // Step 1: Execute 2D block copies locally against our shadow buffer.
        if !frame.block_copies.is_empty() && !dims_changed && !frame.full_resync {
            self.shadow = apply_block_copies(&self.shadow, &frame.block_copies);
        }

        // Step 2: Apply `residual_ansi` directly onto `self.shadow` while observing
        // primary-screen scrolled-off rows, explicit clears, and absolute CUP usage.
        let mut scrolled_out: Vec<Vec<SnapshotCell>> = Vec::new();
        let mut saw_abs_cup = false;
        let mut saw_explicit_clear = false;
        let mut saw_clear_saved = false;

        if !frame.residual_ansi.is_empty() {
            let mut applier = SnapshotAnsiApplier::new(&mut self.shadow, &mut self.saved_primary);
            self.parser.advance(&mut applier, &frame.residual_ansi);
            applier.finish();
            scrolled_out = applier.scrolled_out.into();
            saw_abs_cup = applier.saw_abs_cup;
            saw_explicit_clear = applier.saw_explicit_clear;
            saw_clear_saved = applier.saw_clear_saved;
        }
        self.shadow.alt_screen = frame.is_alt_screen;
        self.initialized = true;

        // Step 3: Render universal standard ANSI for the user's real local terminal.
        let mut rendered = if self.shadow.alt_screen {
            // Alternate screen (`btop`, `htop`, `vim`, `less`, `tmux`): full motion-compensated
            // viewport diffing and clean `\x1b[?1049h\x1b[2J\x1b[H` on full resync/resize.
            let had_local = self.local_display.is_some();
            let rendered_from = if !before_alt && was_initialized {
                let saved = self.local_display.take().unwrap_or_else(|| before.clone());
                self.rendered_saved_primary = Some(saved.clone());
                self.saved_primary_local_max_line = self.primary_local_max_line;
                self.saved_primary_relative_mode = self.primary_relative_mode;
                self.clear_local_tracking();
                saved
            } else {
                let from = self.local_display.take().unwrap_or_else(|| before.clone());
                self.local_saved_primary = None;
                self.local_scrolled_out.clear();
                self.local_cleared_screen = false;
                self.local_parser = Processor::new();
                self.local_style = CellStyle::default();
                self.local_input_needs_wrap = false;
                from
            };
            let force_unknown_style = std::mem::take(&mut self.local_style_dirty) || had_local;

            if frame.full_resync || dims_changed || !was_initialized {
                self.clear_local_tracking();
                render_full_clear_and_paint(&self.shadow, self.synchronized_output)
            } else {
                render_ansi_diff_between_opts(
                    &rendered_from,
                    &self.shadow,
                    None,
                    self.synchronized_output,
                    true,
                    true,
                    force_unknown_style,
                )
            }
        } else {
            // Primary screen: preserve pre-SSH screen content and negative-line scrollback!
            if before_alt && was_initialized {
                self.primary_relative_mode = self.saved_primary_relative_mode;
            }
            if !frame.block_copies.is_empty() || saw_abs_cup {
                self.primary_relative_mode = false;
            } else if !self.primary_relative_mode && !scrolled_out.is_empty() {
                self.primary_relative_mode = true;
                self.primary_local_max_line = usize::from(before.rows.saturating_sub(1));
            }

            if self.primary_relative_mode {
                let rows = usize::from(self.shadow.rows);
                let cols = usize::from(self.shadow.cols);
                let blank_row = vec![SnapshotCell::default(); cols];

                if (dims_changed && self.ever_initialized_primary)
                    || (resize_resync && self.ever_initialized_primary && !was_initialized)
                {
                    // Window resize on an active primary screen: local terminal already reflowed
                    // its own screen and scrollback; sync shadow & modes without wiping/duplicating.
                    self.clear_local_tracking();
                    self.primary_local_max_line = active_max_row(&self.shadow);
                    render_primary_mode_only_sync(&before, &self.shadow)
                } else if !was_initialized {
                    // Fresh initial connect or `--persist` reattach on primary screen:
                    // paint ONLY active lines starting at current cursor (ZERO `\x1b[2J`, ZERO `CUP`)!
                    self.clear_local_tracking();
                    self.ever_initialized_primary = true;
                    let mut prefix = Vec::new();
                    if saw_explicit_clear {
                        if saw_clear_saved {
                            prefix.extend_from_slice(b"\x1b[3J");
                        }
                        prefix.extend_from_slice(b"\x1b[m\x1b[2J\x1b[H");
                    } else if saw_clear_saved {
                        prefix.extend_from_slice(b"\x1b[3J");
                    }
                    let mut after_rows: Vec<&[SnapshotCell]> =
                        Vec::with_capacity(scrolled_out.len() + rows);
                    for row in &scrolled_out {
                        after_rows.push(row.as_slice());
                    }
                    for r in 0..rows {
                        after_rows.push(self.shadow.row_cells(r as u16).expect("valid row"));
                    }
                    let prev_rows: Vec<&[SnapshotCell]> = vec![blank_row.as_slice(); rows];
                    let curr_meta = PrimaryMeta::from_snapshot(&self.shadow);
                    let (bytes, new_max) = render_primary_scroll_preserving_diff(
                        &prev_rows,
                        0,
                        0,
                        0,
                        &PrimaryMeta::default(),
                        &after_rows,
                        scrolled_out.len() + usize::from(self.shadow.cursor.row),
                        self.shadow.cursor.col,
                        &curr_meta,
                        PrimaryDiffOpts {
                            viewport_rows: rows,
                            synchronized_output: self.synchronized_output,
                            enable_horizontal_shift: false,
                            wrap_cursor_hide: true,
                            force_unknown_style: false,
                            force_reanchor_col: false,
                            emit_all_modes: false,
                            prefix: &prefix,
                            prefix_resets_cursor: saw_explicit_clear,
                            prefix_invalidates_style: false,
                        },
                    );
                    self.primary_local_max_line = new_max.saturating_sub(scrolled_out.len());
                    bytes
                } else if before_alt {
                    // Exiting alt-screen (`\x1b[?1049l`) back to scroll-preserving primary screen!
                    self.clear_local_tracking();
                    self.ever_initialized_primary = true;
                    let saved_prim = self.rendered_saved_primary.take();
                    let prev_max = self.saved_primary_local_max_line;
                    let mut prev_meta = PrimaryMeta::from_snapshot(&before);
                    prev_meta.modes.kitty_keyboard_flags = 0;
                    let curr_meta = PrimaryMeta::from_snapshot(&self.shadow);

                    if saw_explicit_clear {
                        let mut prefix = Vec::with_capacity(24);
                        prefix.extend_from_slice(b"\x1b[?1049l");
                        if saw_clear_saved {
                            prefix.extend_from_slice(b"\x1b[3J");
                        }
                        prefix.extend_from_slice(b"\x1b[m\x1b[2J\x1b[H");
                        let prev_rows: Vec<&[SnapshotCell]> = vec![blank_row.as_slice(); rows];
                        let after_rows: Vec<&[SnapshotCell]> = (0..rows)
                            .map(|r| self.shadow.row_cells(r as u16).expect("valid row"))
                            .collect();
                        let (bytes, new_max) = render_primary_scroll_preserving_diff(
                            &prev_rows,
                            0,
                            0,
                            0,
                            &prev_meta,
                            &after_rows,
                            usize::from(self.shadow.cursor.row),
                            self.shadow.cursor.col,
                            &curr_meta,
                            PrimaryDiffOpts {
                                viewport_rows: rows,
                                synchronized_output: self.synchronized_output,
                                enable_horizontal_shift: false,
                                wrap_cursor_hide: true,
                                force_unknown_style: false,
                                force_reanchor_col: false,
                                emit_all_modes: false,
                                prefix: &prefix,
                                prefix_resets_cursor: true,
                                prefix_invalidates_style: false,
                            },
                        );
                        self.primary_local_max_line = new_max;
                        bytes
                    } else if let Some(sp) = saved_prim
                        && sp.cols == self.shadow.cols
                        && sp.rows == self.shadow.rows
                    {
                        let mut prefix = Vec::with_capacity(16);
                        prefix.extend_from_slice(b"\x1b[?1049l");
                        if saw_clear_saved {
                            prefix.extend_from_slice(b"\x1b[3J");
                        }
                        let prev_rows: Vec<&[SnapshotCell]> = (0..rows)
                            .map(|r| sp.row_cells(r as u16).expect("valid row"))
                            .collect();
                        let mut after_rows: Vec<&[SnapshotCell]> =
                            Vec::with_capacity(scrolled_out.len() + rows);
                        for row in &scrolled_out {
                            after_rows.push(row.as_slice());
                        }
                        for r in 0..rows {
                            after_rows.push(self.shadow.row_cells(r as u16).expect("valid row"));
                        }
                        let (bytes, new_max) = render_primary_scroll_preserving_diff(
                            &prev_rows,
                            usize::from(sp.cursor.row),
                            sp.cursor.col,
                            prev_max,
                            &prev_meta,
                            &after_rows,
                            scrolled_out.len() + usize::from(self.shadow.cursor.row),
                            self.shadow.cursor.col,
                            &curr_meta,
                            PrimaryDiffOpts {
                                viewport_rows: rows,
                                synchronized_output: self.synchronized_output,
                                enable_horizontal_shift: true,
                                wrap_cursor_hide: true,
                                force_unknown_style: false,
                                force_reanchor_col: false,
                                emit_all_modes: false,
                                prefix: &prefix,
                                prefix_resets_cursor: false,
                                prefix_invalidates_style: true,
                            },
                        );
                        self.primary_local_max_line = new_max.saturating_sub(scrolled_out.len());
                        bytes
                    } else {
                        // Attached mid-alt-screen and exited without a prior primary snapshot:
                        // emit `\x1b[?1049l` + active rows without `\x1b[2J`!
                        let mut prefix = Vec::with_capacity(16);
                        prefix.extend_from_slice(b"\x1b[?1049l");
                        if saw_clear_saved {
                            prefix.extend_from_slice(b"\x1b[3J");
                        }
                        let prev_rows: Vec<&[SnapshotCell]> = vec![blank_row.as_slice(); rows];
                        let after_rows: Vec<&[SnapshotCell]> = (0..rows)
                            .map(|r| self.shadow.row_cells(r as u16).expect("valid row"))
                            .collect();
                        let (bytes, new_max) = render_primary_scroll_preserving_diff(
                            &prev_rows,
                            0,
                            0,
                            0,
                            &prev_meta,
                            &after_rows,
                            usize::from(self.shadow.cursor.row),
                            self.shadow.cursor.col,
                            &curr_meta,
                            PrimaryDiffOpts {
                                viewport_rows: rows,
                                synchronized_output: self.synchronized_output,
                                enable_horizontal_shift: false,
                                wrap_cursor_hide: true,
                                force_unknown_style: false,
                                force_reanchor_col: false,
                                emit_all_modes: false,
                                prefix: &prefix,
                                prefix_resets_cursor: false,
                                prefix_invalidates_style: true,
                            },
                        );
                        self.primary_local_max_line = new_max;
                        bytes
                    }
                } else {
                    // Normal incremental primary-screen update (or live `full_resync` on the
                    // SAME primary terminal!): diff relatively with ZERO `\x1b[2J` and ZERO `CUP`!
                    self.ever_initialized_primary = true;
                    let had_local = self.local_display.is_some();
                    let local_scrolled = std::mem::take(&mut self.local_scrolled_out);
                    let local_cleared = std::mem::take(&mut self.local_cleared_screen);
                    let rendered_from = self.local_display.take().unwrap_or_else(|| before.clone());
                    self.local_saved_primary = None;
                    self.local_parser = Processor::new();
                    self.local_style = CellStyle::default();
                    self.local_input_needs_wrap = false;
                    let force_unknown_style =
                        std::mem::take(&mut self.local_style_dirty) || had_local;

                    let prev_meta = PrimaryMeta::from_snapshot(&rendered_from);
                    let curr_meta = PrimaryMeta::from_snapshot(&self.shadow);

                    if saw_explicit_clear && !frame.full_resync {
                        let mut prefix = Vec::with_capacity(16);
                        if saw_clear_saved {
                            prefix.extend_from_slice(b"\x1b[3J");
                        }
                        prefix.extend_from_slice(b"\x1b[m\x1b[2J\x1b[H");
                        let prev_rows: Vec<&[SnapshotCell]> = vec![blank_row.as_slice(); rows];
                        let after_rows: Vec<&[SnapshotCell]> = (0..rows)
                            .map(|r| self.shadow.row_cells(r as u16).expect("valid row"))
                            .collect();
                        let (bytes, new_max) = render_primary_scroll_preserving_diff(
                            &prev_rows,
                            0,
                            0,
                            0,
                            &prev_meta,
                            &after_rows,
                            usize::from(self.shadow.cursor.row),
                            self.shadow.cursor.col,
                            &curr_meta,
                            PrimaryDiffOpts {
                                viewport_rows: rows,
                                synchronized_output: self.synchronized_output,
                                enable_horizontal_shift: false,
                                wrap_cursor_hide: true,
                                force_unknown_style: false,
                                force_reanchor_col: false,
                                emit_all_modes: false,
                                prefix: &prefix,
                                prefix_resets_cursor: true,
                                prefix_invalidates_style: false,
                            },
                        );
                        self.primary_local_max_line = new_max;
                        bytes
                    } else if local_cleared {
                        // LocalReadline executed Ctrl-L locally: align local row 0 with
                        // `before.cursor.row` so cleared pre-prompt rows are not re-printed.
                        let anchor = usize::from(before.cursor.row);
                        let mut full_after: Vec<&[SnapshotCell]> =
                            Vec::with_capacity(scrolled_out.len() + rows);
                        for row in &scrolled_out {
                            full_after.push(row.as_slice());
                        }
                        for r in 0..rows {
                            full_after.push(self.shadow.row_cells(r as u16).expect("valid row"));
                        }
                        let slice_start = anchor.min(full_after.len());
                        let after_rows = &full_after[slice_start..];
                        let mut prev_rows: Vec<&[SnapshotCell]> =
                            Vec::with_capacity(local_scrolled.len() + rows);
                        for row in &local_scrolled {
                            prev_rows.push(row.as_slice());
                        }
                        for r in 0..rows {
                            prev_rows.push(rendered_from.row_cells(r as u16).expect("valid row"));
                        }
                        let prev_cursor_line =
                            local_scrolled.len() + usize::from(rendered_from.cursor.row);
                        let prev_max = prev_cursor_line.max(
                            local_scrolled.len() + active_max_row(&rendered_from),
                        );
                        let curr_cursor_line = (scrolled_out.len()
                            + usize::from(self.shadow.cursor.row))
                        .saturating_sub(slice_start);
                        let prefix: &[u8] = if saw_clear_saved { b"\x1b[3J" } else { b"" };
                        let (bytes, new_max) = render_primary_scroll_preserving_diff(
                            &prev_rows,
                            prev_cursor_line,
                            rendered_from.cursor.col,
                            prev_max,
                            &prev_meta,
                            after_rows,
                            curr_cursor_line,
                            self.shadow.cursor.col,
                            &curr_meta,
                            PrimaryDiffOpts {
                                viewport_rows: rows,
                                synchronized_output: self.synchronized_output,
                                enable_horizontal_shift: true,
                                wrap_cursor_hide: true,
                                force_unknown_style: true,
                                force_reanchor_col: true,
                                emit_all_modes: false,
                                prefix,
                                prefix_resets_cursor: false,
                                prefix_invalidates_style: false,
                            },
                        );
                        self.primary_local_max_line =
                            (slice_start + new_max).saturating_sub(scrolled_out.len());
                        bytes
                    } else {
                        let mut prev_rows: Vec<&[SnapshotCell]> =
                            Vec::with_capacity(local_scrolled.len() + rows);
                        for row in &local_scrolled {
                            prev_rows.push(row.as_slice());
                        }
                        for r in 0..rows {
                            prev_rows.push(rendered_from.row_cells(r as u16).expect("valid row"));
                        }
                        let prev_cursor_line =
                            local_scrolled.len() + usize::from(rendered_from.cursor.row);
                        let prev_max = self.primary_local_max_line.max(prev_cursor_line);

                        // On a live `full_resync` on the SAME primary terminal, if the remote
                        // scrolled up by `k` lines during a brief outage, preserve `before[0..k]`
                        // as scrolled-out rows so the `k` new lines append via `\r\n` and push
                        // `before[0..k]` naturally into local scrollback instead of overwriting!
                        if frame.full_resync
                            && scrolled_out.is_empty()
                            && local_scrolled.is_empty()
                            && rendered_from != self.shadow
                        {
                            let shift = detect_live_resync_scroll_up(&rendered_from, &self.shadow);
                            for r in 0..shift {
                                scrolled_out.push(
                                    rendered_from
                                        .row_cells(r as u16)
                                        .expect("valid row")
                                        .to_vec(),
                                );
                            }
                        }

                        let mut after_rows: Vec<&[SnapshotCell]> =
                            Vec::with_capacity(scrolled_out.len() + rows);
                        for row in &scrolled_out {
                            after_rows.push(row.as_slice());
                        }
                        for r in 0..rows {
                            after_rows.push(self.shadow.row_cells(r as u16).expect("valid row"));
                        }
                        let curr_cursor_line =
                            scrolled_out.len() + usize::from(self.shadow.cursor.row);
                        let prefix: &[u8] = if saw_clear_saved { b"\x1b[3J" } else { b"" };

                        let (bytes, new_max) = render_primary_scroll_preserving_diff(
                            &prev_rows,
                            prev_cursor_line,
                            rendered_from.cursor.col,
                            prev_max,
                            &prev_meta,
                            &after_rows,
                            curr_cursor_line,
                            self.shadow.cursor.col,
                            &curr_meta,
                            PrimaryDiffOpts {
                                viewport_rows: rows,
                                synchronized_output: self.synchronized_output,
                                enable_horizontal_shift: true,
                                wrap_cursor_hide: true,
                                force_unknown_style,
                                force_reanchor_col: force_unknown_style,
                                emit_all_modes: false,
                                prefix,
                                prefix_resets_cursor: false,
                                prefix_invalidates_style: false,
                            },
                        );
                        self.primary_local_max_line = new_max.saturating_sub(scrolled_out.len());
                        bytes
                    }
                }
            } else {
                // Primary Absolute Viewport Mode (remote app explicitly used `CUP`/`VPA`/`DECSTBM`
                // on primary screen): full 2D motion diffing, repainting in place via `CUP`+`\x1b[K`
                // on resync/resize (never emitting `\x1b[2J` unless remote explicitly cleared).
                self.ever_initialized_primary = true;
                if frame.full_resync || dims_changed || !was_initialized {
                    self.clear_local_tracking();
                    render_primary_viewport_repaint(
                        &self.shadow,
                        self.synchronized_output,
                        before_alt && was_initialized,
                    )
                } else {
                    let had_local = self.local_display.is_some();
                    let rendered_from = self.local_display.take().unwrap_or(before);
                    self.local_saved_primary = None;
                    self.local_scrolled_out.clear();
                    self.local_cleared_screen = false;
                    self.local_parser = Processor::new();
                    self.local_style = CellStyle::default();
                    self.local_input_needs_wrap = false;
                    let force_unknown_style =
                        std::mem::take(&mut self.local_style_dirty) || had_local;
                    let saved_prim_ref = if before_alt {
                        self.rendered_saved_primary.as_ref().or(self.saved_primary.as_ref())
                    } else {
                        self.saved_primary.as_ref()
                    };
                    let out = render_ansi_diff_between_opts(
                        &rendered_from,
                        &self.shadow,
                        saved_prim_ref,
                        self.synchronized_output,
                        true,
                        true,
                        force_unknown_style,
                    );
                    if before_alt {
                        self.rendered_saved_primary = None;
                    }
                    out
                }
            }
        };

        // Step 4: Forward any non-grid passthrough sequences (queries, OSC, DCS/Sixel,
        // APC/Kitty graphics, BEL, modifyOtherKeys, custom private/ANSI modes) strictly
        // AFTER grid/cursor sync and outside Synchronized Output brackets so cursor
        // queries (e.g. CPR `CSI 6 n`) and graphics anchor at the exact updated cursor!
        if !frame.passthrough_ansi.is_empty() {
            rendered.extend_from_slice(&frame.passthrough_ansi);
        }
        rendered
    }
}

/// Detect whether `curr` is a scroll-up shift of `prev` by `k` rows (`1 <= k < rows`)
/// on a live primary-screen `full_resync`, allowing newly scrolled lines to append via
/// `\r\n` rather than overwriting visible rows in place.
fn detect_live_resync_scroll_up(prev: &ScreenSnapshot, curr: &ScreenSnapshot) -> usize {
    let rows = usize::from(curr.rows);
    if prev.cols != curr.cols || prev.rows != curr.rows || rows < 2 {
        return 0;
    }
    for k in 1..rows {
        let overlap = rows - k;
        let strict_end = overlap.saturating_sub(1);
        let mut matched_non_blank = 0usize;
        let mut mismatched = false;
        for r in 0..strict_end {
            let p = prev.row_cells((r + k) as u16).expect("valid row");
            let c = curr.row_cells(r as u16).expect("valid row");
            if p == c {
                if p.iter().any(|cell| !cell.is_blank_default()) {
                    matched_non_blank += 1;
                }
            } else {
                mismatched = true;
                break;
            }
        }
        if !mismatched && matched_non_blank > 0 {
            return k;
        }
    }
    0
}

/// Pure-Rust `vte::ansi::Handler` that mutates a [`ScreenSnapshot`] directly while recording
/// primary-screen scrolled-off rows, explicit clears, and absolute viewport positioning.
struct SnapshotAnsiApplier<'a> {
    snap: &'a mut ScreenSnapshot,
    saved_primary: &'a mut Option<ScreenSnapshot>,
    style: CellStyle,
    input_needs_wrap: bool,
    scroll_start: usize,
    scroll_end: usize,
    scrolled_out: std::collections::VecDeque<Vec<SnapshotCell>>,
    saw_abs_cup: bool,
    saw_explicit_clear: bool,
    saw_clear_saved: bool,
    pending_home_before_clear: bool,
    just_cleared_primary: bool,
}

impl<'a> SnapshotAnsiApplier<'a> {
    fn new(
        snap: &'a mut ScreenSnapshot,
        saved_primary: &'a mut Option<ScreenSnapshot>,
    ) -> Self {
        Self::with_state(snap, saved_primary, CellStyle::default(), false)
    }

    fn with_state(
        snap: &'a mut ScreenSnapshot,
        saved_primary: &'a mut Option<ScreenSnapshot>,
        style: CellStyle,
        input_needs_wrap: bool,
    ) -> Self {
        let rows = usize::from(snap.rows);
        Self {
            snap,
            saved_primary,
            style,
            input_needs_wrap,
            scroll_start: 0,
            scroll_end: rows,
            scrolled_out: std::collections::VecDeque::new(),
            saw_abs_cup: false,
            saw_explicit_clear: false,
            saw_clear_saved: false,
            pending_home_before_clear: false,
            just_cleared_primary: false,
        }
    }

    #[inline]
    fn flush_pending_home(&mut self) {
        if self.pending_home_before_clear {
            self.pending_home_before_clear = false;
            self.saw_abs_cup = true;
        }
        self.just_cleared_primary = false;
    }

    /// Finalize pending home-before-clear classification after feeding a complete frame.
    #[inline]
    fn finish(&mut self) {
        if self.pending_home_before_clear {
            self.pending_home_before_clear = false;
            self.saw_abs_cup = true;
        }
    }

    #[inline]
    fn cols(&self) -> usize {
        usize::from(self.snap.cols)
    }

    #[inline]
    fn rows(&self) -> usize {
        usize::from(self.snap.rows)
    }

    #[inline]
    fn blank_with_bg(&self) -> SnapshotCell {
        SnapshotCell {
            ch: ' ',
            style: CellStyle {
                bg: self.style.bg,
                ..CellStyle::default()
            },
            wide_spacer: false,
            wide: false,
        }
    }

    fn clear_wide_partner_at(&mut self, row: usize, col: usize) {
        let cols = self.cols();
        let idx = row * cols + col;
        let cell = self.snap.cells[idx];
        if cell.wide && col + 1 < cols {
            self.snap.cells[idx + 1].wide_spacer = false;
        } else if cell.wide_spacer && col > 0 {
            self.snap.cells[idx - 1].wide = false;
            self.snap.cells[idx - 1].ch = ' ';
        }
    }

    fn write_cell(&mut self, row: usize, col: usize, ch: char, wide: bool, wide_spacer: bool) {
        self.clear_wide_partner_at(row, col);
        let idx = row * self.cols() + col;
        self.snap.cells[idx] = SnapshotCell {
            ch,
            style: self.style,
            wide_spacer,
            wide,
        };
    }

    fn scroll_up_region(&mut self, start: usize, end: usize, lines: usize) {
        if start >= end || lines == 0 {
            return;
        }
        let cols = self.cols();
        let height = end - start;
        let k = lines.min(height);
        let blank = self.blank_with_bg();

        // Capture evicted top primary-screen rows so ClientScreenDecoder can preserve
        // recent scrollback across bursts without unbounded expansion from CSI S.
        if !self.snap.alt_screen && start == 0 && end == self.rows() {
            for r in 0..k {
                let row_start = r * cols;
                if self.scrolled_out.len() >= scrollback_limit(cols) {
                    self.scrolled_out.pop_front();
                }
                self.scrolled_out
                    .push_back(self.snap.cells[row_start..row_start + cols].to_vec());
            }
        }

        for r in start..(end - k) {
            let src_start = (r + k) * cols;
            let dst_start = r * cols;
            self.snap
                .cells
                .copy_within(src_start..src_start + cols, dst_start);
        }
        for r in (end - k)..end {
            let dst_start = r * cols;
            self.snap.cells[dst_start..dst_start + cols].fill(blank);
        }
    }

    fn scroll_down_region(&mut self, start: usize, end: usize, lines: usize) {
        if start >= end || lines == 0 {
            return;
        }
        let cols = self.cols();
        let height = end - start;
        let k = lines.min(height);
        let blank = self.blank_with_bg();

        for r in ((start + k)..end).rev() {
            let src_start = (r - k) * cols;
            let dst_start = r * cols;
            self.snap
                .cells
                .copy_within(src_start..src_start + cols, dst_start);
        }
        for r in start..(start + k) {
            let dst_start = r * cols;
            self.snap.cells[dst_start..dst_start + cols].fill(blank);
        }
    }

    fn wrapline(&mut self) {
        let row = usize::from(self.snap.cursor.row);
        if row + 1 >= self.scroll_end {
            self.scroll_up_region(self.scroll_start, self.scroll_end, 1);
        } else if row + 1 < self.rows() {
            self.snap.cursor.row = (row + 1) as u16;
        }
        self.snap.cursor.col = 0;
        self.input_needs_wrap = false;
    }
    fn set_cursor_pos(&mut self, line: i32, col: usize) {
        let max_row = self.rows().saturating_sub(1);
        let max_col = self.cols().saturating_sub(1);
        self.snap.cursor.row = (line.max(0) as usize).min(max_row) as u16;
        self.snap.cursor.col = col.min(max_col) as u16;
        self.input_needs_wrap = false;
    }
}

impl Handler for SnapshotAnsiApplier<'_> {
    fn set_title(&mut self, title: Option<String>) {
        self.snap.title = title;
    }

    fn set_cursor_style(&mut self, style: Option<CursorStyle>) {
        self.snap.cursor.shape = style
            .map(|s| CursorShape::from(s.shape))
            .unwrap_or(CursorShape::Block);
    }

    fn set_cursor_shape(&mut self, shape: AnsiCursorShape) {
        self.snap.cursor.shape = CursorShape::from(shape);
    }

    fn input(&mut self, c: char) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let width = unicode_char_width(c);
        if width == 0 {
            return;
        }
        if self.input_needs_wrap {
            self.wrapline();
        }
        let cols = self.cols();
        let mut row = usize::from(self.snap.cursor.row);
        let mut col = usize::from(self.snap.cursor.col);

        if width == 1 {
            self.write_cell(row, col, c, false, false);
            if col + 1 < cols {
                self.snap.cursor.col = (col + 1) as u16;
            } else {
                self.input_needs_wrap = true;
            }
        } else {
            if col + 1 >= cols {
                self.write_cell(row, col, ' ', false, false);
                self.wrapline();
                row = usize::from(self.snap.cursor.row);
                col = usize::from(self.snap.cursor.col);
            }
            if col + 1 < cols {
                self.write_cell(row, col, c, true, false);
                self.write_cell(row, col + 1, ' ', false, true);
                if col + 2 < cols {
                    self.snap.cursor.col = (col + 2) as u16;
                } else {
                    self.snap.cursor.col = (cols - 1) as u16;
                    self.input_needs_wrap = true;
                }
            }
        }
    }

    fn goto(&mut self, line: i32, col: usize) {
        if !self.snap.alt_screen {
            if line <= 0 && col == 0 {
                if self.just_cleared_primary {
                    self.just_cleared_primary = false;
                } else if self.pending_home_before_clear {
                    self.pending_home_before_clear = false;
                    self.saw_abs_cup = true;
                } else {
                    self.pending_home_before_clear = true;
                }
            } else {
                self.pending_home_before_clear = false;
                self.just_cleared_primary = false;
                self.saw_abs_cup = true;
            }
        }
        self.set_cursor_pos(line, col);
    }

    fn goto_line(&mut self, line: i32) {
        if !self.snap.alt_screen {
            self.pending_home_before_clear = false;
            self.just_cleared_primary = false;
            self.saw_abs_cup = true;
        }
        let col = usize::from(self.snap.cursor.col);
        self.set_cursor_pos(line, col);
    }

    fn goto_col(&mut self, col: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let row = i32::from(self.snap.cursor.row);
        self.set_cursor_pos(row, col);
    }

    fn move_up(&mut self, rows: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let r = i32::from(self.snap.cursor.row) - rows as i32;
        let c = usize::from(self.snap.cursor.col);
        self.set_cursor_pos(r, c);
    }

    fn move_down(&mut self, rows: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let r = i32::from(self.snap.cursor.row) + rows as i32;
        let c = usize::from(self.snap.cursor.col);
        self.set_cursor_pos(r, c);
    }

    fn move_forward(&mut self, cols: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let max_col = self.cols().saturating_sub(1);
        let c = usize::from(self.snap.cursor.col)
            .saturating_add(cols)
            .min(max_col);
        self.snap.cursor.col = c as u16;
        self.input_needs_wrap = false;
    }

    fn move_backward(&mut self, cols: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let c = usize::from(self.snap.cursor.col).saturating_sub(cols);
        self.snap.cursor.col = c as u16;
        self.input_needs_wrap = false;
    }

    fn move_down_and_cr(&mut self, rows: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let r = i32::from(self.snap.cursor.row) + rows as i32;
        self.set_cursor_pos(r, 0);
    }

    fn move_up_and_cr(&mut self, rows: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let r = i32::from(self.snap.cursor.row) - rows as i32;
        self.set_cursor_pos(r, 0);
    }

    fn backspace(&mut self) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        if self.snap.cursor.col > 0 {
            self.snap.cursor.col -= 1;
            self.input_needs_wrap = false;
        }
    }

    fn carriage_return(&mut self) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        self.snap.cursor.col = 0;
        self.input_needs_wrap = false;
    }

    fn linefeed(&mut self) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let row = usize::from(self.snap.cursor.row);
        if row + 1 == self.scroll_end {
            self.scroll_up_region(self.scroll_start, self.scroll_end, 1);
        } else if row + 1 < self.rows() {
            self.snap.cursor.row = (row + 1) as u16;
        }
    }

    fn newline(&mut self) {
        self.carriage_return();
        self.linefeed();
    }

    fn scroll_up(&mut self, lines: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        self.scroll_up_region(self.scroll_start, self.scroll_end, lines);
    }

    fn scroll_down(&mut self, lines: usize) {
        if !self.snap.alt_screen {
            self.pending_home_before_clear = false;
            self.just_cleared_primary = false;
            self.saw_abs_cup = true;
        }
        self.scroll_down_region(self.scroll_start, self.scroll_end, lines);
    }

    fn insert_blank(&mut self, count: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let cols = self.cols();
        let row = usize::from(self.snap.cursor.row);
        let start = usize::from(self.snap.cursor.col);
        let n = count.min(cols.saturating_sub(start));
        if n == 0 {
            return;
        }
        self.clear_wide_partner_at(row, start);
        let base = row * cols;
        let blank = self.blank_with_bg();
        let num_cells = cols - (start + n);
        for offset in (0..num_cells).rev() {
            self.snap.cells[base + start + n + offset] = self.snap.cells[base + start + offset];
        }
        self.snap.cells[base + start..base + start + n].fill(blank);
        if cols > 0 && self.snap.cells[base + cols - 1].wide {
            self.snap.cells[base + cols - 1] = blank;
        }
    }

    fn insert_blank_lines(&mut self, lines: usize) {
        if !self.snap.alt_screen {
            self.pending_home_before_clear = false;
            self.just_cleared_primary = false;
            self.saw_abs_cup = true;
        }
        let row = usize::from(self.snap.cursor.row);
        if row >= self.scroll_start && row < self.scroll_end {
            self.scroll_down_region(row, self.scroll_end, lines);
        }
    }

    fn delete_lines(&mut self, lines: usize) {
        if !self.snap.alt_screen {
            self.pending_home_before_clear = false;
            self.just_cleared_primary = false;
            self.saw_abs_cup = true;
        }
        let row = usize::from(self.snap.cursor.row);
        if row >= self.scroll_start && row < self.scroll_end {
            self.scroll_up_region(row, self.scroll_end, lines);
        }
    }

    fn delete_chars(&mut self, count: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let cols = self.cols();
        let row = usize::from(self.snap.cursor.row);
        let start = usize::from(self.snap.cursor.col);
        let n = count.min(cols.saturating_sub(start));
        if n == 0 {
            return;
        }
        self.clear_wide_partner_at(row, start);
        let end = start + n;
        if end < cols {
            self.clear_wide_partner_at(row, end);
        }
        let base = row * cols;
        let blank = self.blank_with_bg();
        let num_cells = cols - end;
        for offset in 0..num_cells {
            self.snap.cells[base + start + offset] = self.snap.cells[base + end + offset];
        }
        let clear_from = cols - n;
        self.snap.cells[base + clear_from..base + cols].fill(blank);
    }

    fn erase_chars(&mut self, count: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let cols = self.cols();
        let row = usize::from(self.snap.cursor.row);
        let start = usize::from(self.snap.cursor.col);
        let end = (start + count).min(cols);
        if start < end {
            self.clear_wide_partner_at(row, start);
            self.clear_wide_partner_at(row, end - 1);
        }
        let base = row * cols;
        let blank = self.blank_with_bg();
        self.snap.cells[base + start..base + end].fill(blank);
    }

    fn clear_line(&mut self, mode: LineClearMode) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let cols = self.cols();
        let row = usize::from(self.snap.cursor.row);
        let col = usize::from(self.snap.cursor.col);
        let (left, right) = match mode {
            LineClearMode::Right if self.input_needs_wrap => return,
            LineClearMode::Right => (col, cols),
            LineClearMode::Left => (0, (col + 1).min(cols)),
            LineClearMode::All => (0, cols),
        };
        if left < right {
            self.clear_wide_partner_at(row, left);
            self.clear_wide_partner_at(row, right - 1);
        }
        let base = row * cols;
        let blank = self.blank_with_bg();
        self.snap.cells[base + left..base + right].fill(blank);
    }

    fn clear_screen(&mut self, mode: ClearMode) {
        let cols = self.cols();
        let rows = self.rows();
        let row = usize::from(self.snap.cursor.row);
        let col = usize::from(self.snap.cursor.col);
        let blank = self.blank_with_bg();

        match mode {
            ClearMode::All => {
                if !self.snap.alt_screen {
                    self.saw_explicit_clear = true;
                    self.just_cleared_primary = true;
                    self.pending_home_before_clear = false;
                    self.scrolled_out.clear();
                }
                self.snap.cells.fill(blank);
            }
            ClearMode::Below => {
                if !self.snap.alt_screen {
                    self.flush_pending_home();
                }
                let start = row * cols + col;
                self.snap.cells[start..].fill(blank);
            }
            ClearMode::Above => {
                if !self.snap.alt_screen {
                    self.flush_pending_home();
                }
                let end = (row * cols + col + 1).min(cols * rows);
                self.snap.cells[..end].fill(blank);
            }
            ClearMode::Saved => {
                if !self.snap.alt_screen {
                    self.saw_clear_saved = true;
                }
            }
        }
    }

    fn set_scrolling_region(&mut self, top: usize, bottom: Option<usize>) {
        let bottom = bottom.unwrap_or_else(|| self.rows());
        if top >= bottom || top == 0 {
            return;
        }
        if !self.snap.alt_screen {
            self.pending_home_before_clear = false;
            self.just_cleared_primary = false;
            self.saw_abs_cup = true;
        }
        self.scroll_start = (top - 1).min(self.rows());
        self.scroll_end = bottom.min(self.rows());
        self.set_cursor_pos(0, 0);
    }

    fn terminal_attribute(&mut self, attr: Attr) {
        match attr {
            Attr::Reset => self.style = CellStyle::default(),
            Attr::Bold => self.style.bold = true,
            Attr::Dim => self.style.dim = true,
            Attr::Italic => self.style.italic = true,
            Attr::Underline => {
                self.style.underline = true;
                self.style.double_underline = false;
                self.style.curly_underline = false;
            }
            Attr::DoubleUnderline => {
                self.style.underline = false;
                self.style.double_underline = true;
                self.style.curly_underline = false;
            }
            Attr::Undercurl => {
                self.style.underline = false;
                self.style.double_underline = false;
                self.style.curly_underline = true;
            }
            Attr::CancelUnderline => {
                self.style.underline = false;
                self.style.double_underline = false;
                self.style.curly_underline = false;
            }
            Attr::BlinkSlow | Attr::BlinkFast => self.style.blink = true,
            Attr::CancelBlink => self.style.blink = false,
            Attr::Reverse => self.style.inverse = true,
            Attr::CancelReverse => self.style.inverse = false,
            Attr::Hidden => self.style.hidden = true,
            Attr::CancelHidden => self.style.hidden = false,
            Attr::Strike => self.style.strikeout = true,
            Attr::CancelStrike => self.style.strikeout = false,
            Attr::CancelBold => self.style.bold = false,
            Attr::CancelBoldDim => {
                self.style.bold = false;
                self.style.dim = false;
            }
            Attr::CancelItalic => self.style.italic = false,
            Attr::Foreground(c) => self.style.fg = TermColor::from_alacritty(c, true),
            Attr::Background(c) => self.style.bg = TermColor::from_alacritty(c, false),
            _ => {}
        }
    }

    fn set_keypad_application_mode(&mut self) {
        self.snap.modes.app_keypad = true;
    }

    fn unset_keypad_application_mode(&mut self) {
        self.snap.modes.app_keypad = false;
    }

    fn set_keyboard_mode(&mut self, mode: KeyboardModes, behavior: KeyboardModesApplyBehavior) {
        let bits = mode.bits() & 0x1F;
        match behavior {
            KeyboardModesApplyBehavior::Replace => self.snap.modes.kitty_keyboard_flags = bits,
            KeyboardModesApplyBehavior::Union => self.snap.modes.kitty_keyboard_flags |= bits,
            KeyboardModesApplyBehavior::Difference => self.snap.modes.kitty_keyboard_flags &= !bits,
        }
    }

    fn set_private_mode(&mut self, mode: PrivateMode) {
        let PrivateMode::Named(named) = mode else {
            return;
        };
        match named {
            NamedPrivateMode::ShowCursor => self.snap.cursor.visible = true,
            NamedPrivateMode::BracketedPaste => self.snap.bracketed_paste = true,
            NamedPrivateMode::CursorKeys => self.snap.modes.app_cursor = true,
            NamedPrivateMode::ReportMouseClicks => {
                self.snap.modes.mouse_click = true;
                self.snap.modes.mouse_drag = false;
                self.snap.modes.mouse_motion = false;
            }
            NamedPrivateMode::ReportCellMouseMotion => {
                self.snap.modes.mouse_click = false;
                self.snap.modes.mouse_drag = true;
                self.snap.modes.mouse_motion = false;
            }
            NamedPrivateMode::ReportAllMouseMotion => {
                self.snap.modes.mouse_click = false;
                self.snap.modes.mouse_drag = false;
                self.snap.modes.mouse_motion = true;
            }
            NamedPrivateMode::ReportFocusInOut => self.snap.modes.focus_in_out = true,
            NamedPrivateMode::SgrMouse => {
                self.snap.modes.sgr_mouse = true;
                self.snap.modes.utf8_mouse = false;
            }
            NamedPrivateMode::Utf8Mouse => {
                self.snap.modes.utf8_mouse = true;
                self.snap.modes.sgr_mouse = false;
            }
            NamedPrivateMode::AlternateScroll => self.snap.modes.alternate_scroll = true,
            NamedPrivateMode::SwapScreenAndSetRestoreCursor if !self.snap.alt_screen => {
                *self.saved_primary = Some(self.snap.clone());
                self.snap.cells.fill(SnapshotCell::default());
                self.snap.alt_screen = true;
                self.snap.modes.kitty_keyboard_flags = 0;
                self.input_needs_wrap = false;
                self.pending_home_before_clear = false;
                self.just_cleared_primary = false;
                self.scroll_start = 0;
                self.scroll_end = self.rows();
            }
            _ => {}
        }
    }

    fn unset_private_mode(&mut self, mode: PrivateMode) {
        let PrivateMode::Named(named) = mode else {
            return;
        };
        match named {
            NamedPrivateMode::ShowCursor => self.snap.cursor.visible = false,
            NamedPrivateMode::BracketedPaste => self.snap.bracketed_paste = false,
            NamedPrivateMode::CursorKeys => self.snap.modes.app_cursor = false,
            NamedPrivateMode::ReportMouseClicks => self.snap.modes.mouse_click = false,
            NamedPrivateMode::ReportCellMouseMotion => self.snap.modes.mouse_drag = false,
            NamedPrivateMode::ReportAllMouseMotion => self.snap.modes.mouse_motion = false,
            NamedPrivateMode::ReportFocusInOut => self.snap.modes.focus_in_out = false,
            NamedPrivateMode::SgrMouse => self.snap.modes.sgr_mouse = false,
            NamedPrivateMode::Utf8Mouse => self.snap.modes.utf8_mouse = false,
            NamedPrivateMode::AlternateScroll => self.snap.modes.alternate_scroll = false,
            NamedPrivateMode::SwapScreenAndSetRestoreCursor if self.snap.alt_screen => {
                if let Some(saved) = self.saved_primary.take()
                    && saved.cols == self.snap.cols
                    && saved.rows == self.snap.rows
                {
                    self.snap.cells = saved.cells;
                    self.snap.cursor.col = saved.cursor.col;
                    self.snap.cursor.row = saved.cursor.row;
                }
                self.snap.alt_screen = false;
                self.snap.modes.kitty_keyboard_flags = 0;
                self.input_needs_wrap = false;
                self.pending_home_before_clear = false;
                self.just_cleared_primary = false;
                self.scrolled_out.clear();
                self.scroll_start = 0;
                self.scroll_end = self.rows();
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::{ScreenDiffEngine, assert_snapshots_equal};
    use crate::snapshot::TerminalMirror;
    use std::fmt::Write as _;

    fn size(cols: u32, rows: u32) -> WindowSize {
        WindowSize {
            cols,
            rows,
            pixel_width: 0,
            pixel_height: 0,
        }
    }

    #[test]
    fn client_screen_decoder_and_workspace_are_send() {
        fn assert_send<T: Send>() {}
        assert_send::<ClientScreenDecoder>();
        assert_send::<MotionWorkspace>();
    }

    #[test]
    fn invalid_grid_is_rejected_before_decoder_state_changes() {
        let mut decoder = ClientScreenDecoder::new(size(80, 24));
        for (cols, rows) in [(0, 24), (80, 0), (u16::MAX, 1), (2048, 2048)] {
            let frame = MotionDiffFrame {
                full_resync: true,
                cols,
                rows,
                is_alt_screen: false,
                block_copies: vec![],
                residual_ansi: vec![],
                passthrough_ansi: vec![],
            };
            assert_eq!(
                decoder.decode_bytes(&frame.encode()),
                Err(MotionCodecError::InvalidDimensions(cols, rows))
            );
            assert!(decoder.decode(&frame).is_empty());
            assert_eq!((decoder.snapshot().cols, decoder.snapshot().rows), (80, 24));
        }
    }

    #[test]
    fn scrollback_expansion_keeps_only_recent_rows() {
        let mut snap = ScreenSnapshot::blank(2, 1);
        let mut saved = None;
        let mut applier = SnapshotAnsiApplier::new(&mut snap, &mut saved);
        for _ in 0..scrollback_limit(2) {
            applier.scroll_up_region(0, 1, 1);
        }
        applier.snap.cells[0].ch = 'x';
        applier.scroll_up_region(0, 1, 1);
        assert_eq!(applier.scrolled_out.len(), scrollback_limit(2));
        assert_eq!(applier.scrolled_out.back().unwrap()[0].ch, 'x');
    }

    #[test]
    fn encode_decode_motion_frame_roundtrip_and_bounds_validation() {
        let frame = MotionDiffFrame {
            full_resync: false,
            cols: 100,
            rows: 30,
            is_alt_screen: true,
            block_copies: vec![
                BlockCopyOp {
                    src_col: 50,
                    src_row: 4,
                    dst_col: 50,
                    dst_row: 0,
                    width: 50,
                    height: 21,
                },
                BlockCopyOp {
                    src_col: 5,
                    src_row: 2,
                    dst_col: 15,
                    dst_row: 5,
                    width: 24,
                    height: 8,
                },
            ],
            residual_ansi: b"\x1b[1;51H\x1b[32m99.4%\x1b[m".to_vec(),
            passthrough_ansi: b"\x1b[c".to_vec(),
        };

        let wire = frame.encode();
        assert_eq!(wire.len(), frame.encoded_len());
        let decoded = MotionDiffFrame::decode(&wire).expect("valid motion frame");
        assert_eq!(decoded, frame);

        for end in 0..wire.len() {
            assert_eq!(
                MotionDiffFrame::decode(&wire[..end]),
                Err(MotionCodecError::Truncated)
            );
        }
        let mut trailing = wire;
        trailing.push(0);
        assert_eq!(
            MotionDiffFrame::decode(&trailing),
            Err(MotionCodecError::TrailingBytes(1))
        );
        let bad_frame = MotionDiffFrame {
            full_resync: false,
            cols: 40,
            rows: 10,
            is_alt_screen: false,
            block_copies: vec![BlockCopyOp {
                src_col: 35,
                src_row: 0,
                dst_col: 0,
                dst_row: 0,
                width: 10,
                height: 2,
            }],
            residual_ansi: Vec::new(),
            passthrough_ansi: Vec::new(),
        };
        assert!(matches!(
            MotionDiffFrame::decode(&bad_frame.encode()),
            Err(MotionCodecError::InvalidBlockCopy(_))
        ));
    }

    #[test]
    fn btop_split_pane_and_rgb_braille_sparkline_d4_unified_sota() {
        // Realistic 140x32 btop layout:
        // - Top box (rows 0..10): horizontal-scrolling (dx=-1) 24-bit RGB Braille sparkline
        // - Bottom-left pane (cols 0..69): static mem/disk metrics
        // - Bottom-right pane (cols 70..140): sub-width process list scrolling UP by 4 rows
        //   while CPU%/MEM% mutate in place on every row!
        let dims = size(140, 32);
        let mut engine = ScreenDiffEngine::new(dims);
        let mut plain_baseline = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut local_tty = TerminalMirror::new(dims);

        let braille = ['⣀', '⣤', '⣶', '⣿', '⢠', '⣰', '⣴', '⣾'];
        let procs = [
            ("oxssh-server", "/usr/libexec/oxssh-server --quic"),
            ("rust-analyzer", "/usr/bin/rust-analyzer --proc-macro"),
            ("postgres-16", "/nix/store/pg/bin/postgres -D /pg"),
            ("qemu-kvm", "/usr/bin/qemu-system-x86_64 -m 16G"),
            ("neovim-0.11", "/usr/bin/nvim --embed diff.rs"),
            ("dockerd", "/usr/bin/dockerd -H fd://"),
            ("cargo-build", "/home/sirati/.cargo/bin/cargo test"),
            ("pipewire", "/usr/bin/pipewire --daemon"),
        ];
        let series: Vec<usize> = (0..200).map(|i| ((i * 7 + (i * i) % 13) % 8) + 1).collect();

        let build_btop = |scroll_off: usize, tick: usize| -> Vec<u8> {
            let mut s = String::with_capacity(16_000);
            s.push_str("\x1b[?25l\x1b[H");
            let _ = write!(
                s,
                "\x1b[1;1H\x1b[38;2;120;180;255m╭─ cpu {:─<120} 16:15:{tick:02} ─╮\x1b[0m",
                ""
            );
            for r in 1..=8 {
                let level = 9 - r;
                let _ = write!(s, "\x1b[{};1H\x1b[38;2;120;180;255m│\x1b[0m ", r + 1);
                for c in 0..100 {
                    let v = series[c + tick];
                    if v > level {
                        let ch = braille[(v + level) % braille.len()];
                        let red = (100 + level * 15).min(255);
                        let grn = (220usize.saturating_sub(level * 15)).max(60);
                        let _ = write!(s, "\x1b[38;2;{red};{grn};90m{ch}");
                    } else {
                        s.push(' ');
                    }
                }
                let _ = write!(
                    s,
                    "\x1b[0m \x1b[38;2;120;180;255m│\x1b[38;2;190;200;220m C{r:02} [{:5.1}%] {:4} MHz {: <13}\x1b[38;2;120;180;255m│\x1b[0m",
                    ((r * 13 + tick * 7) % 88) as f64 + 0.4,
                    3200 + (r * 70 + tick * 20) % 1400,
                    ""
                );
            }
            let _ = write!(s, "\x1b[10;1H\x1b[38;2;120;180;255m╰{:─<138}╯\x1b[0m", "");
            for i in 0..21 {
                let row = 11 + i;
                let left = format!(
                    " /dev/nvme0n1p{:<2}  Read: 120.4 MiB/s  Write:  44.2 MiB/s  IOPS: {:5}",
                    (i % 4) + 1,
                    1200 + i * 37
                );
                let pid = 4000 + scroll_off + i;
                let (name, cmd) = procs[pid % procs.len()];
                let cpu = ((pid * 9 + tick * 17) % 450) as f64 / 10.0;
                let mem = ((pid * 4 + tick * 5) % 95) as f64 / 10.0;
                let right = format!(" {pid:5} {name:<13} {cpu:4.1}% {mem:4.1}% {cmd}");
                let _ = write!(
                    s,
                    "\x1b[{row};1H\x1b[38;2;110;210;150m│\x1b[38;2;200;220;210m{:<68}\x1b[38;2;110;210;150m│\x1b[38;2;230;170;110m│\x1b[38;2;230;220;190m{:<67}\x1b[38;2;230;170;110m│\x1b[0m",
                    &left[..left.len().min(68)],
                    &right[..right.len().min(67)],
                );
            }
            let _ = write!(
                s,
                "\x1b[32;1H\x1b[38;2;110;210;150m╰{:─<68}╯\x1b[38;2;230;170;110m╰{:─<67}╯\x1b[0m",
                "", ""
            );
            s.into_bytes()
        };

        // Frame 1
        let f1 = build_btop(0, 0);
        engine.feed_pty_output(&f1);
        plain_baseline.feed_pty_output(&f1);
        let mf1 = engine.render_motion_frame().unwrap();
        let _ = plain_baseline.render_diff().unwrap();
        local_tty.feed(&decoder.decode_bytes(&mf1.encode()).unwrap());
        assert_snapshots_equal(&engine.mirror().snapshot(), decoder.snapshot());
        assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());

        // Frame 2: Sparkline shifts left (dx=-1) AND right pane scrolls up (dy=-4) with live CPU%/MEM%!
        let f2 = build_btop(4, 1);
        engine.feed_pty_output(&f2);
        plain_baseline.feed_pty_output(&f2);

        let mf2 = engine.render_motion_frame().unwrap();
        let wire_motion = mf2.encode();
        let plain_diff = plain_baseline.render_diff().unwrap();

        // Must detect BOTH the horizontal sparkline shift (dx=-1, dy=0) AND the right-pane scroll (dx=0, dy=-4)!
        assert!(
            mf2.block_copies
                .iter()
                .any(|op| op.dst_col + 1 == op.src_col && op.dst_row == op.src_row),
            "expected horizontal dx=-1 Braille sparkline BlockCopyOp, got {:?}",
            mf2.block_copies
        );
        assert!(
            mf2.block_copies
                .iter()
                .any(|op| op.src_col >= 70 && op.dst_col == op.src_col && op.src_row == op.dst_row + 4),
            "expected right-pane dy=-4 BlockCopyOp strictly inside cols >= 70, got {:?}",
            mf2.block_copies
        );
        assert!(
            wire_motion.len() * 2 < plain_diff.len(),
            "expected >50% savings on btop split+sparkline: motion={} B vs plain={} B",
            wire_motion.len(),
            plain_diff.len()
        );

        let local_ansi = decoder.decode_bytes(&wire_motion).unwrap();
        local_tty.feed(&local_ansi);
        assert_snapshots_equal(&engine.mirror().snapshot(), decoder.snapshot());
        assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());
    }

    #[test]
    fn tmux_dual_pane_opposite_scrolls_and_diagonal_dialog_and_adversarial_zero_false_ops() {
        let dims = size(100, 26);
        let mut engine = ScreenDiffEngine::new(dims);
        let mut plain_baseline = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut local_tty = TerminalMirror::new(dims);

        // Use prime array lengths (11 and 13) so dy=-5 and dy=+3 never alias mod N!
        let left_lines = [
            "fn handshake_quic(cfg: &Config) -> Result<Conn>",
            "let mut workspace = MotionWorkspace::new();",
            "for chunk in pty_stream.drain_nonblocking() {",
            "assert_eq!(server_snap, client_decoded_snap);",
            "if sig.has_decrqm_2026 { send(b\"?2026;2$y\"); }",
            "const SYNC_WATCHDOG_MS: u64 = 150;",
            "pub struct BlockCopyOp { src_col: u16, ... }",
            "let ratio = raw_in as f64 / wire_out as f64;",
            "self.votes.add_weighted(dx, dy, weight);",
            "tier1_heckel_row_fast_path(ws, prev, curr);",
            "split_and_emit_rect(prev, curr, dx, dy, 3);",
        ];
        let right_lines = [
            "[INFO ] quic-0rtt accepted peer=10.0.4.21:54102",
            "[DEBUG] frame-coalescer tier=Mode2026 wait=0.0ms",
            "[INFO ] motion-diff ops=2 saved=1482B cpu=310us",
            "[WARN ] packet loss=2.4% adaptive-fec=2x active",
            "[INFO ] session reattached ring-replay=128KiB",
            "[DEBUG] predictor epoch=7 confirmed=true rtt=84ms",
            "[INFO ] sftp-v6 channel=4 open /var/log/syslog",
            "[DEBUG] ml-kem-768+x25519 rekey complete ok",
            "[INFO ] mux-client attached socket=/run/ox.sock",
            "[DEBUG] decstbm reset explicit 1-based margins",
            "[INFO ] udpmux 20-link bundle fallback ready",
            "[WARN ] peer-bucket rate-limit threshold ok",
            "[INFO ] tun-l3 mtu=1380 rx-pkts=99412 tx=99410",
        ];

        let build_tmux = |left_off: usize, right_off: usize| -> Vec<u8> {
            let mut s = String::with_capacity(4096);
            s.push_str("\x1b[H");
            for r in 0..25 {
                let l_idx = left_off + r;
                let r_idx = right_off + r;
                let l_txt = format!("{l_idx:04} {}", left_lines[l_idx % left_lines.len()]);
                let r_txt = format!("{r_idx:04} {}", right_lines[r_idx % right_lines.len()]);
                let _ = write!(
                    s,
                    "\x1b[{};1H\x1b[36m{:<49}\x1b[0m│\x1b[33m{:<50}\x1b[0m",
                    r + 1,
                    &l_txt[..l_txt.len().min(49)],
                    &r_txt[..r_txt.len().min(50)],
                );
            }
            let _ = write!(s, "\x1b[26;1H\x1b[7m{: <100}\x1b[0m", " [0] tmux dual-pane ");
            s.into_bytes()
        };

        // Frame 1
        let f1 = build_tmux(20, 40);
        engine.feed_pty_output(&f1);
        plain_baseline.feed_pty_output(&f1);
        local_tty.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));
        let _ = plain_baseline.render_diff().unwrap();
        assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());

        // Frame 2: Left pane scrolls UP by 5 (`dy=-5`) while right pane scrolls DOWN by 3 (`dy=+3`)!
        let f2 = build_tmux(25, 37);
        engine.feed_pty_output(&f2);
        plain_baseline.feed_pty_output(&f2);
        let mf2 = engine.render_motion_frame().unwrap();
        let plain2 = plain_baseline.render_diff().unwrap();

        assert!(
            mf2.block_copies
                .iter()
                .any(|op| op.dst_col < 49 && op.src_row == op.dst_row + 5),
            "expected left-pane dy=-5 copy, got {:?}",
            mf2.block_copies
        );
        assert!(
            mf2.block_copies
                .iter()
                .any(|op| op.dst_col >= 50 && op.dst_row == op.src_row + 3),
            "expected right-pane dy=+3 copy, got {:?}",
            mf2.block_copies
        );
        assert!(
            mf2.encoded_len() * 3 < plain2.len(),
            "dual-pane motion ({}) must be <1/3 of plain ({})",
            mf2.encoded_len(),
            plain2.len()
        );
        local_tty.feed(&decoder.decode_bytes(&mf2.encode()).unwrap());
        assert_snapshots_equal(&engine.mirror().snapshot(), decoder.snapshot());
        assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());

        // Frame 3: Adversarial single-cell edit -> zero false BlockCopyOps!
        engine.feed_pty_output(b"\x1b[1;1HX");
        let mf3 = engine.render_motion_frame().unwrap();
        assert!(
            mf3.block_copies.is_empty(),
            "single-cell edit must emit zero false ops, got {:?}",
            mf3.block_copies
        );
        local_tty.feed(&decoder.decode(&mf3));
        assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());
    }

    #[test]
    fn floating_tui_dialog_diagonal_shift_with_live_counter_single_block_copy() {
        let dims = size(80, 24);
        let mut engine = ScreenDiffEngine::new(dims);
        let mut plain_baseline = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut local_tty = TerminalMirror::new(dims);

        let draw_box = |col: usize, row: usize, counter: u32| -> Vec<u8> {
            let mut s = String::with_capacity(1024);
            s.push_str("\x1b[0m\x1b[2J");
            let lines = [
                "┌──────────────────────────┐".to_owned(),
                "│  OxSSH Transfer Monitor  │".to_owned(),
                "├──────────────────────────┤".to_owned(),
                "│ Stream: quic-0rtt-active │".to_owned(),
                format!("│ Packets: {counter:06}  OK      │"),
                "│ Cipher: ML-KEM-768+GCM   │".to_owned(),
                "│ [ Esc: Close ] [ Space ] │".to_owned(),
                "└──────────────────────────┘".to_owned(),
            ];
            for (i, line) in lines.iter().enumerate() {
                let _ = write!(
                    s,
                    "\x1b[{};{}H\x1b[1;37;44m{line}\x1b[0m",
                    row + i + 1,
                    col + 1
                );
            }
            s.into_bytes()
        };

        let f1 = draw_box(5, 2, 1041);
        engine.feed_pty_output(&f1);
        plain_baseline.feed_pty_output(&f1);
        local_tty.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));
        let _ = plain_baseline.render_diff().unwrap();
        assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());

        // Move diagonally by (dx=+10, dy=+3) while ticking counter 001041 -> 001042.
        let f2 = draw_box(15, 5, 1042);
        engine.feed_pty_output(&f2);
        plain_baseline.feed_pty_output(&f2);

        let mf2 = engine.render_motion_frame().unwrap();
        let wire_motion = mf2.encode();
        let plain_diff = plain_baseline.render_diff().unwrap();

        assert_eq!(
            mf2.block_copies.len(),
            1,
            "floating diagonal box should merge into a single BlockCopyOp, got {:?}",
            mf2.block_copies
        );
        let op = mf2.block_copies[0];
        assert_eq!(op.dst_col as i32 - op.src_col as i32, 10);
        assert_eq!(op.dst_row as i32 - op.src_row as i32, 3);
        assert!(op.width >= 26 && op.height >= 7, "expected full box rect, got {op:?}");
        assert!(
            wire_motion.len() < plain_diff.len(),
            "diagonal motion frame ({}) must beat plain diff ({})",
            wire_motion.len(),
            plain_diff.len()
        );

        local_tty.feed(&decoder.decode_bytes(&wire_motion).unwrap());
        assert_snapshots_equal(&engine.mirror().snapshot(), decoder.snapshot());
        assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());
    }

    #[test]
    fn screen_diff_preserves_all_queries_osc_dcs_apc_bel_and_custom_modes_end_to_end() {
        let dims = WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let mut engine = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);

        // 1. Combined grid + OSC 52 + OSC 11 query + DCS Sixel + APC Kitty + custom private modes.
        let pty_frame1 = concat!(
            "\x1b[2J\x1b[HHello \x1b[?1016;2031;2048h\x1b[>4;2m",
            "\x1b]11;?\x07\x1b]52;c;aGVsbG8=\x1b\\",
            "\x1bPq#0;2;0;0;0#0!4~\x1b\\",
            "\x1b_Ga=T,f=24;AAAA\x1b\\",
            "\x1b[6n\x07",
        );
        engine.feed_pty_output(pty_frame1.as_bytes());
        let mf1 = engine.render_motion_frame().expect("frame 1");
        let wire1 = mf1.encode();
        assert_eq!(wire1.len(), mf1.encoded_len());
        let decoded_frame1 = MotionDiffFrame::decode(&wire1).expect("decode frame 1");
        assert_eq!(decoded_frame1, mf1);

        let local1 = decoder.decode_bytes(&wire1).expect("render frame 1");
        let text1 = String::from_utf8_lossy(&local1);
        for seq in [
            "\x1b[?1016h",
            "\x1b[?2031h",
            "\x1b[?2048h",
            "\x1b[>4;2m",
            "\x1b]11;?\x07",
            "\x1b]52;c;aGVsbG8=\x1b\\",
            "\x1bPq#0;2;0;0;0#0!4~\x1b\\",
            "\x1b_Ga=T,f=24;AAAA\x1b\\",
            "\x1b[6n",
            "\x07",
        ] {
            assert!(
                text1.contains(seq),
                "expected passthrough sequence {seq:?} in local output {text1:?}"
            );
        }
        // Passthrough MUST appear AFTER SYNC_OUTPUT_END so cursor position is updated first!
        let sync_end_pos = text1.find("\x1b[?2026l").expect("sync end");
        let cpr_pos = text1.find("\x1b[6n").expect("cpr");
        assert!(cpr_pos > sync_end_pos);

        // 2. Pure query frame with ZERO visible cell change MUST still emit a frame!
        engine.feed_pty_output(b"\x1b[c\x1b[>q\x1b[?2048$p\x1b[18t");
        let mf2 = engine
            .render_motion_frame()
            .expect("query-only frame must not be dropped");
        let local2 = decoder.decode_bytes(&mf2.encode()).expect("render frame 2");
        let text2 = String::from_utf8_lossy(&local2);
        assert!(text2.contains("\x1b[c"));
        assert!(text2.contains("\x1b[>q"));
        assert!(text2.contains("\x1b[?2048$p"));
        assert!(text2.contains("\x1b[18t"));

        // 3. Reconnect full resync MUST restore active custom modes & modifyOtherKeys!
        let resync = engine.render_full_resync_motion_frame();
        let mut decoder2 = ClientScreenDecoder::new(dims);
        let local3 = decoder2
            .decode_bytes(&resync.encode())
            .expect("render resync");
        let text3 = String::from_utf8_lossy(&local3);
        assert!(text3.contains("\x1b[?1016h"));
        assert!(text3.contains("\x1b[?2031h"));
        assert!(text3.contains("\x1b[?2048h"));
        assert!(text3.contains("\x1b[>4;2m"));
    }

    #[test]
    fn overlay_over_fast_scrolling_primary_tree_leaves_zero_scrollback_corruption_and_lossless_restore()
    {
        use crate::diff::ScreenDiffEngine;
        use crate::snapshot::TerminalMirror;

        let dims = WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let mut engine = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut client_term = TerminalMirror::new(dims);
        let mut control_term = TerminalMirror::new(dims);

        // Initial 30 lines of tree-like output filling viewport + initial scrollback.
        let mut init_pty = String::new();
        for i in 0..30 {
            init_pty.push_str(&format!("├── dir_{i:03}/file_{i:03}.rs\r\n"));
        }
        engine.feed_pty_output(init_pty.as_bytes());
        control_term.feed(init_pty.as_bytes());
        let f0 = engine.render_motion_frame().expect("initial frame");
        let a0 = decoder.decode(&f0);
        client_term.feed(&a0);
        assert_eq!(client_term.snapshot(), control_term.snapshot());

        // Open draggable StatsHud floating overlay on top of live primary terminal!
        let hud = FloatingOverlay {
            kind: OverlayKind::StatsHud,
            title: "OxSSH Stats".into(),
            lines: vec![
                "Proto: QuicOxSSH (oxssh/1)".into(),
                "Path1: UDP 18ms | drop=0".into(),
                "Feat:  diff=on pred=auto".into(),
            ],
            footer: Some("Drag | [x] or ~S".into()),
            compact_line: Some("QuicOxSSH UDP 18ms".into()),
            anchor: None,
        };
        let open_ansi = decoder.show_overlay(hud.clone(), None);
        assert!(
            !String::from_utf8_lossy(&open_ansi).contains("\x1b[2J"),
            "opening overlay must NEVER emit screen clear CSI 2J"
        );
        client_term.feed(&open_ansi);
        let initial_rect = decoder.active_overlay_rect_screen().expect("active rect");
        assert!(client_term.snapshot().row_text(initial_rect.row).contains("OxSSH Stats"));

        // Stream 60 fast-scrolling tree lines across 12 frames while dragging HUD mid-stream!
        for batch in 0..12 {
            let mut chunk = String::new();
            for j in 0..5 {
                let idx = 30 + batch * 5 + j;
                chunk.push_str(&format!("│   ├── fast_tree_line_{idx:03}_payload\r\n"));
            }
            engine.feed_pty_output(chunk.as_bytes());
            control_term.feed(chunk.as_bytes());
            let frame = engine.render_motion_frame().expect("scroll frame");
            let ansi = decoder.decode(&frame);
            assert!(
                !String::from_utf8_lossy(&ansi).contains("\x1b[2J"),
                "scrolling behind overlay must NEVER emit CSI 2J"
            );
            client_term.feed(&ansi);

            // Overlay stays visually pinned at the exact same location while background scrolls!
            let cur_rect = decoder.active_overlay_rect_screen().expect("rect after scroll");
            assert_eq!(cur_rect.row, initial_rect.row);
            assert!(client_term.snapshot().row_text(cur_rect.row).contains("OxSSH Stats"));

            // Background outside the overlay updates live!
            let bottom_bg = client_term.snapshot().row_text(22);
            assert!(
                bottom_bg.contains("fast_tree_line_"),
                "background below overlay must keep rendering live: {bottom_bg:?}"
            );

            // Drag the HUD mid-scroll on batch 5!
            if batch == 5 {
                let drag_ansi = decoder.move_overlay_to(10, 4);
                assert!(!String::from_utf8_lossy(&drag_ansi).contains("\x1b[2J"));
                client_term.feed(&drag_ansi);
                let moved = decoder.active_overlay_rect_screen().expect("moved rect");
                assert_eq!((moved.col, moved.row), (10, 4));
                assert!(client_term.snapshot().row_text(4).contains("OxSSH Stats"));
                // Move back to original row for remaining loop assertion simplicity.
                let drag_back = decoder.move_overlay_to(initial_rect.col, initial_rect.row);
                client_term.feed(&drag_back);
            }
        }

        // Dismiss overlay and verify client terminal is 100% BIT-FOR-BIT IDENTICAL to control
        // (both visible grid + cursor + modes AND every single native scrollback history line)!
        let close_ansi = decoder.dismiss_overlay();
        assert!(!String::from_utf8_lossy(&close_ansi).contains("\x1b[2J"));
        client_term.feed(&close_ansi);

        assert_eq!(
            client_term.snapshot(),
            control_term.snapshot(),
            "visible grid, colors, cursor, and modes must be 100% identical after dismiss"
        );
        assert_eq!(
            client_term.history_size(),
            control_term.history_size(),
            "native scrollback line count must match control exactly"
        );
        for above in 1..=control_term.history_size() {
            let got = client_term.scrollback_row_cells(above).expect("client scrollback");
            let exp = control_term.scrollback_row_cells(above).expect("control scrollback");
            let got_text: String = got.iter().map(|c| c.ch).collect();
            let exp_text: String = exp.iter().map(|c| c.ch).collect();
            assert_eq!(
                got_text, exp_text,
                "native scrollback line -{above} corrupted by overlay!"
            );
        }
    }

    #[test]
    fn overlay_over_live_alt_screen_renders_background_through_and_restores_losslessly() {
        use crate::diff::ScreenDiffEngine;
        use crate::snapshot::TerminalMirror;

        let dims = WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let mut engine = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut client_term = TerminalMirror::new(dims);
        let mut control_term = TerminalMirror::new(dims);

        // Enter alt-screen (like btop) with SGR mouse tracking enabled.
        let pty1 = b"\x1b[?1049h\x1b[?1002h\x1b[?1006h\x1b[2J\x1b[1;1HCPU: 10%   \x1b[24;1HFOOTER_V1";
        engine.feed_pty_output(pty1);
        control_term.feed(pty1);
        client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

        // Open centered HelpModal (`~?`).
        let modal = FloatingOverlay {
            kind: OverlayKind::HelpModal,
            title: "OxSSH Help".into(),
            lines: vec![
                "Protocol: QuicOxSSH".into(),
                "~. - disconnect".into(),
                "~S - stats HUD".into(),
            ],
            footer: Some("Press any key".into()),
            compact_line: None,
            anchor: None,
        };
        client_term.feed(&decoder.show_overlay(modal, None));
        let rect = decoder.active_overlay_rect_screen().expect("modal rect");
        assert!(rect.row > 2 && rect.row + rect.height < 22);

        // Update both visible background (row 1 & row 24) AND cells hidden under the popup!
        let hidden_row = rect.row + 1;
        let pty2 = format!(
            "\x1b[1;1HCPU: 87%   \x1b[{};{}HHIDDEN_UPDATED\x1b[24;1HFOOTER_V2",
            hidden_row + 1,
            rect.col + 3
        );
        engine.feed_pty_output(pty2.as_bytes());
        control_term.feed(pty2.as_bytes());
        client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

        // Background outside modal rendered live while modal stayed intact!
        assert!(client_term.snapshot().row_text(0).contains("CPU: 87%"));
        assert!(client_term.snapshot().row_text(23).contains("FOOTER_V2"));
        assert!(client_term.snapshot().row_text(rect.row).contains("OxSSH Help"));

        // Dismiss modal -> hidden update underneath appears cleanly and modes match 100%!
        client_term.feed(&decoder.dismiss_overlay());
        assert_eq!(client_term.snapshot(), control_term.snapshot());
        assert!(client_term.snapshot().row_text(hidden_row).contains("HIDDEN_UPDATED"));
        assert!(client_term.snapshot().modes.mouse_drag);
        assert!(client_term.snapshot().modes.sgr_mouse);
    }

    #[test]
    fn overlay_on_partially_filled_primary_screen_scrolls_up_preserving_pre_ssh_and_visual_anchor()
    {
        use crate::diff::ScreenDiffEngine;
        use crate::snapshot::TerminalMirror;

        let dims = WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let mut engine = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut client_term = TerminalMirror::new(dims);
        let mut control_term = TerminalMirror::new(dims);

        // Pre-SSH local terminal content on rows 0..10.
        let mut pre_ssh = String::new();
        for i in 0..10 {
            pre_ssh.push_str(&format!("LOCAL_PRE_SSH_{i:02}\r\n"));
        }
        client_term.feed(pre_ssh.as_bytes());
        control_term.feed(pre_ssh.as_bytes());

        // SSH connects and prints 10 lines (now cursor is at real row 20, pre-SSH still on 0..10).
        let mut ssh1 = String::new();
        for i in 0..10 {
            ssh1.push_str(&format!("SSH_INIT_{i:02}\r\n"));
        }
        engine.feed_pty_output(ssh1.as_bytes());
        control_term.feed(ssh1.as_bytes());
        client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

        // Open StatsHud calibrated with real CPR cursor row = 20 (`screen_row_offset = 10`).
        let hud = FloatingOverlay {
            kind: OverlayKind::StatsHud,
            title: "OxSSH Stats".into(),
            lines: vec![
                "Proto: QuicOxSSH".into(),
                "Path1: UDP 12ms".into(),
            ],
            footer: Some("[x]".into()),
            compact_line: Some("UDP 12ms".into()),
            anchor: None,
        };
        client_term.feed(&decoder.show_overlay(hud, Some(20)));
        // Pre-SSH lines above row 10 MUST be completely untouched!
        for i in 0..10 {
            assert!(
                client_term.snapshot().row_text(i).contains(&format!("LOCAL_PRE_SSH_{i:02}")),
                "pre-SSH row {i} must not be overwritten by overlay"
            );
        }

        // Now print 20 scrolling lines pushing pre-SSH lines + initial SSH lines into scrollback!
        for k in 0..20 {
            let line = format!("SSH_SCROLL_{k:02}\r\n");
            engine.feed_pty_output(line.as_bytes());
            control_term.feed(line.as_bytes());
            let ansi = decoder.decode(&engine.render_motion_frame().unwrap());
            assert!(!String::from_utf8_lossy(&ansi).contains("\x1b[2J"));
            client_term.feed(&ansi);
        }

        // Dismiss -> 100% identical to control (both visible screen and ALL scrollback lines
        // including LOCAL_PRE_SSH_00..09 and SSH_INIT_00..09)!
        client_term.feed(&decoder.dismiss_overlay());
        assert_eq!(client_term.snapshot(), control_term.snapshot());
        assert_eq!(client_term.history_size(), control_term.history_size());
        for above in 1..=control_term.history_size() {
            let got: String = client_term
                .scrollback_row_cells(above)
                .unwrap()
                .iter()
                .map(|c| c.ch)
                .collect();
            let exp: String = control_term
                .scrollback_row_cells(above)
                .unwrap()
                .iter()
                .map(|c| c.ch)
                .collect();
            assert_eq!(got, exp, "scrollback -{above} mismatch after partial-primary scroll");
        }
    }
}
