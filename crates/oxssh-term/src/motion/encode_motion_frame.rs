use super::*;

pub(super) fn valid_dimensions(cols: u16, rows: u16) -> bool {
    (1..=MAX_SCREEN_AXIS).contains(&cols)
        && (1..=MAX_SCREEN_AXIS).contains(&rows)
        && usize::from(cols) * usize::from(rows) <= MAX_SCREEN_CELLS
}

pub(super) fn scrollback_limit(cols: usize) -> usize {
    (MAX_SCREEN_CELLS / cols.max(1)).min(16_384)
}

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
