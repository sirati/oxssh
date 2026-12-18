//! Byte-offset-indexed bounded output ring buffer and bounded zstd compression
//! helpers for persistent OxSSH sessions.
//!
//! Zero locks, zero `unsafe` code.

use std::collections::VecDeque;
use std::io::{Cursor, Read};

use oxssh_core::{DEFAULT_SESSION_RING_BYTES, MAX_FRAME_BYTES, OxError, Result};

/// Default zstd compression level balancing CPU cost and terminal output ratio.
pub const DEFAULT_ZSTD_LEVEL: i32 = 3;

/// Default maximum decompressed output size enforced against zip-bomb payloads.
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = MAX_FRAME_BYTES;

/// Byte-offset-indexed bounded ring buffer for session output replay.
///
/// Tracks two monotonically increasing byte offsets:
/// - `base_offset`: offset of the oldest byte still retained in the ring.
/// - `next_offset`: offset of the next byte to be pushed (`base_offset + len`).
///
/// When total buffered bytes would exceed `capacity`, the oldest bytes are
/// evicted and `base_offset` advances accordingly. Reattaching clients supply
/// their `last_acked_offset` to [`OutputRingBuffer::slice_from`] to obtain an
/// exact byte replay or a truncation indicator when output exceeded capacity.
#[derive(Debug, Clone)]
pub struct OutputRingBuffer {
    buf: VecDeque<u8>,
    capacity: usize,
    base_offset: u64,
    next_offset: u64,
}

impl Default for OutputRingBuffer {
    fn default() -> Self {
        Self::with_default_capacity()
    }
}

impl OutputRingBuffer {
    /// Create a new ring buffer retaining at most `capacity` most-recent bytes.
    pub fn new(capacity: usize) -> Self {
        // Reserve lazily so idle sessions do not immediately commit full ring memory.
        let initial_cap = capacity.min(16 * 1024);
        Self {
            buf: VecDeque::with_capacity(initial_cap),
            capacity,
            base_offset: 0,
            next_offset: 0,
        }
    }

    /// Create a new ring buffer with `DEFAULT_SESSION_RING_BYTES` (2 MiB).
    pub fn with_default_capacity() -> Self {
        Self::new(DEFAULT_SESSION_RING_BYTES)
    }

    /// Maximum number of bytes retained before oldest bytes are evicted.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Number of bytes currently retained in the ring.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` if no bytes are currently buffered.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Byte offset of the oldest retained byte (or `next_offset` when empty).
    pub fn base_offset(&self) -> u64 {
        self.base_offset
    }

    /// Byte offset that will be assigned to the next pushed byte.
    pub fn next_offset(&self) -> u64 {
        self.next_offset
    }

    /// Append `data` to the ring, evicting oldest bytes if over capacity.
    ///
    /// Returns the starting byte offset assigned to `data`.
    pub fn push(&mut self, data: &[u8]) -> u64 {
        let start = self.next_offset;
        if data.is_empty() {
            return start;
        }

        self.next_offset = self.next_offset.saturating_add(data.len() as u64);

        if self.capacity == 0 {
            self.buf.clear();
            self.base_offset = self.next_offset;
            return start;
        }

        if data.len() >= self.capacity {
            self.buf.clear();
            let keep = &data[data.len() - self.capacity..];
            self.buf.extend(keep);
            self.base_offset = self.next_offset.saturating_sub(self.buf.len() as u64);
        } else {
            let overflow = (self.buf.len() + data.len()).saturating_sub(self.capacity);
            if overflow > 0 {
                self.buf.drain(..overflow);
                self.base_offset = self.base_offset.saturating_add(overflow as u64);
            }
            self.buf.extend(data);
        }

        debug_assert_eq!(
            self.base_offset.saturating_add(self.buf.len() as u64),
            self.next_offset
        );
        start
    }

    /// Slice all retained bytes starting from `from_offset`.
    ///
    /// Returns `(actual_replay_start, truncated, bytes)`:
    /// - If `from_offset < base_offset`, some missed output was evicted:
    ///   `actual_replay_start == base_offset`, `truncated == true`, and `bytes`
    ///   contains the entire retained ring.
    /// - If `base_offset <= from_offset <= next_offset`, exact replay is
    ///   possible: `actual_replay_start == from_offset`, `truncated == false`,
    ///   and `bytes` contains the exact bytes `[from_offset, next_offset)`.
    /// - If `from_offset > next_offset`, returns `(next_offset, false, Vec::new())`.
    pub fn slice_from(&self, from_offset: u64) -> (u64, bool, Vec<u8>) {
        self.slice_from_max(from_offset, usize::MAX)
    }

    /// Like [`OutputRingBuffer::slice_from`], but caps the returned byte slice
    /// to at most `max_bytes`.
    pub fn slice_from_max(&self, from_offset: u64, max_bytes: usize) -> (u64, bool, Vec<u8>) {
        if from_offset >= self.next_offset {
            return (self.next_offset, false, Vec::new());
        }

        let (actual_start, truncated) = if from_offset < self.base_offset {
            (self.base_offset, true)
        } else {
            (from_offset, false)
        };

        let skip = (actual_start - self.base_offset) as usize;
        let available = self.buf.len().saturating_sub(skip);
        let to_copy = available.min(max_bytes);
        if to_copy == 0 {
            return (actual_start, truncated, Vec::new());
        }

        let mut out = Vec::with_capacity(to_copy);
        let (s1, s2) = self.buf.as_slices();
        if skip < s1.len() {
            let take1 = (s1.len() - skip).min(to_copy);
            out.extend_from_slice(&s1[skip..skip + take1]);
            let rem = to_copy - take1;
            if rem > 0 {
                out.extend_from_slice(&s2[..rem]);
            }
        } else {
            let skip2 = skip - s1.len();
            out.extend_from_slice(&s2[skip2..skip2 + to_copy]);
        }

        (actual_start, truncated, out)
    }

    /// Drop all retained bytes while keeping `next_offset` monotonic.
    pub fn clear(&mut self) {
        self.buf.clear();
        self.base_offset = self.next_offset;
    }
}

/// Compress session output bytes using zstd at [`DEFAULT_ZSTD_LEVEL`].
pub fn compress_output(data: &[u8]) -> Result<Vec<u8>> {
    compress_output_with_level(data, DEFAULT_ZSTD_LEVEL)
}

/// Compress session output bytes using zstd at an explicit compression level.
pub fn compress_output_with_level(data: &[u8], level: i32) -> Result<Vec<u8>> {
    zstd::stream::encode_all(Cursor::new(data), level)
        .map_err(|err| OxError::Protocol(format!("zstd compression failed: {err}")))
}

/// Decompress a zstd-compressed output payload while enforcing a hard upper
/// bound `max_decompressed_bytes` to prevent zip-bomb memory exhaustion.
pub fn decompress_output(compressed: &[u8], max_decompressed_bytes: usize) -> Result<Vec<u8>> {
    let mut decoder = zstd::stream::read::Decoder::new(Cursor::new(compressed))
        .map_err(|err| OxError::Protocol(format!("zstd decoder init failed: {err}")))?;

    let mut out = Vec::with_capacity(compressed.len().min(max_decompressed_bytes).min(64 * 1024));
    let mut chunk = [0u8; 8192];

    loop {
        let n = decoder
            .read(&mut chunk)
            .map_err(|err| OxError::Protocol(format!("zstd decompression failed: {err}")))?;
        if n == 0 {
            break;
        }
        let next_len = out.len().saturating_add(n);
        if next_len > max_decompressed_bytes {
            return Err(OxError::FrameTooLarge {
                actual: next_len,
                max: max_decompressed_bytes,
            });
        }
        out.extend_from_slice(&chunk[..n]);
    }

    Ok(out)
}

/// Compress `data` with zstd only when `data.len() >= min_len` and compression
/// produces a strictly smaller payload. Returns `(compressed_zstd, payload)`.
pub fn maybe_compress_output(data: &[u8], min_len: usize) -> (bool, Vec<u8>) {
    if data.len() >= min_len
        && let Ok(compressed) = compress_output(data)
        && compressed.len() < data.len()
    {
        return (true, compressed);
    }
    (false, data.to_vec())
}

#[cfg(test)]
mod tests;
