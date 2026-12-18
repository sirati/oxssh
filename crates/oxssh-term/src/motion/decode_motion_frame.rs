use super::*;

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
        return Err(MotionCodecError::TrailingBytes(
            bytes.len() - expected_total,
        ));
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
