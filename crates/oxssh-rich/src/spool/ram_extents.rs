use super::*;

impl RamExtents {
    pub(super) fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    pub(super) fn insert(&mut self, offset: u64, data: Bytes) -> u64 {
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

    pub(super) fn read_range(&self, obj_id: u64, offset: u64, len: usize) -> Result<Bytes> {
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
    pub(super) fn discard_up_to(&mut self, cursor: u64) -> u64 {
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
    pub(super) fn take_at(&mut self, cursor: u64) -> (Option<Bytes>, u64) {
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
