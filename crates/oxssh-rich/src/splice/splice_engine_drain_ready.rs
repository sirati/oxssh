use super::*;

impl SpliceEngine {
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

    pub(super) fn record_splice_completion(&mut self, obj_id: u64, total_len: u64) {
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
