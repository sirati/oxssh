use super::*;

impl BoundedObjectSpool {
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
    pub(super) fn check_extent_limits(&self) -> Result<bool> {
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
}
