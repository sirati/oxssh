use super::*;

impl BoundedObjectSpool {
    pub(super) fn decode_contiguous_zstd(&mut self, obj_id: u64, compressed: &[u8]) -> Result<()> {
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

    pub(super) fn ensure_ram_headroom(
        &mut self,
        needed: u64,
        prefer_keep: Option<u64>,
    ) -> Result<()> {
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

    pub(super) fn spill_object_to_disk(&mut self, obj_id: u64) -> Result<()> {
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

    pub(super) fn spill_pending_compressed_to_disk(&mut self, obj_id: u64) -> Result<()> {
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
}
