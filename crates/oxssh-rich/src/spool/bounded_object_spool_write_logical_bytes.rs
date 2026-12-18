use super::*;

impl BoundedObjectSpool {
    pub(super) fn write_logical_bytes(
        &mut self,
        obj_id: u64,
        offset: u64,
        bytes: Bytes,
    ) -> Result<()> {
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

    pub(super) fn write_zstd_chunk(
        &mut self,
        obj_id: u64,
        offset: u64,
        bytes: Bytes,
    ) -> Result<()> {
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
}
