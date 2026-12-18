use super::*;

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
}
