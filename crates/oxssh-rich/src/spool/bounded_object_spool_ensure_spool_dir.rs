use super::*;

impl BoundedObjectSpool {
    pub(super) fn ensure_spool_dir(&mut self) -> Result<PathBuf> {
        if let Some(dir) = &self.spool_dir {
            return Ok(dir.clone());
        }

        let parent = self
            .config
            .spool_parent_dir
            .clone()
            .unwrap_or_else(std::env::temp_dir);
        if !parent.exists() {
            std::fs::create_dir_all(&parent)?;
        }

        let pid = std::process::id();
        for attempt in 0..32u32 {
            let seq = SPOOL_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let now_ns = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let mut hasher = blake3::Hasher::new();
            hasher.update(&pid.to_le_bytes());
            hasher.update(&seq.to_le_bytes());
            hasher.update(&now_ns.to_le_bytes());
            hasher.update(&attempt.to_le_bytes());
            let hash = hasher.finalize();
            let suffix = &hash.to_hex()[..16];
            let candidate = parent.join(format!("oxssh-rich-spool-{pid}-{suffix}"));

            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => {
                    self.spool_dir = Some(candidate.clone());
                    return Ok(candidate);
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(RichError::Io(err)),
            }
        }

        Err(RichError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique private spool directory",
        )))
    }

    pub(super) fn purge_and_mark_failed(&mut self, obj_id: u64) {
        if let Some(obj) = self.objects.get_mut(&obj_id) {
            let old_ram = obj.total_ram_bytes();
            let old_disk = obj.total_disk_bytes();
            obj.storage = ObjectStorage::Ram(RamExtents::default());
            obj.logical_ranges = IntervalSet::default();
            if let Some(z) = obj.zstd_state.as_mut() {
                z.pending_compressed.clear();
            }
            obj.zstd_state = None;
            obj.finalized = None;
            obj.failed = true;
            self.ram_used_bytes = self.ram_used_bytes.saturating_sub(old_ram);
            self.disk_used_bytes = self.disk_used_bytes.saturating_sub(old_disk);
        }
    }
}

impl Drop for BoundedObjectSpool {
    fn drop(&mut self) {
        // Close and unlink all spilled object files before removing the spool directory.
        self.objects.clear();
        self.ram_used_bytes = 0;
        self.disk_used_bytes = 0;
        if let Some(dir) = self.spool_dir.take() {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
