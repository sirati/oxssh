use super::*;

impl SpliceEngine {
    /// Create a new `SpliceEngine` with the given spool configuration.
    pub fn new(config: SpoolConfig) -> Result<Self> {
        Ok(Self {
            spool: BoundedObjectSpool::new(config)?,
            queue: VecDeque::new(),
            objects: BTreeMap::new(),
            input_closed: false,
            last_batch_hint: None,
        })
    }

    /// Borrow the underlying [`BoundedObjectSpool`].
    pub fn spool(&self) -> &BoundedObjectSpool {
        &self.spool
    }

    /// Snapshot of current RAM and disk spool usage.
    pub fn spool_stats(&self) -> SpoolStats {
        self.spool.stats()
    }

    /// Number of queued ordered output operations (`StreamData` + `Splice`).
    pub fn pending_queue_len(&self) -> usize {
        self.queue.len()
    }

    /// Reclaim no-longer-referenced object IDs in long-lived command sessions.
    /// Once the caller forgets a released ID, it may be reused by an application.
    pub fn prune_released(&mut self) {
        self.objects
            .retain(|_, meta| !meta.released || meta.pending_splices != 0);
    }

    /// Most recent `(remaining_objects, remaining_bytes)` from a `BatchHint` record.
    pub fn last_batch_hint(&self) -> Option<(u64, u64)> {
        self.last_batch_hint
    }

    /// Returns `Some(obj_id)` if the head of the ordered output queue is currently
    /// waiting on `obj_id` to complete and verify.
    ///
    /// Transports can use this to boost repair priority for the blocking object.
    pub fn blocked_on_object(&self) -> Option<u64> {
        match self.queue.front() {
            Some(OutputOp::Splice { obj_id, .. }) => {
                let ready = self
                    .objects
                    .get(obj_id)
                    .is_some_and(|m| m.finalized.is_some() || m.failure.is_some());
                if ready { None } else { Some(*obj_id) }
            }
            _ => None,
        }
    }

    /// Returns `true` if `drain_ready` can immediately emit bytes or surface a terminal error.
    pub fn has_ready_output(&self) -> bool {
        match self.queue.front() {
            Some(OutputOp::StreamData(_)) => true,
            Some(OutputOp::Splice { obj_id, .. }) => self
                .objects
                .get(obj_id)
                .is_some_and(|m| m.finalized.is_some() || m.failure.is_some() || m.released),
            None => false,
        }
    }

    /// Declare a bulk object that will receive chunks and be spliced into the ordered stream.
    pub fn open_object(
        &mut self,
        obj_id: u64,
        total_len: Option<u64>,
        codec: ObjectCodec,
        deps: Vec<u64>,
    ) -> Result<()> {
        validate_dag_deps(obj_id, &deps)?;
        if let Some(meta) = self.objects.get(&obj_id)
            && meta.opened
        {
            return Err(RichError::ObjectAlreadyExists(obj_id));
        }

        self.spool.open_object(obj_id, total_len, codec)?;
        let meta = self.objects.entry(obj_id).or_default();
        meta.opened = true;
        Ok(())
    }

    /// Append ordered control/stream bytes to the output queue.
    pub fn push_stream_data(&mut self, bytes: Bytes) {
        if !bytes.is_empty() {
            self.queue.push_back(OutputOp::StreamData(bytes));
        }
    }

    /// Append an ordered `SPLICE` directive referencing `obj_id[offset..offset+len)`.
    pub fn push_splice(&mut self, obj_id: u64, offset: u64, len: u64) -> Result<()> {
        offset
            .checked_add(len)
            .ok_or_else(|| RichError::InvalidField("Splice offset + len overflows u64".into()))?;
        let meta = self.objects.entry(obj_id).or_default();
        if meta.released {
            return Err(RichError::ObjectNotFound(obj_id));
        }
        meta.pending_splices += 1;
        self.queue.push_back(OutputOp::Splice {
            obj_id,
            offset,
            len,
        });
        Ok(())
    }

    /// Feed a (possibly out-of-order) bulk data chunk for `obj_id` into the spool.
    pub fn feed_object_chunk(&mut self, obj_id: u64, offset: u64, bytes: Bytes) -> Result<()> {
        if let Some(meta) = self.objects.get(&obj_id)
            && let Some(fail) = &meta.failure
        {
            return Err(fail.to_error(obj_id));
        }
        match self.spool.write_at(obj_id, offset, bytes) {
            Ok(()) => Ok(()),
            Err(err) => {
                if let Some(failure) = ObjectFailure::from_error(&err) {
                    self.objects.entry(obj_id).or_default().failure = Some(failure);
                }
                Err(err)
            }
        }
    }

    /// Finalize `obj_id` and verify completeness, clean frame termination, length, and
    /// BLAKE3 digest.
    ///
    /// On a BLAKE3 mismatch or decompression failure, the object's stored bytes are
    /// purged and the failure is recorded so [`Self::drain_ready`] fails cleanly without
    /// ever emitting corrupt bytes.
    pub fn finish_object(
        &mut self,
        obj_id: u64,
        expected_blake3: Option<[u8; 32]>,
    ) -> Result<ObjectSummary> {
        if let Some(meta) = self.objects.get(&obj_id)
            && let Some(fail) = &meta.failure
        {
            return Err(fail.to_error(obj_id));
        }

        match self.spool.finish_object(obj_id, expected_blake3) {
            Ok(summary) => {
                let meta = self.objects.entry(obj_id).or_default();
                meta.finalized = Some(summary);
                if self.input_closed && meta.pending_splices == 0 && !meta.released {
                    self.spool.remove(obj_id);
                    meta.released = true;
                }
                Ok(summary)
            }
            Err(err) => {
                if let Some(failure) = ObjectFailure::from_error(&err) {
                    self.objects.entry(obj_id).or_default().failure = Some(failure);
                }
                Err(err)
            }
        }
    }

    /// Abort `obj_id`, immediately freeing its RAM/disk storage and causing any
    /// scheduled splice referencing it to return [`RichError::ObjectAborted`].
    pub fn abort_object(&mut self, obj_id: u64, reason: impl Into<String>) {
        self.spool.remove(obj_id);
        let meta = self.objects.entry(obj_id).or_default();
        meta.finalized = None;
        meta.released = true;
        meta.failure = Some(ObjectFailure::Aborted(reason.into()));
    }

    /// Apply a decoded App-to-`oxssh` [`RichRecord`] directly to this splice engine.
    pub fn apply_record(&mut self, record: RichRecord) -> Result<()> {
        match record {
            RichRecord::StreamData { bytes } => {
                self.push_stream_data(bytes);
                Ok(())
            }
            RichRecord::ObjOpen {
                obj_id,
                total_len,
                mode,
                codec,
                deps,
                ..
            } => {
                if mode != ObjectDeliveryMode::Splice {
                    return Err(RichError::ProtocolViolation(format!(
                        "SpliceEngine only accepts ObjectDeliveryMode::Splice (got {mode:?})"
                    )));
                }
                self.open_object(obj_id, total_len, codec, deps)
            }
            RichRecord::ObjData {
                obj_id,
                offset,
                bytes,
            } => self.feed_object_chunk(obj_id, offset, bytes),
            RichRecord::Splice {
                obj_id,
                offset,
                len,
            } => self.push_splice(obj_id, offset, len),
            RichRecord::ObjEnd { obj_id, blake3 } => {
                self.finish_object(obj_id, blake3)?;
                Ok(())
            }
            RichRecord::ObjAbort { obj_id, reason } => {
                self.abort_object(obj_id, reason);
                Ok(())
            }
            RichRecord::BatchHint {
                remaining_objects,
                remaining_bytes,
            } => {
                self.last_batch_hint = Some((remaining_objects, remaining_bytes));
                Ok(())
            }
            other => Err(RichError::ProtocolViolation(format!(
                "unsupported record for SpliceEngine: {}",
                other.kind_name()
            ))),
        }
    }

    /// Signal that no further `push_stream_data` or `push_splice` directives will arrive.
    /// Immediately releases any finalized objects with zero remaining queued splices.
    pub fn finish_input(&mut self) {
        self.input_closed = true;
        let to_release: Vec<u64> = self
            .objects
            .iter()
            .filter(|(_, m)| m.finalized.is_some() && m.pending_splices == 0 && !m.released)
            .map(|(&id, _)| id)
            .collect();
        for id in to_release {
            self.spool.remove(id);
            if let Some(m) = self.objects.get_mut(&id) {
                m.released = true;
            }
        }
    }

    /// Explicitly release a spooled object (for partial-splice callers that do not splice
    /// up to the object's final byte and have not called [`Self::finish_input`]).
    pub fn release_object(&mut self, obj_id: u64) -> bool {
        let removed = self.spool.remove(obj_id);
        if let Some(meta) = self.objects.get_mut(&obj_id) {
            meta.released = true;
        }
        removed
    }
}
