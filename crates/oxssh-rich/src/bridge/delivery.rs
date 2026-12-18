use super::*;

impl Delivery {
    pub fn new(config: crate::SpoolConfig) -> Result<Self> {
        Ok(Self {
            sequential: Default::default(),
            random: crate::BoundedObjectSpool::new(config)?,
        })
    }

    /// EOF must not silently truncate objects that have not been committed.
    pub fn finish(&self) -> Result<()> {
        if self.sequential.is_empty() && self.random.stats().object_count == 0 {
            Ok(())
        } else {
            Err(protocol("unfinished application object"))
        }
    }

    pub fn contains(&self, id: u64) -> bool {
        self.sequential.contains_key(&id) || self.random.contains(id)
    }

    pub async fn apply(&mut self, record: RichRecord, tx: &mpsc::Sender<RichFrame>) -> Result<()> {
        use RichRecord::*;
        let outgoing = match record {
            ObjOpen {
                obj_id,
                total_len,
                mode,
                prio,
                deps,
                ..
            } => {
                if self.contains(obj_id)
                    || self.sequential.len() + self.random.stats().object_count >= 1024
                {
                    return Err(protocol("duplicate or excessive delivery object"));
                }
                match mode {
                    crate::ObjectDeliveryMode::Splice => {
                        return Err(protocol("unexpected splice on delivery channel"));
                    }
                    crate::ObjectDeliveryMode::DeliverSeq => {
                        self.sequential
                            .insert(obj_id, (total_len, 0, blake3::Hasher::new()));
                    }
                    _ => self
                        .random
                        .open_object(obj_id, total_len, crate::ObjectCodec::Raw)?,
                }
                ObjIncoming {
                    obj_id,
                    total_len,
                    mode,
                    prio,
                    deps,
                }
            }
            ObjData {
                obj_id,
                offset,
                bytes,
            } => {
                if let Some((total, cursor, hasher)) = self.sequential.get_mut(&obj_id) {
                    let end = offset
                        .checked_add(bytes.len() as u64)
                        .ok_or_else(|| protocol("delivery offset overflow"))?;
                    if *cursor != offset || total.is_some_and(|t| t < end) {
                        return Err(protocol("non-contiguous or oversized sequential delivery"));
                    }
                    hasher.update(&bytes);
                    *cursor = end;
                    ObjData {
                        obj_id,
                        offset,
                        bytes,
                    }
                } else {
                    self.random.write_at(obj_id, offset, bytes)?;
                    return Ok(());
                }
            }
            ObjEnd { obj_id, blake3 } => {
                if let Some((total, cursor, hasher)) = self.sequential.remove(&obj_id) {
                    let hash = *hasher.finalize().as_bytes();
                    if total.is_some_and(|t| t != cursor) || blake3.is_some_and(|h| h != hash) {
                        return Err(protocol("delivery length or digest mismatch"));
                    }
                    ObjComplete {
                        obj_id,
                        total_len: cursor,
                        blake3: hash,
                    }
                } else {
                    let summary = self.random.finish_object(obj_id, blake3)?;
                    let mut offset = 0;
                    while offset < summary.total_len {
                        let bytes = self.random.read_range(
                            obj_id,
                            offset,
                            (summary.total_len - offset).min(128 * 1024),
                        )?;
                        let len = bytes.len() as u64;
                        tx.send(RichFrame::new(
                            0,
                            ObjData {
                                obj_id,
                                offset,
                                bytes,
                            },
                        ))
                        .await
                        .map_err(protocol)?;
                        offset += len;
                    }
                    self.random.remove(obj_id);
                    ObjComplete {
                        obj_id,
                        total_len: summary.total_len,
                        blake3: summary.blake3,
                    }
                }
            }
            ObjAbort { obj_id, reason } => {
                self.sequential.remove(&obj_id);
                self.random.remove(obj_id);
                ObjAbort { obj_id, reason }
            }
            Commit {
                obj_id,
                ok,
                message,
            } => ObjCommitted {
                obj_id,
                ok,
                message,
            },
            BatchHint { .. } | Credit { .. } => return Ok(()),
            _ => return Err(protocol("unexpected delivery frame")),
        };
        tx.send(RichFrame::new(0, outgoing))
            .await
            .map_err(protocol)?;
        Ok(())
    }
}
