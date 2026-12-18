use super::*;

impl RangePipeline {
    pub(in super::super::super) fn is_empty(&self) -> bool {
        self.workers.is_empty()
    }

    pub(in super::super::super) fn has_capacity(&self) -> bool {
        self.driver
            .as_ref()
            .is_none_or(|driver| self.active.len() < driver.pipeline_depth())
    }

    /// Return false for a control barrier or a dependent batch. The caller
    /// keeps that packet at the head of the queue until it can be admitted.
    pub(in super::super::super) fn dispatch(
        &mut self,
        state: &mut SftpSessionState<'_>,
        ty: u8,
        payload: &[u8],
        writer: &mut PacketWriter,
    ) -> Result<bool> {
        if ty != SSH_FXP_EXTENDED {
            return Ok(false);
        }
        let mut cur = WireReader::new(payload);
        let Ok(id) = cur.read_u32() else {
            return Ok(false);
        };
        if cur.read_bytes().ok() != Some(RANGES_V3.as_bytes()) {
            return Ok(false);
        }
        if self.driver.is_none() {
            let Some(driver) = state.driver.filter(|d| pipeline_depth(d) > 1) else {
                return Ok(false);
            };
            // Only start the demultiplexer once the client actually selects
            // v3. From here on no v2 receive may compete for its datagrams.
            self.driver = Some(driver.pipeline(pipeline_depth(driver)));
            state.driver = None;
        }
        let driver = self.driver.as_ref().expect("activated above");
        if self.active.contains_key(&id) {
            return Err(OxError::Protocol(
                "duplicate SFTP pipeline transfer id".into(),
            ));
        }
        let batch = match Batch::parse(state, driver, &mut cur) {
            Ok(b) => b,
            Err(e) => {
                let (ty, body) = status_reply(id, e.code, &e.message);
                writer.enqueue(ty, &body)?;
                return Ok(true);
            }
        };
        if !self.has_capacity() || self.active.values().any(|prev| prev.conflicts(&batch)) {
            return Ok(false);
        }
        let upload = batch.upload;
        self.active.insert(
            id,
            Active {
                file: batch.file.clone(),
                writes: if upload {
                    batch.ranges.clone()
                } else {
                    Vec::new()
                },
            },
        );
        tracing::debug!(
            direction = if upload { "put" } else { "get" },
            in_flight = self.active.len(),
            "SFTP range pipeline"
        );
        let driver = driver.clone();
        self.workers.spawn(async move {
            let reply = batch.execute(&driver, id).await.map_err(protocol)?;
            if upload || reply.eof_only {
                let mut out = BytesMut::with_capacity(reply.data.len());
                out.put_u32(id);
                out.extend_from_slice(&reply.data[SFTP_BULK_TOKEN_LEN..]);
                Ok((id, Progress::Inline(out)))
            } else {
                Ok((id, Progress::DownloadReady(reply.data)))
            }
        });
        Ok(true)
    }

    pub(in super::super::super) async fn complete(&mut self) -> Result<Option<BytesMut>> {
        let (id, reply) = self
            .workers
            .join_next()
            .await
            .expect("non-empty pipeline")
            .map_err(|e| OxError::Protocol(format!("SFTP range worker failed: {e}")))??;
        match reply {
            Progress::DownloadReady(data) => {
                // Start sending immediately and queue the id-only primary
                // reply in the same turn. Keep the slot until CommitAck.
                let driver = self.driver.as_ref().expect("active pipeline").clone();
                self.workers.spawn(async move {
                    send_download(&driver, id, data.into()).await?;
                    Ok((id, Progress::DownloadSent))
                });
                Ok(Some(BytesMut::from(&id.to_be_bytes()[..])))
            }
            Progress::Inline(body) => {
                self.active.remove(&id);
                Ok(Some(body))
            }
            Progress::DownloadSent => {
                self.active.remove(&id);
                Ok(None)
            }
        }
    }
}
