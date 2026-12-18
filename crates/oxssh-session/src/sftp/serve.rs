use super::*;

impl InternalSftpServer {
    /// Construct and validate a new [`InternalSftpServer`].
    pub fn new(config: SftpConfig) -> Result<Self> {
        let canonical_jail = match config.root_jail {
            Some(ref jail) => {
                let canon = std::fs::canonicalize(jail)?;
                if !canon.is_dir() {
                    return Err(OxError::Config(format!(
                        "SFTP root_jail {} is not a directory",
                        canon.display()
                    )));
                }
                Some(canon)
            }
            None => None,
        };

        let canonical_start_dir = if let Some(ref jail) = canonical_jail {
            let start = std::fs::canonicalize(&config.start_dir).unwrap_or_else(|_| jail.clone());
            if start.starts_with(jail) && start.is_dir() {
                start
            } else {
                jail.clone()
            }
        } else {
            let start = std::fs::canonicalize(&config.start_dir)?;
            if !start.is_dir() {
                return Err(OxError::Config(format!(
                    "SFTP start_dir {} is not a directory",
                    start.display()
                )));
            }
            start
        };

        let jailed_start_rel = if let Some(ref jail) = canonical_jail {
            canonical_start_dir
                .strip_prefix(jail)
                .unwrap_or_else(|_| Path::new(""))
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect()
        } else {
            Vec::new()
        };

        #[cfg(not(target_os = "linux"))]
        if canonical_jail.is_some() {
            return Err(OxError::Config(
                "SFTP root_jail requires Linux openat2".into(),
            ));
        }
        Ok(Self {
            canonical_start_dir,
            #[cfg(target_os = "linux")]
            jail: canonical_jail
                .as_deref()
                .zip(config.root_jail.as_deref())
                .map(|(name, configured)| jail::Jail::new(configured, name))
                .transpose()?
                .map(Arc::new),
            canonical_jail,
            jailed_start_rel,
            read_only: config.read_only,
            umask: config.umask,
            max_open_handles: config.max_open_handles.max(1),
            max_read_len: config.max_read_len.clamp(1024, MAX_SFTP_PACKET_BYTES - 64),
            bulk_lease_hook: config.bulk_lease_hook,
        })
    }

    /// Serve a complete SFTP v3 session over any combined `AsyncRead + AsyncWrite` stream.
    pub async fn serve<S>(&self, stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (reader, writer) = tokio::io::split(stream);
        self.serve_split(reader, writer).await
    }

    /// Serve an SFTP v3 session over a split `(AsyncRead, AsyncWrite)` pair
    /// (e.g., QUIC `(RecvStream, SendStream)`) with pipelined concurrent `READ`/`WRITE`
    /// execution (up to [`MAX_PIPELINED_OPS`] = 32 in-flight operations) and zero locks.
    pub async fn serve_split<R, W>(&self, reader: R, writer: W) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        self.serve_with_driver(reader, writer, None).await
    }

    pub(super) async fn serve_with_driver<R, W>(
        &self,
        mut reader: R,
        mut writer: W,
        driver: Option<&quinn_bulk::BulkSidecarDriver>,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut state = SftpSessionState::new(self);
        state.driver = driver;
        let mut pkt_reader = PacketReader::new();
        let mut pkt_writer = PacketWriter::new();

        let Some((pkt_type, payload)) = pkt_reader.read_next(&mut reader).await? else {
            return Ok(());
        };
        if pkt_type != SSH_FXP_INIT {
            return Err(OxError::Protocol(format!(
                "expected SSH_FXP_INIT (1), got packet type {pkt_type}"
            )));
        }
        let mut cur = WireReader::new(&payload);
        let _client_version = cur
            .read_u32()
            .map_err(|e| OxError::Protocol(format!("malformed SSH_FXP_INIT: {}", e.message)))?;

        // Reply with `SSH_FXP_VERSION` (3) + advertised extensions.
        let mut version_body = build_version_response();
        if let Some(driver) = driver {
            put_bytes(&mut version_body, bulk::RANGES.as_bytes());
            put_bytes(&mut version_body, bulk::RANGES_VERSION);
            if bulk::pipeline_depth(driver) > 1 {
                put_bytes(&mut version_body, bulk::RANGES_V3.as_bytes());
                put_bytes(&mut version_body, b"3");
                if let Ok((_, cwd)) = self.resolve_path(".", true) {
                    put_bytes(&mut version_body, bulk::CWD_V3);
                    put_bytes(&mut version_body, cwd.as_bytes());
                }
                put_bytes(&mut version_body, OPEN_V3.as_bytes());
                put_bytes(&mut version_body, b"1");
                state.open_lease_enabled = true;
            }
        }
        pkt_writer.enqueue(SSH_FXP_VERSION, &version_body)?;
        pkt_writer.flush_all(&mut writer).await?;

        let mut pipeline = bulk::RangePipeline::default();
        let mut in_flight: JoinSet<InFlightResult> = JoinSet::new();
        let mut pending_barrier: Option<(u8, Vec<u8>)> = None;
        let mut reader_eof = false;

        loop {
            // The extension reply and the download must start together. Waiting
            // for CommitAck before returning the reply adds a full RTT per burst.
            if let Some((id, data)) = state.pending_download.take() {
                pkt_writer.flush_all(&mut writer).await?;
                let driver =
                    driver.ok_or_else(|| OxError::Protocol("missing SFTP sidecar".into()))?;
                bulk::send_download(driver, id, data).await?;
            }
            if in_flight.is_empty()
                && let Some((pkt_type, payload)) = pending_barrier.as_ref()
            {
                if pipeline.dispatch(&mut state, *pkt_type, payload, &mut pkt_writer)? {
                    pending_barrier = None;
                    continue;
                }
                if pipeline.is_empty() {
                    let (resp_type, resp_body) = state.dispatch_barrier(*pkt_type, payload).await;
                    pending_barrier = None;
                    pkt_writer.enqueue(resp_type, &resp_body)?;
                    continue;
                }
            }

            if reader_eof
                && pending_barrier.is_none()
                && in_flight.is_empty()
                && pipeline.is_empty()
                && pkt_writer.is_empty()
            {
                break;
            }

            let can_read = !reader_eof
                && pending_barrier.is_none()
                && pipeline.has_capacity()
                && in_flight.len() < MAX_PIPELINED_OPS
                && pkt_writer.pending_packets() < MAX_PIPELINED_OPS * 2;

            tokio::select! {
                biased;

                completed = pipeline.complete(), if !pipeline.is_empty() => {
                    if let Some(body) = completed? {
                        pkt_writer.enqueue(SSH_FXP_EXTENDED_REPLY, &body)?;
                    }
                }

                Some(join_res) = in_flight.join_next(), if !in_flight.is_empty() => {
                    let completed = join_res
                        .map_err(|e| OxError::Protocol(format!("SFTP I/O task panicked: {e}")))?;
                    state.finish_in_flight_op(completed.op_id);
                    pkt_writer.enqueue(completed.resp_type, &completed.resp_body)?;
                }

                write_res = pkt_writer.drive_write(&mut writer), if !pkt_writer.is_empty() => {
                    write_res?;
                }

                read_res = pkt_reader.read_next(&mut reader), if can_read => {
                    match read_res? {
                        Some(packet) if !pipeline.is_empty() => {
                            // Only another disjoint v3 range may bypass active
                            // work. CLOSE, RELEASE, fsync and ordinary I/O wait.
                            pending_barrier = Some(packet);
                        }
                        Some((pkt_type, payload)) => {
                            match state.try_start_pipelined(pkt_type, &payload, &mut in_flight) {
                                DispatchOutcome::Spawned => {}
                                DispatchOutcome::Immediate(resp_type, resp_body) => {
                                    pkt_writer.enqueue(resp_type, &resp_body)?;
                                }
                                DispatchOutcome::NeedsBarrier => {
                                    pending_barrier = Some((pkt_type, payload));
                                }
                            }
                        }
                        None => {
                            reader_eof = true;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// The returned host name is informational and must never authorize I/O.
    /// Resolve a client-supplied SFTP path into a host path and client-facing
    /// virtual display path, strictly enforcing `root_jail` against both `..`
    /// traversal and symlink escapes.
    pub fn resolve_path(
        &self,
        raw_path: &str,
        follow_final_symlink: bool,
    ) -> std::result::Result<(PathBuf, String), SftpErr> {
        if raw_path.contains('\0') {
            return Err(SftpErr::permission_denied("path contains NUL byte"));
        }

        if let Some(ref jail) = self.canonical_jail {
            self.resolve_jailed_path(jail, raw_path, follow_final_symlink)
        } else {
            self.resolve_unjailed_path(raw_path, follow_final_symlink)
        }
    }

    pub(super) fn resolve_jailed_path(
        &self,
        jail: &Path,
        raw_path: &str,
        follow_final_symlink: bool,
    ) -> std::result::Result<(PathBuf, String), SftpErr> {
        let components = self.lexical_jailed_components(raw_path, &self.jailed_start_rel)?;
        let real = self.resolve_components(jail, &components, follow_final_symlink)?;
        let virtual_path = host_to_virtual_path(jail, &real)?;
        Ok((real, virtual_path))
    }
}
