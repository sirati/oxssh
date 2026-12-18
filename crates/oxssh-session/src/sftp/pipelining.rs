use super::*;

impl<'a> SftpSessionState<'a> {
    /// Attempt to launch a pipelined concurrent `SSH_FXP_READ` or `SSH_FXP_WRITE` operation
    /// directly onto `in_flight`, preserving lock-free handle ownership and range safety.
    pub(super) fn try_start_pipelined(
        &mut self,
        pkt_type: u8,
        payload: &[u8],
        in_flight: &mut JoinSet<InFlightResult>,
    ) -> DispatchOutcome {
        match pkt_type {
            SSH_FXP_READ => {
                let mut cur = WireReader::new(payload);
                let id = match cur.read_u32() {
                    Ok(id) => id,
                    Err(err) => {
                        return DispatchOutcome::Immediate(
                            SSH_FXP_STATUS,
                            status_reply(0, err.code, &err.message).1,
                        );
                    }
                };
                let (handle, offset, req_len) = match (|| {
                    let handle = cur.read_string()?;
                    let offset = cur.read_u64()?;
                    let req_len = (cur.read_u32()? as usize).min(self.server.max_read_len);
                    Ok::<_, SftpErr>((handle, offset, req_len))
                })() {
                    Ok(v) => v,
                    Err(err) => {
                        let (rt, rb) = status_reply(id, err.code, &err.message);
                        return DispatchOutcome::Immediate(rt, rb);
                    }
                };

                // Wait for any pending pipelined writes to the same handle before reading.
                if self.has_in_flight_write_on(&handle) {
                    return DispatchOutcome::NeedsBarrier;
                }

                let Some(entry) = self.handles.get(&handle) else {
                    let (rt, rb) = status_reply(id, SSH_FX_FAILURE, "invalid SFTP handle");
                    return DispatchOutcome::Immediate(rt, rb);
                };
                let OpenHandle::File {
                    file,
                    readable,
                    bulk_lease,
                    ..
                } = entry
                else {
                    let (rt, rb) = status_reply(id, SSH_FX_FAILURE, "handle is not a file");
                    return DispatchOutcome::Immediate(rt, rb);
                };
                if bulk_lease.is_some() {
                    let (rt, rb) = status_reply(
                        id,
                        SSH_FX_PERMISSION_DENIED,
                        "file handle is exclusively leased for bulk transfer",
                    );
                    return DispatchOutcome::Immediate(rt, rb);
                }
                if !*readable {
                    let (rt, rb) = status_reply(
                        id,
                        SSH_FX_PERMISSION_DENIED,
                        "file handle not opened for reading",
                    );
                    return DispatchOutcome::Immediate(rt, rb);
                }

                let file = Arc::clone(file);
                let op_id = self.alloc_op_id();
                in_flight.spawn_blocking(move || {
                    let mut buf = vec![0u8; req_len];
                    let n = match read_at_portable(&file, &mut buf, offset) {
                        Ok(n) => n,
                        Err(err) => {
                            let se = SftpErr::from_io(err);
                            let (resp_type, resp_body) = status_reply(id, se.code, &se.message);
                            return InFlightResult {
                                op_id,
                                resp_type,
                                resp_body,
                            };
                        }
                    };
                    if n == 0 {
                        let (resp_type, resp_body) = status_reply(id, SSH_FX_EOF, "EOF");
                        return InFlightResult {
                            op_id,
                            resp_type,
                            resp_body,
                        };
                    }
                    let mut out = BytesMut::with_capacity(8 + n);
                    out.put_u32(id);
                    put_bytes(&mut out, &buf[..n]);
                    InFlightResult {
                        op_id,
                        resp_type: SSH_FXP_DATA,
                        resp_body: out,
                    }
                });
                DispatchOutcome::Spawned
            }
            SSH_FXP_WRITE => {
                let mut cur = WireReader::new(payload);
                let id = match cur.read_u32() {
                    Ok(id) => id,
                    Err(err) => {
                        let (rt, rb) = status_reply(0, err.code, &err.message);
                        return DispatchOutcome::Immediate(rt, rb);
                    }
                };
                if let Err(err) = self.check_writable() {
                    let (rt, rb) = status_reply(id, err.code, &err.message);
                    return DispatchOutcome::Immediate(rt, rb);
                }
                let (handle, offset, data) = match (|| {
                    let handle = cur.read_string()?;
                    let offset = cur.read_u64()?;
                    let data = cur.read_bytes()?;
                    Ok::<_, SftpErr>((handle, offset, data))
                })() {
                    Ok(v) => v,
                    Err(err) => {
                        let (rt, rb) = status_reply(id, err.code, &err.message);
                        return DispatchOutcome::Immediate(rt, rb);
                    }
                };

                let Some(entry) = self.handles.get(&handle) else {
                    let (rt, rb) = status_reply(id, SSH_FX_FAILURE, "invalid SFTP handle");
                    return DispatchOutcome::Immediate(rt, rb);
                };
                let OpenHandle::File {
                    file,
                    writable,
                    append,
                    bulk_lease,
                    ..
                } = entry
                else {
                    let (rt, rb) = status_reply(id, SSH_FX_FAILURE, "handle is not a file");
                    return DispatchOutcome::Immediate(rt, rb);
                };
                if bulk_lease.is_some() {
                    let (rt, rb) = status_reply(
                        id,
                        SSH_FX_PERMISSION_DENIED,
                        "file handle is exclusively leased for bulk transfer",
                    );
                    return DispatchOutcome::Immediate(rt, rb);
                }
                if !*writable {
                    let (rt, rb) = status_reply(
                        id,
                        SSH_FX_PERMISSION_DENIED,
                        "file handle not opened for writing",
                    );
                    return DispatchOutcome::Immediate(rt, rb);
                }
                if *append {
                    // Append writes run serially at a barrier for deterministic EOF ordering.
                    return DispatchOutcome::NeedsBarrier;
                }

                let end = offset.saturating_add(data.len() as u64);
                if self.has_overlapping_in_flight_write(&handle, offset, end) {
                    return DispatchOutcome::NeedsBarrier;
                }

                let file = Arc::clone(file);
                let owned_data = data.to_vec();
                let op_id = self.alloc_op_id();
                self.in_flight_writes.push(InFlightWrite {
                    op_id,
                    handle,
                    start: offset,
                    end,
                });
                // Note: no per-write flush() here — flushing happens only on SSH_FXP_CLOSE
                // and fsync@openssh.com to sustain full high-BDP SFTP throughput.
                in_flight.spawn_blocking(move || {
                    match write_all_at_portable(&file, &owned_data, offset) {
                        Ok(()) => {
                            let (resp_type, resp_body) = status_reply(id, SSH_FX_OK, "ok");
                            InFlightResult {
                                op_id,
                                resp_type,
                                resp_body,
                            }
                        }
                        Err(err) => {
                            let se = SftpErr::from_io(err);
                            let (resp_type, resp_body) = status_reply(id, se.code, &se.message);
                            InFlightResult {
                                op_id,
                                resp_type,
                                resp_body,
                            }
                        }
                    }
                });
                DispatchOutcome::Spawned
            }
            _ => DispatchOutcome::NeedsBarrier,
        }
    }

    pub(super) async fn dispatch_barrier(
        &mut self,
        pkt_type: u8,
        payload: &[u8],
    ) -> (u8, BytesMut) {
        let mut cur = WireReader::new(payload);
        let id = match cur.read_u32() {
            Ok(id) => id,
            Err(err) => return status_reply(0, err.code, &err.message),
        };

        let result = match pkt_type {
            SSH_FXP_OPEN => self.handle_open(id, &mut cur, false).await,
            SSH_FXP_CLOSE => self.handle_close(id, &mut cur).await,
            SSH_FXP_READ => self.handle_read_sync(id, &mut cur).await,
            SSH_FXP_WRITE => self.handle_write_sync(id, &mut cur).await,
            SSH_FXP_LSTAT => self.handle_stat(id, &mut cur, false).await,
            SSH_FXP_STAT => self.handle_stat(id, &mut cur, true).await,
            SSH_FXP_FSTAT => self.handle_fstat(id, &mut cur).await,
            SSH_FXP_SETSTAT => self.handle_setstat(id, &mut cur).await,
            SSH_FXP_FSETSTAT => self.handle_fsetstat(id, &mut cur).await,
            SSH_FXP_OPENDIR => self.handle_opendir(id, &mut cur).await,
            SSH_FXP_READDIR => self.handle_readdir(id, &mut cur).await,
            SSH_FXP_REMOVE => self.handle_remove(id, &mut cur).await,
            SSH_FXP_MKDIR => self.handle_mkdir(id, &mut cur).await,
            SSH_FXP_RMDIR => self.handle_rmdir(id, &mut cur).await,
            SSH_FXP_REALPATH => self.handle_realpath(id, &mut cur).await,
            SSH_FXP_RENAME => self.handle_rename(id, &mut cur, false).await,
            SSH_FXP_READLINK => self.handle_readlink(id, &mut cur).await,
            SSH_FXP_SYMLINK => self.handle_symlink(id, &mut cur).await,
            SSH_FXP_EXTENDED => self.handle_extended(id, &mut cur).await,
            _ => Err(SftpErr::unsupported(format!(
                "unsupported SFTP packet type {pkt_type}"
            ))),
        };

        match result {
            Ok(resp) => resp,
            Err(err) => status_reply(id, err.code, &err.message),
        }
    }
}
