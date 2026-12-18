use super::*;

impl<'a> SftpSessionState<'a> {
    pub(super) fn new(server: &'a InternalSftpServer) -> Self {
        Self {
            server,
            driver: None,
            open_lease_enabled: false,
            pending_download: None,
            handles: HashMap::new(),
            next_handle_id: 1,
            next_op_id: 1,
            in_flight_writes: Vec::new(),
        }
    }

    pub(super) fn alloc_op_id(&mut self) -> u64 {
        let id = self.next_op_id;
        self.next_op_id = self.next_op_id.wrapping_add(1);
        id
    }

    pub(super) fn finish_in_flight_op(&mut self, op_id: u64) {
        if let Some(pos) = self.in_flight_writes.iter().position(|w| w.op_id == op_id) {
            self.in_flight_writes.swap_remove(pos);
        }
    }

    pub(super) fn has_in_flight_write_on(&self, handle: &str) -> bool {
        self.in_flight_writes.iter().any(|w| w.handle == handle)
    }

    pub(super) fn has_overlapping_in_flight_write(
        &self,
        handle: &str,
        start: u64,
        end: u64,
    ) -> bool {
        self.in_flight_writes
            .iter()
            .any(|w| w.handle == handle && start < w.end && w.start < end)
    }

    pub(super) fn alloc_handle(
        &mut self,
        handle: OpenHandle,
    ) -> std::result::Result<String, SftpErr> {
        if self.handles.len() >= self.server.max_open_handles {
            return Err(SftpErr::failure("too many open SFTP handles"));
        }
        let id = self.next_handle_id;
        self.next_handle_id = self.next_handle_id.wrapping_add(1);
        let key = format!("h{id:08x}");
        self.handles.insert(key.clone(), handle);
        Ok(key)
    }

    pub(super) fn check_writable(&self) -> std::result::Result<(), SftpErr> {
        if self.server.read_only {
            return Err(SftpErr::permission_denied("SFTP server is read-only"));
        }
        Ok(())
    }

    pub(super) fn notify_lease_revoked(
        &self,
        lease: ActiveBulkLease,
        handle: String,
        canonical_path: PathBuf,
        reason: SftpBulkRevokeReason,
    ) {
        let _ = lease.revoke_tx.send(true);
        if let Some(ref hook) = self.server.bulk_lease_hook {
            let _ = hook.tx.try_send(SftpBulkLeaseEvent::Revoke {
                transfer_token: lease.transfer_token,
                handle,
                canonical_path,
                reason,
            });
        }
    }
}
