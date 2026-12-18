use super::*;

impl<'a> SftpSessionState<'a> {
    pub(super) async fn handle_extended(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let ext_name = cur.read_string()?;
        match ext_name.as_str() {
            SFTP_EXT_POSIX_RENAME => self.handle_rename(id, cur, true).await,
            SFTP_EXT_FSYNC => self.handle_fsync(id, cur).await,
            SFTP_EXT_OXSSH_BULK => self.handle_bulk_ext(id, cur).await,
            OPEN_V3 if self.open_lease_enabled => self.handle_open(id, cur, true).await,
            bulk::RANGES => self.handle_bulk_ranges(id, cur).await,
            _ => Err(SftpErr::unsupported(format!(
                "unsupported SFTP extension '{ext_name}'"
            ))),
        }
    }

    pub(super) async fn handle_fsync(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let handle = cur.read_string()?;
        let entry = self
            .handles
            .get(&handle)
            .ok_or_else(|| SftpErr::failure("invalid SFTP handle"))?;
        let OpenHandle::File {
            file, bulk_lease, ..
        } = entry
        else {
            return Err(SftpErr::failure("handle is not a file"));
        };
        if bulk_lease.is_some() {
            return Err(SftpErr::permission_denied(
                "file handle is exclusively leased for bulk transfer",
            ));
        }
        let file = Arc::clone(file);
        tokio::task::spawn_blocking(move || file.sync_all())
            .await
            .map_err(|e| SftpErr::failure(format!("fsync task failed: {e}")))?
            .map_err(SftpErr::from_io)?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    pub(super) async fn handle_bulk_ext(
        &mut self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let req = SftpBulkExtRequest::decode(cur)?;
        match req {
            SftpBulkExtRequest::Acquire {
                handle,
                path,
                direction,
                expected_size,
            } => {
                self.handle_bulk_acquire(id, handle, path, direction, expected_size)
                    .await
            }
            SftpBulkExtRequest::Release {
                handle,
                transfer_token,
            } => self.handle_bulk_release(id, handle, transfer_token),
        }
    }
}
