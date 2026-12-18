use super::*;

impl russh_sftp::server::Handler for TestSftpHandler {
    type Error = StatusCode;

    fn unimplemented(&self) -> Self::Error {
        StatusCode::OpUnsupported
    }

    async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Self::Error> {
        let resolved = if path == "." || path.is_empty() {
            "/virtual".to_owned()
        } else {
            path
        };
        Ok(Name {
            id,
            files: vec![File::dummy(resolved)],
        })
    }

    async fn open(
        &mut self,
        id: u32,
        _filename: String,
        _pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        Ok(Handle {
            id,
            handle: "h1".into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        _handle: SftpHandle,
        offset: u64,
        _len: u32,
    ) -> Result<Data, Self::Error> {
        let payload = b"hello from oxssh sftp!";
        if offset as usize >= payload.len() {
            return Err(StatusCode::Eof);
        }
        Ok(Data {
            id,
            data: payload[offset as usize..].to_vec(),
        })
    }

    async fn close(&mut self, id: u32, _handle: SftpHandle) -> Result<Status, Self::Error> {
        Ok(Status {
            id,
            status_code: StatusCode::Ok,
            error_message: "ok".into(),
            language_tag: "en".into(),
        })
    }
}
