use super::*;

impl PacketReader {
    pub(super) fn new() -> Self {
        Self {
            hdr: [0u8; 4],
            hdr_filled: 0,
            body: Vec::new(),
            body_filled: 0,
        }
    }

    pub(super) async fn read_next<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<(u8, Vec<u8>)>> {
        use tokio::io::AsyncReadExt;

        while self.hdr_filled < 4 {
            let n = reader.read(&mut self.hdr[self.hdr_filled..]).await?;
            if n == 0 {
                if self.hdr_filled == 0 {
                    return Ok(None);
                }
                return Err(OxError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated SFTP packet length header",
                )));
            }
            self.hdr_filled += n;
        }

        if self.body.is_empty() {
            let len = u32::from_be_bytes(self.hdr) as usize;
            if len == 0 || len > MAX_SFTP_PACKET_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: len,
                    max: MAX_SFTP_PACKET_BYTES,
                });
            }
            self.body = vec![0u8; len];
            self.body_filled = 0;
        }

        while self.body_filled < self.body.len() {
            let n = reader.read(&mut self.body[self.body_filled..]).await?;
            if n == 0 {
                return Err(OxError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "truncated SFTP packet body",
                )));
            }
            self.body_filled += n;
        }

        let body = std::mem::take(&mut self.body);
        self.hdr_filled = 0;
        self.body_filled = 0;
        let pkt_type = body[0];
        let payload = body[1..].to_vec();
        Ok(Some((pkt_type, payload)))
    }
}
