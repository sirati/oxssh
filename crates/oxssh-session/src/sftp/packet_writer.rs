use super::*;

impl PacketWriter {
    pub(super) fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            front_offset: 0,
            needs_flush: false,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.queue.is_empty() && !self.needs_flush
    }

    pub(super) fn pending_packets(&self) -> usize {
        self.queue.len()
    }

    pub(super) fn enqueue(&mut self, pkt_type: u8, payload: &[u8]) -> Result<()> {
        let total_len = payload
            .len()
            .checked_add(1)
            .ok_or_else(|| OxError::Protocol("SFTP response length overflow".to_owned()))?;
        if total_len > MAX_SFTP_PACKET_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: total_len,
                max: MAX_SFTP_PACKET_BYTES,
            });
        }
        let mut frame = Vec::with_capacity(5 + payload.len());
        frame.extend_from_slice(&(total_len as u32).to_be_bytes());
        frame.push(pkt_type);
        frame.extend_from_slice(payload);
        self.queue.push_back(frame);
        Ok(())
    }

    pub(super) async fn drive_write<W: AsyncWrite + Unpin>(
        &mut self,
        writer: &mut W,
    ) -> Result<()> {
        while let Some(front) = self.queue.front() {
            let n = writer.write(&front[self.front_offset..]).await?;
            if n == 0 {
                return Err(OxError::Io(std::io::Error::new(
                    ErrorKind::WriteZero,
                    "SFTP response write returned 0 bytes",
                )));
            }
            self.front_offset += n;
            self.needs_flush = true;
            if self.front_offset >= front.len() {
                self.queue.pop_front();
                self.front_offset = 0;
            }
        }
        if self.needs_flush {
            writer.flush().await?;
            self.needs_flush = false;
        }
        Ok(())
    }

    pub(super) async fn flush_all<W: AsyncWrite + Unpin>(&mut self, writer: &mut W) -> Result<()> {
        while !self.is_empty() {
            self.drive_write(writer).await?;
        }
        Ok(())
    }
}

pub(super) fn put_bytes(out: &mut BytesMut, data: &[u8]) {
    out.put_u32(data.len() as u32);
    out.put_slice(data);
}

pub(super) fn status_reply(id: u32, code: u32, message: &str) -> (u8, BytesMut) {
    let mut out = BytesMut::with_capacity(20 + message.len());
    out.put_u32(id);
    out.put_u32(code);
    put_bytes(&mut out, message.as_bytes());
    put_bytes(&mut out, b""); // language tag
    (SSH_FXP_STATUS, out)
}
