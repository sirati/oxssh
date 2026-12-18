use super::*;

impl<'a> WireReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(super) fn take(&mut self, n: usize) -> std::result::Result<&'a [u8], SftpErr> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| SftpErr::bad_message("wire length overflow"))?;
        if end > self.buf.len() {
            return Err(SftpErr::bad_message("unexpected EOF in SFTP packet"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_u8(&mut self) -> std::result::Result<u8, SftpErr> {
        let b = self.take(1)?;
        Ok(b[0])
    }

    pub fn read_u32(&mut self) -> std::result::Result<u32, SftpErr> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_u64(&mut self) -> std::result::Result<u64, SftpErr> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn read_bytes(&mut self) -> std::result::Result<&'a [u8], SftpErr> {
        let len = self.read_u32()? as usize;
        if len > MAX_SFTP_PACKET_BYTES {
            return Err(SftpErr::bad_message("wire string exceeds maximum size"));
        }
        self.take(len)
    }

    pub fn read_string(&mut self) -> std::result::Result<String, SftpErr> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes)
            .map(ToOwned::to_owned)
            .map_err(|_| SftpErr::bad_message("invalid UTF-8 string in SFTP packet"))
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
}
