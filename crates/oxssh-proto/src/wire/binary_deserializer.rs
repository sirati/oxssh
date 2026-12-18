use super::*;

impl<'de> BinaryDeserializer<'de> {
    pub(super) fn take(&mut self, n: usize) -> std::result::Result<&'de [u8], CodecErr> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| CodecErr("length overflow".into()))?;
        if end > self.input.len() {
            return Err(CodecErr("unexpected EOF".into()));
        }
        let slice = &self.input[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub(super) fn read_u8(&mut self) -> std::result::Result<u8, CodecErr> {
        Ok(self.take(1)?[0])
    }

    pub(super) fn read_varint(&mut self) -> std::result::Result<u64, CodecErr> {
        let mut out = 0u64;
        let mut shift = 0u32;
        for _ in 0..10 {
            let b = self.read_u8()?;
            if shift == 63 && b > 1 {
                return Err(CodecErr("varint overflow".into()));
            }
            if shift != 0 && b == 0 {
                return Err(CodecErr("noncanonical varint".into()));
            }
            out |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Ok(out);
            }
            shift += 7;
        }
        Err(CodecErr("varint overflow".into()))
    }

    pub(super) fn read_bounded_len(&mut self) -> std::result::Result<usize, CodecErr> {
        let len =
            usize::try_from(self.read_varint()?).map_err(|_| CodecErr("length overflow".into()))?;
        if len > MAX_FRAME_BYTES || len > self.input.len().saturating_sub(self.pos) {
            return Err(CodecErr(format!("bounded length rejected: {len}")));
        }
        Ok(len)
    }
}
