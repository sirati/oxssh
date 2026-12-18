use super::*;

impl ReadAhead {
    pub(super) fn lookup(&mut self, range: Range) -> Option<&[u8]> {
        let start = usize::try_from(range.offset.checked_sub(self.start)?).ok()?;
        if start != self.consumed {
            return None;
        }
        let end = start.checked_add(range.len)?;
        let bytes = self.bytes.get(start..end)?;
        self.consumed = end;
        Some(bytes)
    }

    pub(super) fn extend_requests(
        &mut self,
        requests: &mut Vec<Packet>,
        lease: &SftpBulkLeaseReply,
        limit: usize,
    ) {
        self.bytes.clear();
        self.consumed = 0;
        if lease.direction != SftpBulkDirection::Download || requests.len() < 2 {
            return;
        }
        let mut size = 0;
        let mut next = None;
        for req in requests.iter() {
            let Some((_, range, _)) = parse_request(req) else {
                return;
            };
            if next.is_some_and(|off| range.offset != off) {
                return;
            }
            next = Some(range.offset + range.len as u64);
            size += range.len;
        }
        let Some(mut offset) = next else {
            return;
        };
        self.start = offset;
        while offset < lease.file_size && size < limit && requests.len() < MAX_RANGES {
            let len = (lease.file_size - offset)
                .min(MAX_SFTP_READ_LEN as u64)
                .min((limit - size) as u64);
            let mut body = BytesMut::new();
            body.put_u32(requests.len() as u32);
            put_bytes(&mut body, lease.handle.as_bytes());
            body.put_u64(offset);
            body.put_u32(len as u32);
            requests.push((SSH_FXP_READ, body.to_vec()));
            size += len as usize;
            offset += len;
        }
    }
}
