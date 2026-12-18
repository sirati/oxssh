use super::channel::unpack;
use super::*;

fn read(id: u32, offset: u64) -> Packet {
    let mut request = BytesMut::new();
    request.put_u32(id);
    put_bytes(&mut request, b"h1");
    request.put_u64(offset);
    request.put_u32(32 * 1024);
    (SSH_FXP_READ, request.to_vec())
}

#[test]
fn prefetch_is_bounded_sequential_and_used_only_once() {
    let lease = SftpBulkLeaseReply {
        transfer_token: [0; SFTP_BULK_TOKEN_LEN],
        handle: "h1".into(),
        canonical_path: "/a".into(),
        file_size: u64::MAX,
        direction: SftpBulkDirection::Download,
    };
    let mut cache = ReadAhead::default();
    let mut sparse = vec![read(0, 0), read(1, 128 * 1024)];
    cache.extend_requests(&mut sparse, &lease, MAX_BATCH);
    assert_eq!(sparse.len(), 2);
    let mut requests = vec![read(0, 0), read(1, 32 * 1024)];
    cache.extend_requests(&mut requests, &lease, MAX_BATCH);
    let mut response = BytesMut::new();
    let mut total = 0;
    for req in &requests {
        let (_, range, _) = parse_request(req).unwrap();
        let mut body = BytesMut::new();
        body.put_u32(range.id);
        put_bytes(&mut body, &vec![range.id as u8; range.len]);
        response.put_u8(SSH_FXP_DATA);
        put_bytes(&mut response, &body);
        total += range.len;
    }
    assert_eq!(total, MAX_BATCH);
    let mut out = PacketWriter::new();
    unpack(&response, &requests, 2, &mut out, &mut cache).unwrap();
    assert_eq!(out.pending_packets(), 2);
    let (_, range, _) = parse_request(&read(2, 64 * 1024)).unwrap();
    assert_eq!(cache.lookup(range).unwrap(), &[2; 32 * 1024]);
    assert!(cache.lookup(range).is_none());
}

#[test]
fn reject_invalid_object_before_allocating() {
    let mut w = Window {
        limit: MAX_BATCH,
        id: 1,
        sink: MemoryBulkSink::new(),
    };
    assert!(w.write_at(2, 0, b"x").is_err());
    assert!(w.write_at(1, u64::MAX, b"x").is_err());
    assert!(w.finish_object(1, [0; 32], u64::MAX).is_err());
    assert!(w.sink.get(1).is_none());
}
