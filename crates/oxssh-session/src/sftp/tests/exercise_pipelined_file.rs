use super::*;

pub(super) async fn exercise_pipelined_file(mut client: tokio::io::DuplexStream, root: &Path) {
    // Handshake and inspect advertised extensions in SSH_FXP_VERSION.
    let mut init = BytesMut::new();
    init.put_u32(3);
    send_pkt(&mut client, SSH_FXP_INIT, &init).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_VERSION);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 3);
    let mut exts = HashMap::new();
    while cur.remaining() > 0 {
        let k = cur.read_string().unwrap();
        let v = cur.read_string().unwrap();
        exts.insert(k, v);
    }
    assert_eq!(
        exts.get(SFTP_EXT_POSIX_RENAME).map(String::as_str),
        Some("1")
    );
    assert_eq!(exts.get(SFTP_EXT_FSYNC).map(String::as_str), Some("1"));
    assert_eq!(exts.get(SFTP_EXT_OXSSH_BULK).map(String::as_str), Some("1"));

    // Open file for read+write.
    let mut open = BytesMut::new();
    open.put_u32(1);
    put_bytes(&mut open, b"big.bin");
    open.put_u32(SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
    FileAttrs::default().encode(&mut open);
    send_pkt(&mut client, SSH_FXP_OPEN, &open).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_HANDLE);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 1);
    let handle = cur.read_string().unwrap();

    // Pipeline 32 concurrent 32 KiB writes (= 1 MiB total) WITHOUT awaiting each reply first!
    const CHUNKS: usize = 32;
    const CHUNK_LEN: usize = 32 * 1024;
    let mut expected = vec![0u8; CHUNKS * CHUNK_LEN];
    for i in 0..CHUNKS {
        let start = i * CHUNK_LEN;
        let fill = ((i * 37 + 11) & 0xff) as u8;
        expected[start..start + CHUNK_LEN].fill(fill);
        let mut wr = BytesMut::with_capacity(64 + CHUNK_LEN);
        wr.put_u32(100 + i as u32);
        put_bytes(&mut wr, handle.as_bytes());
        wr.put_u64(start as u64);
        put_bytes(&mut wr, &expected[start..start + CHUNK_LEN]);
        send_pkt(&mut client, SSH_FXP_WRITE, &wr).await;
    }

    // Collect all 32 responses (may complete out of order; verify exact ID set and SSH_FX_OK).
    let mut seen_ids = std::collections::HashSet::new();
    for _ in 0..CHUNKS {
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        let id = cur.read_u32().unwrap();
        let code = cur.read_u32().unwrap();
        assert_eq!(code, SSH_FX_OK);
        assert!(seen_ids.insert(id));
    }
    assert_eq!(seen_ids.len(), CHUNKS);

    // Invoke fsync@openssh.com on the handle.
    let mut fs = BytesMut::new();
    fs.put_u32(200);
    put_bytes(&mut fs, SFTP_EXT_FSYNC.as_bytes());
    put_bytes(&mut fs, handle.as_bytes());
    send_pkt(&mut client, SSH_FXP_EXTENDED, &fs).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 200);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

    // Single 1 MiB SSH_FXP_READ returns the full 1 MiB (proving raised MAX_SFTP_READ_LEN = 1 MiB)!
    let mut rd = BytesMut::new();
    rd.put_u32(201);
    put_bytes(&mut rd, handle.as_bytes());
    rd.put_u64(0);
    rd.put_u32(MAX_SFTP_READ_LEN as u32);
    send_pkt(&mut client, SSH_FXP_READ, &rd).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_DATA);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 201);
    let read_data = cur.read_bytes().unwrap();
    assert_eq!(read_data.len(), MAX_SFTP_READ_LEN);
    assert_eq!(read_data, expected.as_slice());

    // An EOF read must still return a normal SFTP status on either transport.
    let mut eof = BytesMut::new();
    eof.put_u32(203);
    put_bytes(&mut eof, handle.as_bytes());
    eof.put_u64(expected.len() as u64);
    eof.put_u32(CHUNK_LEN as u32);
    send_pkt(&mut client, SSH_FXP_READ, &eof).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 203);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_EOF);

    // Close handle and verify on-disk bytes.
    let mut cl = BytesMut::new();
    cl.put_u32(202);
    put_bytes(&mut cl, handle.as_bytes());
    send_pkt(&mut client, SSH_FXP_CLOSE, &cl).await;
    let _ = recv_pkt(&mut client).await;

    assert_eq!(std::fs::read(root.join("big.bin")).unwrap(), expected);
}
