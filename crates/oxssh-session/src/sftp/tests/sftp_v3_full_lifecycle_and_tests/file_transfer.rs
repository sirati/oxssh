use super::*;

pub(super) async fn round_trip(client: &mut tokio::io::DuplexStream) {
    // 4. OPEN "/docs/hello.txt" (WRITE | CREAT | TRUNC)
    let mut open = BytesMut::new();
    open.put_u32(3);
    put_bytes(&mut open, b"/docs/hello.txt");
    open.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
    FileAttrs::default().encode(&mut open);
    send_pkt(client, SSH_FXP_OPEN, &open).await;
    let (rtype, rbody) = recv_pkt(client).await;
    assert_eq!(rtype, SSH_FXP_HANDLE);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 3);
    let handle = cur.read_string().unwrap();

    // 5. WRITE "hello oxssh sftp!"
    let mut wr = BytesMut::new();
    wr.put_u32(4);
    put_bytes(&mut wr, handle.as_bytes());
    wr.put_u64(0);
    put_bytes(&mut wr, b"hello oxssh sftp!");
    send_pkt(client, SSH_FXP_WRITE, &wr).await;
    let (rtype, rbody) = recv_pkt(client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 4);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

    // 6. FSTAT -> size 17 & umask 0o027 applied (0o666 & !0o027 = 0o640 on Unix)
    let mut fstat = BytesMut::new();
    fstat.put_u32(5);
    put_bytes(&mut fstat, handle.as_bytes());
    send_pkt(client, SSH_FXP_FSTAT, &fstat).await;
    let (rtype, rbody) = recv_pkt(client).await;
    assert_eq!(rtype, SSH_FXP_ATTRS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 5);
    let attrs = FileAttrs::decode(&mut cur).unwrap();
    assert_eq!(attrs.size, Some(17));
    #[cfg(unix)]
    assert_eq!(attrs.permissions.unwrap() & 0o777, 0o640);

    // 7. CLOSE write handle
    let mut cl = BytesMut::new();
    cl.put_u32(6);
    put_bytes(&mut cl, handle.as_bytes());
    send_pkt(client, SSH_FXP_CLOSE, &cl).await;
    let (rtype, rbody) = recv_pkt(client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 6);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

    // 8. OPEN for READ & READ bytes back
    let mut open_r = BytesMut::new();
    open_r.put_u32(7);
    put_bytes(&mut open_r, b"/docs/hello.txt");
    open_r.put_u32(SSH_FXF_READ);
    FileAttrs::default().encode(&mut open_r);
    send_pkt(client, SSH_FXP_OPEN, &open_r).await;
    let (rtype, rbody) = recv_pkt(client).await;
    assert_eq!(rtype, SSH_FXP_HANDLE);
    let mut cur = WireReader::new(&rbody);
    let _ = cur.read_u32().unwrap();
    let rhandle = cur.read_string().unwrap();

    let mut rd = BytesMut::new();
    rd.put_u32(8);
    put_bytes(&mut rd, rhandle.as_bytes());
    rd.put_u64(0);
    rd.put_u32(1024);
    send_pkt(client, SSH_FXP_READ, &rd).await;
    let (rtype, rbody) = recv_pkt(client).await;
    assert_eq!(rtype, SSH_FXP_DATA);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 8);
    assert_eq!(cur.read_bytes().unwrap(), b"hello oxssh sftp!");

    // Next read past EOF returns SSH_FX_EOF
    let mut rd2 = BytesMut::new();
    rd2.put_u32(9);
    put_bytes(&mut rd2, rhandle.as_bytes());
    rd2.put_u64(17);
    rd2.put_u32(1024);
    send_pkt(client, SSH_FXP_READ, &rd2).await;
    let (rtype, rbody) = recv_pkt(client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 9);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_EOF);

    let mut cl2 = BytesMut::new();
    cl2.put_u32(10);
    put_bytes(&mut cl2, rhandle.as_bytes());
    send_pkt(client, SSH_FXP_CLOSE, &cl2).await;
    let _ = recv_pkt(client).await;

    // 9. STAT "/docs/hello.txt"
    let mut st = BytesMut::new();
    st.put_u32(11);
    put_bytes(&mut st, b"/docs/hello.txt");
    send_pkt(client, SSH_FXP_STAT, &st).await;
    let (rtype, rbody) = recv_pkt(client).await;
    assert_eq!(rtype, SSH_FXP_ATTRS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 11);
    assert_eq!(FileAttrs::decode(&mut cur).unwrap().size, Some(17));
}
