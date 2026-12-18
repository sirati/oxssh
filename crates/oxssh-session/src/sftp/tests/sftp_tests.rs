use super::*;

#[tokio::test]
async fn sftp_read_only_mode_blocks_writes_but_allows_reads() {
    let root = make_temp_dir("oxssh-sftp-ro");
    std::fs::write(root.join("readme.txt"), b"read-only content").expect("write");

    let server = InternalSftpServer::new(test_config(&root).with_read_only(true)).expect("server");

    let (mut client, server_stream) = tokio::io::duplex(16 * 1024);
    let server_task = tokio::spawn(async move { server.serve(server_stream).await });

    let mut init = BytesMut::new();
    init.put_u32(3);
    send_pkt(&mut client, SSH_FXP_INIT, &init).await;
    let (rtype, _) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_VERSION);

    // Write open denied.
    let mut open_w = BytesMut::new();
    open_w.put_u32(1);
    put_bytes(&mut open_w, b"new.txt");
    open_w.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT);
    FileAttrs::default().encode(&mut open_w);
    send_pkt(&mut client, SSH_FXP_OPEN, &open_w).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 1);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);

    // MKDIR denied.
    let mut mk = BytesMut::new();
    mk.put_u32(2);
    put_bytes(&mut mk, b"sub");
    FileAttrs::default().encode(&mut mk);
    send_pkt(&mut client, SSH_FXP_MKDIR, &mk).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 2);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);

    // Read open allowed!
    let mut open_r = BytesMut::new();
    open_r.put_u32(3);
    put_bytes(&mut open_r, b"readme.txt");
    open_r.put_u32(SSH_FXF_READ);
    FileAttrs::default().encode(&mut open_r);
    send_pkt(&mut client, SSH_FXP_OPEN, &open_r).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_HANDLE);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 3);
    let handle = cur.read_string().unwrap();

    let mut rd = BytesMut::new();
    rd.put_u32(4);
    put_bytes(&mut rd, handle.as_bytes());
    rd.put_u64(0);
    rd.put_u32(256);
    send_pkt(&mut client, SSH_FXP_READ, &rd).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_DATA);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 4);
    assert_eq!(cur.read_bytes().unwrap(), b"read-only content");

    drop(client);
    server_task.await.expect("join").expect("clean exit");
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[cfg(target_os = "linux")]
#[tokio::test]
async fn sftp_setstat_fsetstat_lstat_posix_rename_and_chained_dangling_symlink_escape() {
    let root = make_temp_dir("oxssh-sftp-ext");
    let outside = make_temp_dir("oxssh-sftp-ext-out");

    // Plant a 2-hop dangling symlink chain escaping the jail:
    // root/hop1 -> hop2 -> outside/pwned.txt (non-existent!)
    std::os::unix::fs::symlink(outside.join("pwned.txt"), root.join("hop2")).expect("hop2 symlink");
    std::os::unix::fs::symlink("hop2", root.join("hop1")).expect("hop1 symlink");

    let server = InternalSftpServer::new(test_config(&root)).expect("server");
    let (mut client, server_stream) = tokio::io::duplex(32 * 1024);
    let server_task = tokio::spawn(async move { server.serve(server_stream).await });

    let mut init = BytesMut::new();
    init.put_u32(3);
    send_pkt(&mut client, SSH_FXP_INIT, &init).await;
    let (rtype, _) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_VERSION);

    // 1. Two-hop dangling symlink O_CREAT MUST be rejected!
    let mut open_hop = BytesMut::new();
    open_hop.put_u32(1);
    put_bytes(&mut open_hop, b"/hop1");
    open_hop.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT);
    FileAttrs::default().encode(&mut open_hop);
    send_pkt(&mut client, SSH_FXP_OPEN, &open_hop).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 1);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);
    assert!(!outside.join("pwned.txt").exists());

    // 2. SYMLINK targeting outside jail ("../../etc/passwd") MUST be rejected!
    let mut bad_sl = BytesMut::new();
    bad_sl.put_u32(2);
    put_bytes(&mut bad_sl, b"../../etc/passwd");
    put_bytes(&mut bad_sl, b"/evil");
    send_pkt(&mut client, SSH_FXP_SYMLINK, &bad_sl).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 2);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_PERMISSION_DENIED);

    // 3. Create file, write 10 bytes, FSETSTAT truncate to 5 bytes & chmod 0o600.
    let mut open = BytesMut::new();
    open.put_u32(3);
    put_bytes(&mut open, b"/a.txt");
    open.put_u32(SSH_FXF_READ | SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
    FileAttrs::default().encode(&mut open);
    send_pkt(&mut client, SSH_FXP_OPEN, &open).await;
    let (_, rbody) = recv_pkt(&mut client).await;
    let mut cur = WireReader::new(&rbody);
    let _ = cur.read_u32().unwrap();
    let h = cur.read_string().unwrap();

    let mut wr = BytesMut::new();
    wr.put_u32(4);
    put_bytes(&mut wr, h.as_bytes());
    wr.put_u64(0);
    put_bytes(&mut wr, b"0123456789");
    send_pkt(&mut client, SSH_FXP_WRITE, &wr).await;
    let _ = recv_pkt(&mut client).await;

    let mut fset = BytesMut::new();
    fset.put_u32(5);
    put_bytes(&mut fset, h.as_bytes());
    FileAttrs {
        size: Some(5),
        uid_gid: None,
        permissions: Some(0o600),
        atime_mtime: Some((1_700_000_000, 1_700_000_123)),
        extended: Vec::new(),
    }
    .encode(&mut fset);
    send_pkt(&mut client, SSH_FXP_FSETSTAT, &fset).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 5);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

    let mut cl = BytesMut::new();
    cl.put_u32(6);
    put_bytes(&mut cl, h.as_bytes());
    send_pkt(&mut client, SSH_FXP_CLOSE, &cl).await;
    let _ = recv_pkt(&mut client).await;

    // Verify truncated content + permissions via SETSTAT & LSTAT.
    assert_eq!(std::fs::read(root.join("a.txt")).unwrap(), b"01234");
    let mut setst = BytesMut::new();
    setst.put_u32(7);
    put_bytes(&mut setst, b"/a.txt");
    FileAttrs {
        size: Some(3),
        uid_gid: None,
        permissions: Some(0o640),
        atime_mtime: None,
        extended: Vec::new(),
    }
    .encode(&mut setst);
    send_pkt(&mut client, SSH_FXP_SETSTAT, &setst).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 7);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

    let mut lst = BytesMut::new();
    lst.put_u32(8);
    put_bytes(&mut lst, b"/a.txt");
    send_pkt(&mut client, SSH_FXP_LSTAT, &lst).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_ATTRS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 8);
    let attrs = FileAttrs::decode(&mut cur).unwrap();
    assert_eq!(attrs.size, Some(3));
    assert_eq!(attrs.permissions.unwrap() & 0o777, 0o640);

    // 4. Standard RENAME refuses overwrite, while posix-rename@openssh.com overwrites!
    std::fs::write(root.join("b.txt"), b"existing").unwrap();
    let mut rn = BytesMut::new();
    rn.put_u32(9);
    put_bytes(&mut rn, b"/a.txt");
    put_bytes(&mut rn, b"/b.txt");
    send_pkt(&mut client, SSH_FXP_RENAME, &rn).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 9);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_FAILURE);

    let mut prn = BytesMut::new();
    prn.put_u32(10);
    put_bytes(&mut prn, b"posix-rename@openssh.com");
    put_bytes(&mut prn, b"/a.txt");
    put_bytes(&mut prn, b"/b.txt");
    send_pkt(&mut client, SSH_FXP_EXTENDED, &prn).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 10);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);
    assert_eq!(std::fs::read(root.join("b.txt")).unwrap(), b"012");

    drop(client);
    server_task.await.expect("join").expect("clean exit");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}

#[tokio::test]
async fn sftp_pipelined_concurrent_writes_and_1mib_reads_and_fsync() {
    let root = make_temp_dir("oxssh-sftp-pipe");
    let server = InternalSftpServer::new(test_config(&root)).expect("server");

    let (client, server_stream) = tokio::io::duplex(2 * 1024 * 1024);
    let server_task = tokio::spawn(async move { server.serve(server_stream).await });

    exercise_pipelined_file(client, &root).await;
    server_task.await.expect("join").expect("clean exit");
    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn ranges_make_progress_in_both_directions_with_first_transfer_held_back() {
    tokio::time::timeout(Duration::from_secs(15), exercise_out_of_order_ranges())
        .await
        .expect("independent ranges must not await the held transfer");
}
