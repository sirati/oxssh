#[cfg(target_os = "linux")]
mod file_transfer;

#[cfg(target_os = "linux")]
use super::*;

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sftp_v3_full_lifecycle_and_jail_traversal_rejection() {
    let root = make_temp_dir("oxssh-sftp-jail");
    let outside_dir = make_temp_dir("oxssh-sftp-outside");
    let outside_secret = outside_dir.join("secret.txt");
    std::fs::write(&outside_secret, b"TOP_SECRET_OUTSIDE_JAIL").expect("write outside");

    #[cfg(unix)]
    {
        // Plant a symlink inside the jail pointing outside to test symlink-escape blocking!
        std::os::unix::fs::symlink(&outside_secret, root.join("escape_link"))
            .expect("plant symlink");
        std::os::unix::fs::symlink(&outside_dir, root.join("escape_dir_link"))
            .expect("plant dir symlink");
    }

    let server = InternalSftpServer::new(
        SftpConfig::new(&root)
            .with_root_jail(&root)
            .with_umask(0o027),
    )
    .expect("create InternalSftpServer");

    let (mut client, server_stream) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(async move { server.serve(server_stream).await });

    // 1. SSH_FXP_INIT -> SSH_FXP_VERSION(3)
    let mut init = BytesMut::new();
    init.put_u32(3);
    send_pkt(&mut client, SSH_FXP_INIT, &init).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_VERSION);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 3);

    // 2. REALPATH "." -> "/" (jailed root, never leaking host path!)
    let mut rp = BytesMut::new();
    rp.put_u32(1);
    put_bytes(&mut rp, b".");
    send_pkt(&mut client, SSH_FXP_REALPATH, &rp).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_NAME);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 1);
    assert_eq!(cur.read_u32().unwrap(), 1);
    assert_eq!(cur.read_string().unwrap(), "/");

    // 3. MKDIR "/docs"
    let mut mk = BytesMut::new();
    mk.put_u32(2);
    put_bytes(&mut mk, b"/docs");
    FileAttrs::default().encode(&mut mk);
    send_pkt(&mut client, SSH_FXP_MKDIR, &mk).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 2);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

    file_transfer::round_trip(&mut client).await;

    // 10. OPENDIR "/docs" + READDIR -> sees "hello.txt", then EOF
    let mut od = BytesMut::new();
    od.put_u32(12);
    put_bytes(&mut od, b"/docs");
    send_pkt(&mut client, SSH_FXP_OPENDIR, &od).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_HANDLE);
    let mut cur = WireReader::new(&rbody);
    let _ = cur.read_u32().unwrap();
    let dhandle = cur.read_string().unwrap();

    let mut rdd = BytesMut::new();
    rdd.put_u32(13);
    put_bytes(&mut rdd, dhandle.as_bytes());
    send_pkt(&mut client, SSH_FXP_READDIR, &rdd).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_NAME);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 13);
    assert_eq!(cur.read_u32().unwrap(), 1);
    assert_eq!(cur.read_string().unwrap(), "hello.txt");

    let mut rdd2 = BytesMut::new();
    rdd2.put_u32(14);
    put_bytes(&mut rdd2, dhandle.as_bytes());
    send_pkt(&mut client, SSH_FXP_READDIR, &rdd2).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 14);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_EOF);

    let mut cld = BytesMut::new();
    cld.put_u32(15);
    put_bytes(&mut cld, dhandle.as_bytes());
    send_pkt(&mut client, SSH_FXP_CLOSE, &cld).await;
    let _ = recv_pkt(&mut client).await;

    // 11. RENAME "/docs/hello.txt" -> "/docs/renamed.txt"
    let mut rn = BytesMut::new();
    rn.put_u32(16);
    put_bytes(&mut rn, b"/docs/hello.txt");
    put_bytes(&mut rn, b"/docs/renamed.txt");
    send_pkt(&mut client, SSH_FXP_RENAME, &rn).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 16);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

    // 12. SYMLINK + READLINK inside jail
    #[cfg(unix)]
    {
        let mut sl = BytesMut::new();
        sl.put_u32(17);
        put_bytes(&mut sl, b"renamed.txt");
        put_bytes(&mut sl, b"/docs/link.txt");
        send_pkt(&mut client, SSH_FXP_SYMLINK, &sl).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 17);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

        let mut rl = BytesMut::new();
        rl.put_u32(18);
        put_bytes(&mut rl, b"/docs/link.txt");
        send_pkt(&mut client, SSH_FXP_READLINK, &rl).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_NAME);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 18);
        assert_eq!(cur.read_u32().unwrap(), 1);
        assert_eq!(cur.read_string().unwrap(), "renamed.txt");

        // Remove symlink
        let mut rm = BytesMut::new();
        rm.put_u32(19);
        put_bytes(&mut rm, b"/docs/link.txt");
        send_pkt(&mut client, SSH_FXP_REMOVE, &rm).await;
        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), 19);
        assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);
    }

    // 13. REMOVE "/docs/renamed.txt" + RMDIR "/docs"
    let mut rm = BytesMut::new();
    rm.put_u32(20);
    put_bytes(&mut rm, b"/docs/renamed.txt");
    send_pkt(&mut client, SSH_FXP_REMOVE, &rm).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 20);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

    let mut rmd = BytesMut::new();
    rmd.put_u32(21);
    put_bytes(&mut rmd, b"/docs");
    send_pkt(&mut client, SSH_FXP_RMDIR, &rmd).await;
    let (rtype, rbody) = recv_pkt(&mut client).await;
    assert_eq!(rtype, SSH_FXP_STATUS);
    let mut cur = WireReader::new(&rbody);
    assert_eq!(cur.read_u32().unwrap(), 21);
    assert_eq!(cur.read_u32().unwrap(), SSH_FX_OK);

    // 14. JAIL TRAVERSAL REJECTION: "../../etc/passwd" MUST fail with SSH_FX_PERMISSION_DENIED!
    for (req_id, bad_path) in [
        (30u32, "../../etc/passwd"),
        (31, "/../../etc/passwd"),
        (32, "a/b/../../../../etc/passwd"),
    ] {
        let mut open_bad = BytesMut::new();
        open_bad.put_u32(req_id);
        put_bytes(&mut open_bad, bad_path.as_bytes());
        open_bad.put_u32(SSH_FXF_READ);
        FileAttrs::default().encode(&mut open_bad);
        send_pkt(&mut client, SSH_FXP_OPEN, &open_bad).await;

        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), req_id);
        assert_eq!(
            cur.read_u32().unwrap(),
            SSH_FX_PERMISSION_DENIED,
            "path '{bad_path}' must be rejected with SSH_FX_PERMISSION_DENIED"
        );
    }

    // 15. SYMLINK ESCAPE REJECTION (direct symlink and intermediate dir symlink!)
    #[cfg(unix)]
    for (req_id, escape_path) in [
        (40u32, "/escape_link"),
        (41, "/escape_dir_link/secret.txt"),
        (42, "/escape_dir_link/new_pwned.txt"),
    ] {
        let mut open_esc = BytesMut::new();
        open_esc.put_u32(req_id);
        put_bytes(&mut open_esc, escape_path.as_bytes());
        open_esc.put_u32(if req_id == 42 {
            SSH_FXF_WRITE | SSH_FXF_CREAT
        } else {
            SSH_FXF_READ
        });
        FileAttrs::default().encode(&mut open_esc);
        send_pkt(&mut client, SSH_FXP_OPEN, &open_esc).await;

        let (rtype, rbody) = recv_pkt(&mut client).await;
        assert_eq!(rtype, SSH_FXP_STATUS);
        let mut cur = WireReader::new(&rbody);
        assert_eq!(cur.read_u32().unwrap(), req_id);
        assert_eq!(
            cur.read_u32().unwrap(),
            SSH_FX_PERMISSION_DENIED,
            "symlink escape '{escape_path}' must be rejected"
        );
    }
    assert!(
        !outside_dir.join("new_pwned.txt").exists(),
        "must never create files outside jail via symlink"
    );

    drop(client);
    server_task.await.expect("join").expect("server clean exit");

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside_dir);
}
