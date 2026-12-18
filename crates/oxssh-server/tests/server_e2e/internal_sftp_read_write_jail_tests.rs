use super::*;

// ============================================================================
// Test 4: `internal-sftp` Read/Write, Chroot Jail Escape Denial, Read-Only `-R`
// ============================================================================

#[tokio::test]
async fn test4_internal_sftp_read_write_jail_and_readonly() {
    let tmp = TempDirGuard::new("oxsshd-sftp");
    let jail_dir = tmp.path().join("jail");
    std::fs::create_dir_all(&jail_dir).unwrap();
    let outside_secret = tmp.path().join("outside_secret.txt");
    std::fs::write(&outside_secret, b"TOP_SECRET_OUTSIDE").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_secret, jail_dir.join("escape_link"))
            .expect("create escape symlink");
    }

    let host_key = HostKeyPair::generate_ed25519("sftp-test-host").unwrap();
    let user_key = gen_ed25519_key();

    let mut cfg = base_test_server_config();
    cfg.chroot_directory = Some(jail_dir.clone());
    cfg.subsystems.insert("sftp".into(), "internal-sftp".into());
    cfg.match_blocks.push(ServerMatchBlock {
        user: Some(vec!["rouser".into()]),
        force_command: Some("internal-sftp -R".into()),
        ..ServerMatchBlock::default()
    });

    let server = RunningServer::start(make_server_options(cfg, host_key, tmp.path(), &[&user_key]))
        .await
        .expect("start sftp server");
    let port = server.local_addr().port();

    // 4a. Read/write + jail escape rejection over QUIC (`oxssh/1`)
    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();

    let (_sid, _sec, mut sess) = client.open_session(None, false).await.unwrap();
    sess.request_subsystem("sftp").await.unwrap();
    let (mut send, mut recv) = sess.into_raw_streams();

    // SSH_FXP_INIT (version 3)
    sftp_write_pkt(&mut send, SSH_FXP_INIT, &3u32.to_be_bytes()).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_VERSION);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 3);

    // REALPATH "." -> "/" inside jail
    let mut rp = BytesMut::new();
    rp.put_u32(1);
    sftp_put_str(&mut rp, b".");
    sftp_write_pkt(&mut send, SSH_FXP_REALPATH, &rp).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_NAME);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 1);
    assert_eq!(sftp_read_u32(&body, &mut pos), 1); // count = 1
    assert_eq!(sftp_read_bytes(&body, &mut pos), b"/");

    // OPEN /hello.txt for write + create + trunc
    let mut open_w = BytesMut::new();
    open_w.put_u32(2);
    sftp_put_str(&mut open_w, b"/hello.txt");
    open_w.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
    open_w.put_u32(0); // empty attrs
    sftp_write_pkt(&mut send, SSH_FXP_OPEN, &open_w).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_HANDLE);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 2);
    let handle = sftp_read_bytes(&body, &mut pos);

    // WRITE payload
    let mut wr = BytesMut::new();
    wr.put_u32(3);
    sftp_put_str(&mut wr, &handle);
    wr.put_u64(0);
    sftp_put_str(&mut wr, b"oxssh-sftp-payload-123");
    sftp_write_pkt(&mut send, SSH_FXP_WRITE, &wr).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_STATUS);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 3);
    assert_eq!(sftp_read_u32(&body, &mut pos), SSH_FX_OK);

    // CLOSE write handle
    let mut cl = BytesMut::new();
    cl.put_u32(4);
    sftp_put_str(&mut cl, &handle);
    sftp_write_pkt(&mut send, SSH_FXP_CLOSE, &cl).await;
    let (ty, _) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_STATUS);

    assert_eq!(
        std::fs::read(jail_dir.join("hello.txt")).unwrap(),
        b"oxssh-sftp-payload-123"
    );

    // OPEN + READ back
    let mut open_r = BytesMut::new();
    open_r.put_u32(5);
    sftp_put_str(&mut open_r, b"/hello.txt");
    open_r.put_u32(SSH_FXF_READ);
    open_r.put_u32(0);
    sftp_write_pkt(&mut send, SSH_FXP_OPEN, &open_r).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_HANDLE);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 5);
    let r_handle = sftp_read_bytes(&body, &mut pos);

    let mut rd = BytesMut::new();
    rd.put_u32(6);
    sftp_put_str(&mut rd, &r_handle);
    rd.put_u64(0);
    rd.put_u32(1024);
    sftp_write_pkt(&mut send, SSH_FXP_READ, &rd).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_DATA);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 6);
    assert_eq!(sftp_read_bytes(&body, &mut pos), b"oxssh-sftp-payload-123");

    // Attempt `..` jail escape -> MUST return SSH_FX_PERMISSION_DENIED!
    let mut esc1 = BytesMut::new();
    esc1.put_u32(7);
    sftp_put_str(&mut esc1, b"/../../outside_secret.txt");
    esc1.put_u32(SSH_FXF_READ);
    esc1.put_u32(0);
    sftp_write_pkt(&mut send, SSH_FXP_OPEN, &esc1).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_STATUS);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 7);
    assert_eq!(sftp_read_u32(&body, &mut pos), SSH_FX_PERMISSION_DENIED);

    // Attempt symlink jail escape -> MUST return SSH_FX_PERMISSION_DENIED!
    #[cfg(unix)]
    {
        let mut esc2 = BytesMut::new();
        esc2.put_u32(8);
        sftp_put_str(&mut esc2, b"/escape_link");
        esc2.put_u32(SSH_FXF_READ);
        esc2.put_u32(0);
        sftp_write_pkt(&mut send, SSH_FXP_OPEN, &esc2).await;
        let (ty, body) = sftp_read_pkt(&mut recv).await;
        assert_eq!(ty, SSH_FXP_STATUS);
        let mut pos = 0;
        assert_eq!(sftp_read_u32(&body, &mut pos), 8);
        assert_eq!(sftp_read_u32(&body, &mut pos), SSH_FX_PERMISSION_DENIED);
    }

    let _ = send.finish();
    client.close();

    // 4b. Read-only `-R` mode via `ForceCommand internal-sftp -R`
    let ro_client = HandshakeRacer::connect(make_connect_params(
        port,
        "rouser",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();

    let (_sid, _sec, mut ro_sess) = ro_client.open_session(None, false).await.unwrap();
    ro_sess.request_subsystem("sftp").await.unwrap();
    let (mut ro_send, mut ro_recv) = ro_sess.into_raw_streams();
    sftp_write_pkt(&mut ro_send, SSH_FXP_INIT, &3u32.to_be_bytes()).await;
    let (ty, _) = sftp_read_pkt(&mut ro_recv).await;
    assert_eq!(ty, SSH_FXP_VERSION);

    let mut ro_wr = BytesMut::new();
    ro_wr.put_u32(1);
    sftp_put_str(&mut ro_wr, b"/blocked.txt");
    ro_wr.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT);
    ro_wr.put_u32(0);
    sftp_write_pkt(&mut ro_send, SSH_FXP_OPEN, &ro_wr).await;
    let (ty, body) = sftp_read_pkt(&mut ro_recv).await;
    assert_eq!(ty, SSH_FXP_STATUS);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 1);
    assert_eq!(sftp_read_u32(&body, &mut pos), SSH_FX_PERMISSION_DENIED);

    ro_client.close();
    server.shutdown().await;
}
