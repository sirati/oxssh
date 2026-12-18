use super::*;

#[test]
fn bulk_debug_output_omits_transfer_tokens() {
    let transfer_token = [173; SFTP_BULK_TOKEN_LEN];
    let reply = SftpBulkLeaseReply {
        transfer_token,
        handle: "h".into(),
        canonical_path: "/file".into(),
        file_size: 1,
        direction: SftpBulkDirection::Download,
    };
    let request = SftpBulkExtRequest::Release {
        handle: "h".into(),
        transfer_token,
    };
    let event = SftpBulkLeaseEvent::Revoke {
        transfer_token,
        handle: "h".into(),
        canonical_path: "/file".into(),
        reason: SftpBulkRevokeReason::Released,
    };
    assert!(!format!("{reply:?} {request:?} {event:?}").contains("173"));
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn jail_rechecks_stale_names_and_retains_open_directory() {
    use std::{fs, os::unix::fs::symlink};
    let base = make_temp_dir("oxssh-stale-parent");
    let jail = base.join("root");
    let outside = base.join("outside");
    let dir = jail.join("dir");
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(dir.join("inside"), b"data").unwrap();
    fs::write(outside.join("outside"), b"private").unwrap();
    fs::write(jail.join("source"), b"source").unwrap();
    let server = InternalSftpServer::new(SftpConfig::new(&jail).with_root_jail(&jail)).unwrap();
    let state = SftpSessionState::new(&server);
    let root = server.jail.as_ref().unwrap();
    let (stale, _) = server.resolve_path("dir/outside", true).unwrap();
    let mut reader = DirectoryReader::Jailed(root.read_dir(&dir).unwrap());
    fs::rename(&dir, jail.join("old")).unwrap();
    symlink(&outside, &dir).unwrap();

    let (name, meta) = reader.next().await.unwrap().unwrap();
    assert_eq!((name.as_str(), meta.len()), ("inside", 4));
    assert!(reader.next().await.unwrap().is_none());
    for bulk in [true, false] {
        for (path, flags) in [
            (&stale, SSH_FXF_WRITE | SSH_FXF_TRUNC),
            (&dir.join("new"), SSH_FXF_WRITE | SSH_FXF_CREAT),
        ] {
            assert!(
                state
                    .open_file(path, flags, &FileAttrs::default(), bulk)
                    .await
                    .is_err()
            );
        }
    }
    assert!(server.metadata(&stale, false).await.is_err());
    assert!(root.read_dir(&dir).is_err());
    assert!(root.remove(&stale, false).is_err());
    assert!(root.mkdir(&dir.join("new"), 0o700).is_err());
    assert!(root.symlink(Path::new("x"), &dir.join("link")).is_err());
    assert!(root.rename(&jail.join("source"), &stale, true).is_err());
    assert!(root.rename(&stale, &jail.join("source"), true).is_err());
    assert_eq!(fs::read(outside.join("outside")).unwrap(), b"private");
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    assert_eq!(fs::read(jail.join("source")).unwrap(), b"source");
    fs::remove_dir_all(base).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn jail_pins_setstat_and_bulk_across_leaf_replacement() {
    use std::{fs, os::unix::fs::symlink};
    let base = make_temp_dir("oxssh-stale-leaf");
    let jail = base.join("root");
    fs::create_dir(&jail).unwrap();
    let path = jail.join("file");
    let saved = jail.join("saved");
    let outside = base.join("outside");
    fs::write(&outside, b"outside").unwrap();
    fs::write(&path, b"inside").unwrap();
    symlink(&path, jail.join("absolute")).unwrap();
    let (hook, mut rx) = SftpBulkLeaseHook::channel(2);
    let server = InternalSftpServer::new(
        SftpConfig::new(&jail)
            .with_root_jail(&jail)
            .with_bulk_lease_hook(hook),
    )
    .unwrap();
    let mut state = SftpSessionState::new(&server);
    let root = server.jail.as_ref().unwrap();
    let pin = root.pin(&path, true).unwrap();
    let acquire = state.handle_bulk_acquire(
        1,
        String::new(),
        "absolute".into(),
        SftpBulkDirection::Upload,
        0,
    );
    let coordinator = async {
        let Some(SftpBulkLeaseEvent::Acquire { request, reply }) = rx.recv().await else {
            panic!("missing lease")
        };
        fs::rename(&path, &saved).unwrap();
        symlink(&outside, &path).unwrap();
        assert!(
            root.open(&path, true, true, Some(0o600), false, true)
                .is_err()
        );
        assert!(
            root.pin(&path, false)
                .unwrap()
                .metadata()
                .unwrap()
                .is_symlink()
        );
        jail::set_attrs(
            pin,
            FileAttrs {
                size: Some(3),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(fs::read(&saved).unwrap(), b"ins");
        request.file.set_len(1).unwrap();
        reply.send(Ok([7; SFTP_BULK_TOKEN_LEN])).unwrap();
    };
    let (result, ()) = tokio::join!(acquire, coordinator);
    result.unwrap();
    assert_eq!(fs::read(&saved).unwrap(), b"i");
    assert_eq!(fs::read(&outside).unwrap(), b"outside");
    fs::remove_dir_all(base).unwrap();
}

#[cfg(unix)]
#[cfg(target_os = "linux")]
#[tokio::test]
async fn jail_rejects_replaced_root_and_unsafe_link_targets() {
    let root = make_temp_dir("oxssh-jail");
    let jail = root.join("jail");
    std::fs::create_dir(&jail).unwrap();
    std::os::unix::fs::symlink(&root, jail.join("outside")).unwrap();
    let server = InternalSftpServer::new(SftpConfig::new(&jail).with_root_jail(&jail)).unwrap();
    let mut state = SftpSessionState::new(&server);
    let _socket = std::os::unix::net::UnixListener::bind(jail.join("socket")).unwrap();
    let mut open = BytesMut::new();
    put_bytes(&mut open, b"socket");
    open.put_u32(SSH_FXF_READ);
    FileAttrs::default().encode(&mut open);
    let err = state
        .handle_open(1, &mut WireReader::new(&open), false)
        .await
        .unwrap_err();
    assert_eq!(err.code, SSH_FX_OP_UNSUPPORTED);
    std::os::unix::fs::symlink(".", jail.join("same")).unwrap();
    for target in ["same/../file", "outside/file", r"a\b/../../file"] {
        let mut body = BytesMut::new();
        put_bytes(&mut body, target.as_bytes());
        put_bytes(&mut body, b"link");
        let err = state
            .handle_symlink(1, &mut WireReader::new(&body))
            .await
            .unwrap_err();
        assert_eq!(err.code, SSH_FX_PERMISSION_DENIED);
        assert!(std::fs::symlink_metadata(jail.join("link")).is_err());
    }
    std::fs::rename(&jail, root.join("old")).unwrap();
    std::os::unix::fs::symlink(&root, &jail).unwrap();
    assert_eq!(
        server.resolve_path("file", true).unwrap_err().code,
        SSH_FX_PERMISSION_DENIED
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn lease_excludes_aliases_and_rejects_replaced_handle_path() {
    let root = make_temp_dir("oxssh-lease");
    let file = root.join("file");
    std::fs::write(&file, b"original").unwrap();
    std::fs::hard_link(&file, root.join("alias")).unwrap();
    let server = InternalSftpServer::new(test_config(&root)).unwrap();
    let mut state = SftpSessionState::new(&server);
    let direction = SftpBulkDirection::Download;
    let (_, reply) = state
        .handle_bulk_acquire(1, String::new(), "file".into(), direction, 0)
        .await
        .unwrap();
    let lease = SftpBulkLeaseReply::decode(&mut WireReader::new(&reply[4..])).unwrap();
    let mut wrong = lease.transfer_token;
    wrong[0] ^= 1;
    assert_eq!(
        state
            .handle_bulk_release(2, lease.handle.clone(), wrong)
            .unwrap_err()
            .code,
        SSH_FX_PERMISSION_DENIED
    );
    for path in ["file", "alias"] {
        let mut body = BytesMut::new();
        put_bytes(&mut body, path.as_bytes());
        body.put_u32(SSH_FXF_WRITE | SSH_FXF_TRUNC);
        FileAttrs::default().encode(&mut body);
        let err = state
            .handle_open(2, &mut WireReader::new(&body), false)
            .await
            .unwrap_err();
        assert_eq!(err.code, SSH_FX_PERMISSION_DENIED);
    }
    assert_eq!(std::fs::read(&file).unwrap(), b"original");
    state
        .handle_bulk_release(3, lease.handle.clone(), lease.transfer_token)
        .unwrap();
    let err = state
        .handle_bulk_acquire(4, String::new(), "alias".into(), direction, 0)
        .await
        .unwrap_err();
    assert_eq!(err.code, SSH_FX_PERMISSION_DENIED);
    std::fs::remove_file(&file).unwrap();
    std::fs::write(&file, b"replacement").unwrap();
    let err = state
        .handle_bulk_acquire(5, lease.handle, String::new(), direction, 0)
        .await
        .unwrap_err();
    assert_eq!(err.code, SSH_FX_PERMISSION_DENIED);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn open_lease_requires_negotiation_and_preserves_handle_on_denial() {
    let root = make_temp_dir("oxssh-open-lease");
    let (hook, rx) = SftpBulkLeaseHook::channel(1);
    drop(rx); // Simulate a lease coordinator that refuses the request.
    let server = InternalSftpServer::new(test_config(&root).with_bulk_lease_hook(hook)).unwrap();
    let mut state = SftpSessionState::new(&server);
    let mut request = BytesMut::new();
    request.put_u32(17);
    put_bytes(&mut request, OPEN_V3.as_bytes());
    put_bytes(&mut request, b"once");
    request.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_EXCL);
    FileAttrs::default().encode(&mut request);

    let (ty, body) = state.dispatch_barrier(SSH_FXP_EXTENDED, &request).await;
    assert_eq!(ty, SSH_FXP_STATUS);
    assert_eq!(body[4..8], SSH_FX_OP_UNSUPPORTED.to_be_bytes());
    assert!(!root.join("once").exists());

    state.open_lease_enabled = true;
    let (ty, body) = state.dispatch_barrier(SSH_FXP_EXTENDED, &request).await;
    assert_eq!(ty, SSH_FXP_HANDLE);
    assert_eq!(state.handles.len(), 1);
    let mut reply = WireReader::new(&body);
    assert_eq!(reply.read_u32().unwrap(), 17);
    let handle = reply.read_bytes().unwrap();
    let mut write = BytesMut::new();
    write.put_u32(18);
    put_bytes(&mut write, handle);
    write.put_u64(0);
    put_bytes(&mut write, b"ok");
    let (ty, body) = state.dispatch_barrier(SSH_FXP_WRITE, &write).await;
    assert_eq!(ty, SSH_FXP_STATUS);
    assert_eq!(body[4..8], SSH_FX_OK.to_be_bytes());
    assert_eq!(std::fs::read(root.join("once")).unwrap(), b"ok");
    drop(state);
    std::fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
async fn sftp_sidecar_pipelined_upload_fsync_download_and_close() {
    exercise_sidecar(quinn_bulk::BulkConfig::default()).await;
}

#[tokio::test]
async fn sftp_sidecar_small_budget_preserves_v2_fallback() {
    exercise_sidecar(quinn_bulk::BulkConfig {
        budget: quinn_bulk::MemoryBudget::new(1 << 20, 1 << 20),
        ..Default::default()
    })
    .await;
}
