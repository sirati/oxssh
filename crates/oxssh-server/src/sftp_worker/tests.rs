use super::*;

#[cfg(target_os = "linux")]
#[tokio::test]
#[ignore = "run with scripts/check_sftp_worker.sh inside an unprivileged user namespace"]
async fn mapped_root_worker_creates_files_as_the_selected_account() -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // Never run this test as actual host root.
    let map = std::fs::read_to_string("/proc/self/uid_map")?;
    assert_eq!(current_euid(), 0);
    assert_ne!(map.split_whitespace().nth(1), Some("0"));
    let work = PathBuf::from(std::env::var_os("OXSSH_WORKER_FIXTURE").unwrap());
    let root = work.join("home");
    std::fs::create_dir(&root)?;
    std::os::unix::fs::chown(&root, Some(1000), Some(100))?;
    let account = UserAccountSummary {
        username: "worker-test".into(),
        uid: 1000,
        gid: 100,
        home_dir: root.clone(),
        shell: PathBuf::new(),
        groups: vec![],
        supplementary_gids: vec![100],
    };
    let mut eff = ServerConfig::default().resolve_for_login(
        &account.username,
        &[],
        std::net::Ipv4Addr::LOCALHOST.into(),
    );
    eff.chroot_directory = Some(root.clone());
    let worker =
        SftpWorker::spawn_with_binary(work.join("oxsshd"), "internal-sftp", &eff, &account)?;
    let (mut client, stream) = tokio::io::duplex(8192);
    let exchange = async {
        client.write_all(&[0, 0, 0, 5, 1, 0, 0, 0, 3]).await?;
        let n = client.read_u32().await?;
        assert!((5..65536).contains(&n));
        let mut version = vec![0; n as usize];
        client.read_exact(&mut version).await?;
        assert_eq!(&version[..5], &[2, 0, 0, 0, 3]);
        // SSH_FXP_MKDIR, request ID 1, path "ok", no extended attributes.
        client
            .write_all(&[
                0, 0, 0, 15, 14, 0, 0, 0, 1, 0, 0, 0, 2, b'o', b'k', 0, 0, 0, 0,
            ])
            .await?;
        let n = client.read_u32().await?;
        assert!((9..65536).contains(&n));
        let mut status = vec![0; n as usize];
        client.read_exact(&mut status).await?;
        assert_eq!(&status[..9], &[101, 0, 0, 0, 1, 0, 0, 0, 0]);
        let meta = root.join("ok").metadata()?;
        assert_eq!((meta.uid(), meta.gid()), (1000, 100));
        client.shutdown().await?;
        Ok::<_, OxError>(())
    };
    timeout(GRACE, async {
        tokio::try_join!(worker.serve(stream), exchange)
    })
    .await
    .expect("worker stalled")?;
    Ok(())
}

#[tokio::test]
async fn rejects_root_and_wrong_kernel_credentials() -> Result<()> {
    let (socket, _peer) = tokio::net::UnixStream::pair()?;
    let creds = socket.peer_cred()?;
    assert!(verify_identity(0, creds.gid()).is_err());
    assert!(verify_identity(creds.uid() ^ 1, creds.gid()).is_err());
    assert!(verify_identity(creds.uid(), creds.gid() ^ 1).is_err());
    if creds.uid() != 0 {
        verify_identity(creds.uid(), creds.gid())?;
    }
    Ok(())
}

#[tokio::test]
async fn policy_then_standard_sftp_on_tiny_duplex_pipe() -> Result<()> {
    if current_euid() == 0 {
        return Ok(());
    }
    let (socket, _peer) = tokio::net::UnixStream::pair()?;
    let policy = Policy {
        cmd: "internal-sftp -R".into(),
        jail: cfg!(target_os = "linux").then(std::env::temp_dir),
        username: "test".into(),
        home_dir: PathBuf::from("/"),
        uid: current_uid(),
        gid: socket.peer_cred()?.gid(),
    };
    let (mut client, server) = tokio::io::duplex(16);
    let (input, output) = tokio::io::split(server);
    let exchange = async {
        write_framed(&mut client, &policy).await?;
        assert_eq!(client.read_u8().await?, READY);
        client.write_all(&[0, 0, 0, 5, 1, 0, 0, 0, 3]).await?;
        let len = client.read_u32().await?;
        assert!((5..65536).contains(&len));
        let mut version = vec![0; len as usize];
        client.read_exact(&mut version).await?;
        assert_eq!(&version[..5], &[2, 0, 0, 0, 3]);
        // SSH_FXP_MKDIR with an empty name must be denied by -R.
        client
            .write_all(&[0, 0, 0, 13, 14, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0])
            .await?;
        let len = client.read_u32().await?;
        assert!((9..65536).contains(&len));
        let mut status = vec![0; len as usize];
        client.read_exact(&mut status).await?;
        assert_eq!(&status[..9], &[101, 0, 0, 0, 7, 0, 0, 0, 3]);
        client.shutdown().await?;
        Ok::<_, OxError>(())
    };
    timeout(GRACE, async {
        tokio::try_join!(run_stdio(input, output), exchange)
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    Ok(())
}
