use super::*;

/// Spawn a detached `oxsshd --session-holder` OS child process that survives daemon restarts.
pub async fn spawn_detached_holder_subprocess(
    oxsshd_exe: &Path,
    sessions_dir: &Path,
    spec: SessionHolderLaunchSpec,
) -> Result<SpawnedSessionInfo> {
    launch_holder(oxsshd_exe, sessions_dir, spec, None).await
}

pub(super) async fn launch_holder(
    oxsshd_exe: &Path,
    sessions_dir: &Path,
    spec: SessionHolderLaunchSpec,
    pam_peer: Option<IpAddr>,
) -> Result<SpawnedSessionInfo> {
    oxssh_platform::create_private_dir(sessions_dir)?;

    let mut holder = Command::new(oxsshd_exe);
    #[cfg(unix)]
    holder
        .env_clear()
        .env("PATH", "/run/current-system/sw/bin:/usr/bin:/bin");
    let mut child = holder
        .arg("--session-holder")
        .arg("--sessions-dir")
        .arg(sessions_dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| {
            OxError::Io(std::io::Error::other(format!(
                "failed to spawn --session-holder '{}': {e}",
                oxsshd_exe.display()
            )))
        })?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("session-holder stdin missing")))?;
    let mut child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("session-holder stdout missing")))?;

    let resume_secret = spec.resume_secret.clone();
    // A PAM request must be unrecognizable to an older holder, which could
    // otherwise silently ignore a new field and launch without a session.
    if let Some(peer) = pam_peer {
        write_framed(&mut child_stdin, &(spec, peer)).await?;
    } else {
        write_framed(&mut child_stdin, &spec).await?;
    }
    drop(child_stdin);

    let ready: SessionHolderReady =
        tokio::time::timeout(SESSION_HOLDER_READY_TIMEOUT, read_framed(&mut child_stdout))
            .await
            .map_err(|_| OxError::Timeout("timed out waiting for --session-holder ready".into()))??
            .ok_or_else(|| {
                OxError::Protocol("--session-holder exited before signaling ready".into())
            })?;

    drop(child_stdout);

    if !ready.ok {
        return Err(OxError::Protocol(
            ready
                .error
                .unwrap_or_else(|| "--session-holder failed to initialize".into()),
        ));
    }

    // Reap child in background only when it eventually exits (do NOT kill on drop!).
    tokio::spawn(async move {
        let _ = child.wait().await;
    });

    Ok(SpawnedSessionInfo {
        session_id: ready.session_id,
        resume_secret,
        ipc_path: ready.ipc_path,
        direct_endpoint: ready.direct_endpoint,
        relay: None,
        local_handle: None,
    })
}
