use super::*;

pub(in super::super) async fn run_external_subsystem_stream<S>(
    login: Option<crate::pam_exec::Login>,
    cmd_line: &str,
    env: Vec<(String, String)>,
    cwd: Option<PathBuf>,
    user_drop: Option<oxssh_platform::UserIdentity>,
    mut stream: S,
    reply: Option<oneshot::Sender<SessionRequestReply>>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut child = match crate::pam_exec::piped(
        login.as_ref(),
        Some(cmd_line),
        &env,
        cwd.as_deref(),
        user_drop.as_ref(),
    )
    .await
    {
        Ok(child) => child,
        Err(error) => {
            if let Some(reply) = reply {
                let _ = reply.send(SessionRequestReply::Reject);
            }
            return Err(error);
        }
    };
    if let Some(reply) = reply
        && reply.send(SessionRequestReply::AcceptStream).is_err()
    {
        crate::pam_exec::stop(&mut child, login.is_some()).await;
        return Err(OxError::Protocol("subsystem request cancelled".into()));
    }

    let mut c_in = child
        .stdin
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("subsystem stdin missing")))?;
    let mut c_out = child
        .stdout
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("subsystem stdout missing")))?;

    let mut s_buf = vec![0u8; 256 * 1024];
    let mut c_buf = vec![0u8; 256 * 1024];
    let mut s_eof = false;
    let mut c_eof = false;

    while !c_eof {
        tokio::select! {
            r = stream.read(&mut s_buf), if !s_eof => {
                match r {
                    Ok(0) | Err(_) => {
                        s_eof = true;
                        let _ = c_in.shutdown().await;
                    }
                    Ok(n) => {
                        if c_in.write_all(&s_buf[..n]).await.is_err() {
                            s_eof = true;
                        }
                    }
                }
            }
            r = c_out.read(&mut c_buf) => {
                match r {
                    Ok(0) | Err(_) => c_eof = true,
                    Ok(n) => {
                        if stream.write_all(&c_buf[..n]).await.is_err() {
                            crate::pam_exec::stop(&mut child,login.is_some()).await;
                            break;
                        }
                        let _ = stream.flush().await;
                    }
                }
            }
        }
    }
    let _ = stream.shutdown().await;
    let _ = child.wait().await;
    Ok(())
}
