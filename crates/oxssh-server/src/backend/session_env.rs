use super::*;

/// Parse OpenSSH `internal-sftp` flags (`-R`, `-d <dir>`, `-u <octal_umask>`) combined with
/// `ChrootDirectory` (`root_jail`) to build an [`InternalSftpServer`].
pub fn build_internal_sftp_server(
    cmd: &str,
    eff: &EffectiveServerConfig,
    account: &UserAccountSummary,
) -> Result<InternalSftpServer> {
    if !can_access_user_files(account.uid) {
        return Err(OxError::PermissionDenied(
            "internal-sftp must run as the authenticated user".into(),
        ));
    }
    let mut read_only = false;
    let mut start_dir_arg: Option<PathBuf> = None;
    let mut umask: Option<u32> = None;

    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    let mut i = 1usize; // skip "internal-sftp"
    while i < tokens.len() {
        match tokens[i] {
            "-R" => read_only = true,
            "-d" => {
                if let Some(&dir) = tokens.get(i + 1) {
                    start_dir_arg = Some(expand_server_path_tokens(dir, account));
                    i += 1;
                }
            }
            "-u" => {
                if let Some(&mask_str) = tokens.get(i + 1) {
                    umask = u32::from_str_radix(mask_str.trim(), 8).ok();
                    i += 1;
                }
            }
            "-l" | "-f" | "-p" | "-P" | "-m" => {
                // Consume flag argument safely.
                i += 1;
            }
            "-e" | "-q" => {}
            _ => {}
        }
        i += 1;
    }

    let root_jail = eff.chroot_directory.as_ref().and_then(|p| {
        let s = p.to_string_lossy();
        if s.trim().is_empty() || s.trim().eq_ignore_ascii_case("none") {
            None
        } else {
            Some(expand_server_path_tokens(&s, account))
        }
    });

    let start_dir = match (&root_jail, start_dir_arg) {
        (Some(jail), Some(rel)) => {
            let rel_str = rel.to_string_lossy();
            let trimmed = rel_str.trim_start_matches(['/', '\\']);
            if trimmed.is_empty() {
                jail.clone()
            } else {
                jail.join(trimmed)
            }
        }
        (Some(jail), None) => jail.clone(),
        (None, Some(dir)) => dir,
        (None, None) => {
            if account.home_dir.is_dir() {
                account.home_dir.clone()
            } else {
                std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
            }
        }
    };

    let mut cfg = SftpConfig::new(start_dir).with_read_only(read_only);
    if let Some(jail) = root_jail {
        cfg = cfg.with_root_jail(jail);
    }
    if let Some(mask) = umask {
        cfg = cfg.with_umask(mask);
    }
    InternalSftpServer::new(cfg)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_session_env(
    eff: &EffectiveServerConfig,
    perms: &AuthorizedPermissions,
    account: &UserAccountSummary,
    peer_addr: Option<SocketAddr>,
    server_addr: SocketAddr,
    agent_sock: Option<&Path>,
    x11_display: Option<&str>,
    pty_term: Option<&str>,
    accepted_client_env: &[(String, String)],
    ssh_original_command: Option<&str>,
) -> Vec<(String, String)> {
    let mut map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();

    if let Some(peer) = peer_addr {
        map.insert(
            "SSH_CONNECTION".to_owned(),
            format!(
                "{} {} {} {}",
                peer.ip(),
                peer.port(),
                server_addr.ip(),
                server_addr.port()
            ),
        );
        map.insert(
            "SSH_CLIENT".to_owned(),
            format!("{} {} {}", peer.ip(), peer.port(), server_addr.port()),
        );
    }
    map.insert("USER".to_owned(), account.username.clone());
    map.insert("LOGNAME".to_owned(), account.username.clone());
    map.insert(
        "HOME".to_owned(),
        account.home_dir.to_string_lossy().into_owned(),
    );
    #[cfg(target_os = "linux")]
    {
        let mut runtime_env = Vec::new();
        // The child's environment is cleared. Validate the target account's
        // directory and bus even when the daemon itself inherited both names.
        oxssh_session::apply_linux_user_runtime_env_with_base(
            &mut runtime_env,
            account.uid,
            Path::new("/run/user"),
            false,
            false,
        );
        for (k, v) in runtime_env {
            map.insert(k, v);
        }
    }
    if let Some(term) = pty_term {
        let t = if term.is_empty() {
            "xterm-256color"
        } else {
            term
        };
        map.insert("TERM".to_owned(), t.to_owned());
    }
    if let Some(sock) = agent_sock {
        map.insert(
            "SSH_AUTH_SOCK".to_owned(),
            sock.to_string_lossy().into_owned(),
        );
    }
    if let Some(disp) = x11_display {
        map.insert("DISPLAY".to_owned(), disp.to_owned());
    }
    // Client-supplied env vars (already filtered by `AcceptEnv`).
    for (k, v) in accepted_client_env {
        map.insert(k.clone(), v.clone());
    }
    // `authorized_keys` `environment="KEY=VAL"`.
    for (k, v) in &perms.environment {
        map.insert(k.clone(), v.clone());
    }
    // Server `SetEnv` overrides.
    for (k, v) in &eff.set_env {
        map.insert(k.clone(), v.clone());
    }
    if let Some(orig) = ssh_original_command {
        map.insert("SSH_ORIGINAL_COMMAND".to_owned(), orig.to_owned());
    }

    map.into_iter().collect()
}

pub(super) fn default_cwd(account: &UserAccountSummary) -> Option<PathBuf> {
    if account.home_dir.is_dir() {
        Some(account.home_dir.clone())
    } else {
        None
    }
}

pub(super) fn piped_user_drop(
    account: &UserAccountSummary,
) -> Option<oxssh_platform::UserIdentity> {
    if oxssh_platform::current_euid() == 0 && account.uid != 0 {
        Some(account.to_user_identity())
    } else {
        None
    }
}

pub(super) fn spawn_piped_command(
    command: Option<&str>,
    env: &[(String, String)],
    cwd: Option<&Path>,
    user_drop: Option<&oxssh_platform::UserIdentity>,
) -> Result<tokio::process::Child> {
    #[cfg(unix)]
    let mut c = match command {
        Some(cmdline) => {
            let mut cmd = Command::new("/bin/sh");
            cmd.args(["-c", cmdline]);
            cmd
        }
        None => Command::new("/bin/sh"),
    };
    #[cfg(windows)]
    let mut c = {
        let shell = std::env::var_os("ComSpec")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("cmd.exe"));
        let mut cmd = Command::new(shell);
        if let Some(cmdline) = command {
            cmd.args(["/C", cmdline]);
        }
        cmd
    };

    #[cfg(unix)]
    c.env_clear().env(
        "PATH",
        "/run/current-system/sw/bin:/usr/local/bin:/usr/bin:/bin",
    );
    c.stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some(dir) = cwd {
        c.current_dir(dir);
    }
    for (k, v) in env {
        c.env(k, v);
    }
    if let Some(id) = user_drop {
        oxssh_platform::configure_command_user_drop(c.as_std_mut(), id);
    }
    Ok(c.spawn()?)
}

pub(super) async fn run_external_subsystem_stream<S>(
    cmd_line: &str,
    env: Vec<(String, String)>,
    cwd: Option<PathBuf>,
    user_drop: Option<oxssh_platform::UserIdentity>,
    mut stream: S,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut child = spawn_piped_command(Some(cmd_line), &env, cwd.as_deref(), user_drop.as_ref())?;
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
                            let _ = child.kill().await;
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
