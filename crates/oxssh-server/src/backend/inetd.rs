//! One SSH2 connection supplied by inetd, systemd Accept=yes or a stdio proxy.
//! Keep authentication and channel policy identical to the native listener.
use super::*;

pub async fn serve_inetd(
    options: RunningServerOptions,
    algorithms: &std::collections::BTreeMap<String, String>,
) -> Result<()> {
    options.config.validate()?;
    if !options.config.tcp_enabled {
        return Err(OxError::Config("inetd mode requires SSH2 over TCP".into()));
    }
    let host = options.host_keys.first().ok_or_else(||OxError::Config("no host key available".into()))?;
    let (_tx, rx) = watch::channel(Arc::new(options.config.clone()));
    let authority = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::new(host.clone()),
        config_rx: rx.clone(),
        sessions_dir: options.sessions_dir.clone(),
        single_user: options.single_user,
        strict_modes: options.strict_modes,
        use_subprocess_holders: false,
        holder_executable: None,
        overrides: options.auth_overrides,
    });
    let paths = options.system_notice_config.nologin_paths;
    let mut config = build_ssh2_server_config(
        &options.host_keys, authority.clone(), &options.config,
        read_banner_file(options.config.banner.as_deref()),
        Some(build_nologin_check(paths.clone())),
    );
    let degraded = crate::algorithms::configure(&mut config, &options.config, algorithms, &options.host_keys)?;
    let (ssh, mut events) = oxssh_ssh2::Ssh2Server::new(config)?;
    let (peer, local) = addresses()?;
    // Never invent a loopback peer for a pipe: that could grant access under
    // an address rule. inetd normally supplies a connected TCP socket on fd 0.
    let peer = peer.unwrap_or_else(||SocketAddr::from(([0,0,0,0],0)));
    let (ctrl, _rx) = mpsc::channel(1);
    let mut runtime = OxServerRuntime::new(
        rx, authority, SessionRegistryHandle::spawn(), options.sessions_dir,
        local.into_iter().collect(), options.single_user, paths, ctrl, None,
    );
    runtime.degraded_config = degraded;
    let stream = tokio::io::join(tokio::io::stdin(),tokio::io::stdout());
    let transport = async move { ssh.serve_stream(stream, Some(peer)).await?.await };
    tokio::pin!(transport);
    loop {
        tokio::select! {
            result = &mut transport => return result,
            event = events.next_event() => match event {
                Some(event) => runtime.handle_ssh2_event(event).await,
                None => return transport.await,
            }
        }
    }
}

fn addresses() -> Result<(Option<SocketAddr>,Option<SocketAddr>)> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        let fd=std::io::stdin().as_fd().try_clone_to_owned()?;
        let socket=std::net::TcpStream::from(fd);
        if let Ok(peer)=socket.peer_addr() {
            return Ok((Some(peer), Some(socket.local_addr()?)));
        }
    }
    Ok((None,None))
}
