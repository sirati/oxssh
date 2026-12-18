use super::*;

/// Connect to an SSH agent using [`AgentConnectSpec`] across Unix and Windows.
pub async fn connect_agent_client(spec: &AgentConnectSpec) -> Result<AgentClient<BoxAgentStream>> {
    match spec {
        AgentConnectSpec::Custom(factory) => {
            let stream = factory().await?;
            Ok(AgentClient::connect(stream))
        }
        AgentConnectSpec::Env => {
            #[cfg(unix)]
            {
                let client = AgentClient::connect_env().await.map_err(|e| {
                    OxError::AuthFailed(format!("unable to connect to ssh-agent: {e}"))
                })?;
                Ok(client.dynamic())
            }
            #[cfg(windows)]
            {
                let pipe = std::env::var("SSH_AUTH_SOCK")
                    .unwrap_or_else(|_| DEFAULT_WINDOWS_AGENT_PIPE.to_owned());
                let client = AgentClient::connect_named_pipe(pipe).await.map_err(|e| {
                    OxError::AuthFailed(format!("unable to connect to Windows ssh-agent: {e}"))
                })?;
                Ok(client.dynamic())
            }
            #[cfg(not(any(unix, windows)))]
            {
                Err(OxError::Unsupported(
                    "ssh-agent is not supported on this platform".into(),
                ))
            }
        }
        AgentConnectSpec::Path(path) => {
            #[cfg(unix)]
            {
                let client = AgentClient::connect_uds(path).await.map_err(|e| {
                    OxError::AuthFailed(format!(
                        "unable to connect to ssh-agent at {}: {e}",
                        path.display()
                    ))
                })?;
                Ok(client.dynamic())
            }
            #[cfg(windows)]
            {
                let client = AgentClient::connect_named_pipe(path).await.map_err(|e| {
                    OxError::AuthFailed(format!(
                        "unable to connect to ssh-agent pipe {}: {e}",
                        path.display()
                    ))
                })?;
                Ok(client.dynamic())
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = path;
                Err(OxError::Unsupported(
                    "ssh-agent is not supported on this platform".into(),
                ))
            }
        }
    }
}
