use super::*;

pub(super) fn resolve_local_agent_path(override_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = override_path {
        if p.as_os_str().is_empty() {
            return Err(OxError::Config("empty SSH agent socket path".to_owned()));
        }
        return Ok(p.to_path_buf());
    }

    #[cfg(unix)]
    {
        match std::env::var_os("SSH_AUTH_SOCK") {
            Some(val) if !val.is_empty() => Ok(PathBuf::from(val)),
            _ => Err(OxError::Config(
                "SSH_AUTH_SOCK is not set; no local SSH agent available".to_owned(),
            )),
        }
    }

    #[cfg(windows)]
    {
        if let Some(val) = std::env::var_os("SSH_AUTH_SOCK")
            && !val.is_empty()
        {
            return Ok(PathBuf::from(val));
        }
        Ok(PathBuf::from(WINDOWS_DEFAULT_AGENT_PIPE))
    }
}
