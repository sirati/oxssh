use super::*;

/// Connect asynchronously to the local X11 server described by `display`.
pub async fn connect_local_x11(display: &X11Display) -> Result<X11Stream> {
    match &display.endpoint {
        X11Endpoint::UnixSocket(path) => {
            #[cfg(unix)]
            {
                let stream = tokio::net::UnixStream::connect(path).await?;
                Ok(X11Stream::Unix(stream))
            }
            #[cfg(windows)]
            {
                let _ = path;
                let port = X11_TCP_BASE_PORT
                    .checked_add(display.display_number)
                    .ok_or_else(|| OxError::Config("X11 display port overflow".to_owned()))?;
                let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
                Ok(X11Stream::Tcp(stream))
            }
        }
        X11Endpoint::Tcp { host, port } => {
            let stream = tokio::net::TcpStream::connect((host.as_str(), *port)).await?;
            Ok(X11Stream::Tcp(stream))
        }
    }
}

pub(super) fn validate_xauth_token(label: &str, value: &str) -> Result<()> {
    if value.is_empty() {
        return Err(OxError::Protocol(format!("xauth {label} cannot be empty")));
    }
    if value
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\'' || c == '"')
    {
        return Err(OxError::Protocol(format!(
            "xauth {label} contains disallowed whitespace or control characters"
        )));
    }
    Ok(())
}

/// Build the stdin script for `xauth -q -` to register a display cookie without
/// exposing the cookie in process command-line arguments.
pub fn format_xauth_add_script(display: &str, protocol: &str, cookie_hex: &str) -> Result<String> {
    validate_xauth_token("display", display)?;
    validate_xauth_token("protocol", protocol)?;
    validate_xauth_token("cookie", cookie_hex)?;
    if !cookie_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(OxError::Protocol(
            "xauth cookie must be hexadecimal".to_owned(),
        ));
    }
    Ok(format!(
        "remove {display}\nadd {display} {protocol} {cookie_hex}\n"
    ))
}

/// Build the stdin script for `xauth -q -` to remove a display entry.
pub fn format_xauth_remove_script(display: &str) -> Result<String> {
    validate_xauth_token("display", display)?;
    Ok(format!("remove {display}\n"))
}

/// Register an X11 authentication cookie via `xauth -q -` over stdin (never
/// passing the secret cookie on the command line).
pub async fn xauth_add(
    xauth_bin: Option<&Path>,
    display: &str,
    protocol: &str,
    cookie_hex: &str,
) -> Result<()> {
    let script = format_xauth_add_script(display, protocol, cookie_hex)?;
    run_xauth_script(xauth_bin, &script).await
}

/// Remove an X11 authentication entry via `xauth -q -` over stdin.
pub async fn xauth_remove(xauth_bin: Option<&Path>, display: &str) -> Result<()> {
    let script = format_xauth_remove_script(display)?;
    run_xauth_script(xauth_bin, &script).await
}

pub(super) async fn run_xauth_script(xauth_bin: Option<&Path>, script: &str) -> Result<()> {
    let bin = xauth_bin.unwrap_or_else(|| Path::new("xauth"));
    let mut child = Command::new(bin)
        .args(["-q", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                OxError::Unsupported(format!("xauth executable '{}' not found", bin.display()))
            } else {
                OxError::Io(err)
            }
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes()).await?;
        stdin.shutdown().await?;
    }

    let output = child.wait_with_output().await?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(OxError::Protocol(format!(
            "xauth exited with {}: {}",
            output.status,
            stderr.trim()
        )));
    }
    Ok(())
}
