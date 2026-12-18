use super::*;

/// Parse an X11 `DISPLAY` string into its display/screen numbers and target
/// transport endpoint.
///
/// Supported forms:
/// - `:0`, `:10.1` -> Unix socket `/tmp/.X11-unix/X<n>` (TCP `127.0.0.1:6000+n` on Windows)
/// - `unix:0`, `unix:0.0`, `host/unix:0` -> Unix socket `/tmp/.X11-unix/X<n>`
/// - `/private/tmp/com.apple.launchd.../org.xquartz:0` -> direct Unix socket path
/// - `localhost:10.0`, `127.0.0.1:0`, `[::1]:2.0` -> TCP `(host, 6000 + n)`
pub fn parse_display(display: &str) -> Result<X11Display> {
    let trimmed = display.trim();
    if trimmed.is_empty() {
        return Err(OxError::Config("DISPLAY is empty".to_owned()));
    }

    // macOS XQuartz / launchd Unix socket path (starts with '/').
    if trimmed.starts_with('/') {
        let (socket_path, display_number, screen_number) = parse_launchd_display(trimmed);
        return Ok(X11Display {
            raw: trimmed.to_owned(),
            host: None,
            display_number,
            screen_number,
            endpoint: X11Endpoint::UnixSocket(socket_path),
        });
    }

    let (host_part, disp_screen) = trimmed.rsplit_once(':').ok_or_else(|| {
        OxError::Config(format!(
            "invalid DISPLAY '{trimmed}': missing ':' separator"
        ))
    })?;

    let (display_number, screen_number) = parse_display_and_screen(disp_screen, trimmed)?;
    let tcp_port = X11_TCP_BASE_PORT
        .checked_add(display_number)
        .ok_or_else(|| {
            OxError::Config(format!(
                "invalid DISPLAY '{trimmed}': display number {display_number} overflows TCP port"
            ))
        })?;

    let is_unix = host_part.is_empty() || host_part == "unix" || host_part.ends_with("/unix");

    if is_unix {
        #[cfg(unix)]
        let endpoint =
            X11Endpoint::UnixSocket(PathBuf::from(format!("/tmp/.X11-unix/X{display_number}")));
        #[cfg(windows)]
        let endpoint = X11Endpoint::Tcp {
            host: "127.0.0.1".to_owned(),
            port: tcp_port,
        };
        return Ok(X11Display {
            raw: trimmed.to_owned(),
            host: None,
            display_number,
            screen_number,
            endpoint,
        });
    }

    let clean_host = host_part
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host_part);
    if clean_host.is_empty() {
        return Err(OxError::Config(format!(
            "invalid DISPLAY '{trimmed}': empty host"
        )));
    }

    Ok(X11Display {
        raw: trimmed.to_owned(),
        host: Some(clean_host.to_owned()),
        display_number,
        screen_number,
        endpoint: X11Endpoint::Tcp {
            host: clean_host.to_owned(),
            port: tcp_port,
        },
    })
}

pub(super) fn parse_display_and_screen(disp_screen: &str, full: &str) -> Result<(u16, u16)> {
    let (disp_str, screen_str) = match disp_screen.split_once('.') {
        Some((d, s)) => (d, Some(s)),
        None => (disp_screen, None),
    };

    let display_number: u16 = disp_str.parse().map_err(|_| {
        OxError::Config(format!(
            "invalid DISPLAY '{full}': bad display number '{disp_str}'"
        ))
    })?;

    let screen_number: u16 = match screen_str {
        Some(s) => s.parse().map_err(|_| {
            OxError::Config(format!("invalid DISPLAY '{full}': bad screen number '{s}'"))
        })?,
        None => 0,
    };

    Ok((display_number, screen_number))
}

pub(super) fn parse_launchd_display(path: &str) -> (PathBuf, u16, u16) {
    if let Some((prefix, tail)) = path.rsplit_once(':')
        && let Ok((disp, screen)) = parse_display_and_screen(tail, path)
    {
        // Strip optional `.screen` suffix from the launchd socket path if present.
        let sock = if tail.contains('.') {
            format!("{prefix}:{disp}")
        } else {
            path.to_owned()
        };
        return (PathBuf::from(sock), disp, screen);
    }
    (PathBuf::from(path), 0, 0)
}

/// Parse the `DISPLAY` environment variable.
pub fn parse_env_display() -> Result<X11Display> {
    let raw = std::env::var("DISPLAY")
        .map_err(|_| OxError::Config("DISPLAY environment variable is not set".to_owned()))?;
    parse_display(&raw)
}

/// Generate a cryptographically random 128-bit `MIT-MAGIC-COOKIE-1` token
/// encoded as 32 lowercase hexadecimal characters.
pub fn generate_mit_magic_cookie() -> Result<String> {
    let mut bytes = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|err| OxError::Crypto(format!("OsRng failed generating X11 cookie: {err}")))?;
    Ok(hex::encode(bytes))
}

/// Validate a 128-bit `MIT-MAGIC-COOKIE-1` hex string and decode its 16 raw
/// bytes.
pub fn validate_mit_magic_cookie(cookie_hex: &str) -> Result<[u8; 16]> {
    if cookie_hex.len() != 32 {
        return Err(OxError::Protocol(format!(
            "X11 MIT-MAGIC-COOKIE-1 must be 32 hex chars, got {}",
            cookie_hex.len()
        )));
    }
    let decoded = hex::decode(cookie_hex)
        .map_err(|err| OxError::Protocol(format!("invalid X11 cookie hex: {err}")))?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&decoded);
    Ok(out)
}

impl AsyncRead for X11Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for X11Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_flush(cx),
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            #[cfg(unix)]
            Self::Unix(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}
