//! X11 forwarding helpers: `DISPLAY` parsing, cryptographically random 128-bit
//! `MIT-MAGIC-COOKIE-1` generation, local X11 server connection (Unix domain
//! socket `/tmp/.X11-unix/X<n>` or TCP port `6000 + n`), and safe stdin-driven
//! `xauth add` / `xauth remove` invocation.
//!
//! Zero locks are used anywhere in this module.

use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll};

use oxssh_core::{OxError, Result};
use rand::TryRngCore;
use rand::rngs::OsRng;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::process::Command;

/// Standard X11 cookie authentication protocol name.
pub const X11_AUTH_PROTOCOL: &str = "MIT-MAGIC-COOKIE-1";

/// Base TCP port for X11 display connections (`6000 + display_number`).
pub const X11_TCP_BASE_PORT: u16 = 6000;

/// Resolved local transport target for an X11 display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X11Endpoint {
    UnixSocket(PathBuf),
    Tcp { host: String, port: u16 },
}

/// Parsed `DISPLAY` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X11Display {
    pub raw: String,
    pub host: Option<String>,
    pub display_number: u16,
    pub screen_number: u16,
    pub endpoint: X11Endpoint,
}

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
        OxError::Config(format!("invalid DISPLAY '{trimmed}': missing ':' separator"))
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
        let endpoint = X11Endpoint::UnixSocket(PathBuf::from(format!(
            "/tmp/.X11-unix/X{display_number}"
        )));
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

fn parse_display_and_screen(disp_screen: &str, full: &str) -> Result<(u16, u16)> {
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
            OxError::Config(format!(
                "invalid DISPLAY '{full}': bad screen number '{s}'"
            ))
        })?,
        None => 0,
    };

    Ok((display_number, screen_number))
}

fn parse_launchd_display(path: &str) -> (PathBuf, u16, u16) {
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

/// Async stream connected to a local X11 display server.
pub enum X11Stream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    Tcp(tokio::net::TcpStream),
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

fn validate_xauth_token(label: &str, value: &str) -> Result<()> {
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

async fn run_xauth_script(xauth_bin: Option<&Path>, script: &str) -> Result<()> {
    let bin = xauth_bin.unwrap_or_else(|| Path::new("xauth"));
    let mut child = Command::new(bin)
        .args(["-q", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                OxError::Unsupported(format!(
                    "xauth executable '{}' not found",
                    bin.display()
                ))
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn parse_display_variants() {
        let d0 = parse_display(":0").expect(":0");
        assert_eq!(d0.display_number, 0);
        assert_eq!(d0.screen_number, 0);
        #[cfg(unix)]
        assert_eq!(
            d0.endpoint,
            X11Endpoint::UnixSocket(PathBuf::from("/tmp/.X11-unix/X0"))
        );

        let d10 = parse_display("unix:10.2").expect("unix:10.2");
        assert_eq!(d10.display_number, 10);
        assert_eq!(d10.screen_number, 2);
        #[cfg(unix)]
        assert_eq!(
            d10.endpoint,
            X11Endpoint::UnixSocket(PathBuf::from("/tmp/.X11-unix/X10"))
        );

        let tcp = parse_display("localhost:11.0").expect("localhost:11.0");
        assert_eq!(tcp.display_number, 11);
        assert_eq!(tcp.screen_number, 0);
        assert_eq!(
            tcp.endpoint,
            X11Endpoint::Tcp {
                host: "localhost".to_owned(),
                port: 6011
            }
        );

        let v6 = parse_display("[::1]:5.1").expect("[::1]:5.1");
        assert_eq!(
            v6.endpoint,
            X11Endpoint::Tcp {
                host: "::1".to_owned(),
                port: 6005
            }
        );

        let mac = parse_display("/private/tmp/com.apple.launchd.abc/org.xquartz:0")
            .expect("launchd display");
        assert_eq!(
            mac.endpoint,
            X11Endpoint::UnixSocket(PathBuf::from(
                "/private/tmp/com.apple.launchd.abc/org.xquartz:0"
            ))
        );

        assert!(parse_display("").is_err());
        assert!(parse_display("no-colon").is_err());
        assert!(parse_display(":65000").is_err());
    }

    #[test]
    fn mit_magic_cookie_generation_and_validation() {
        let c1 = generate_mit_magic_cookie().expect("cookie 1");
        let c2 = generate_mit_magic_cookie().expect("cookie 2");
        assert_eq!(c1.len(), 32);
        assert_eq!(c2.len(), 32);
        assert_ne!(c1, c2);
        assert!(c1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        validate_mit_magic_cookie(&c1).expect("valid cookie");
        assert!(validate_mit_magic_cookie("short").is_err());
        assert!(validate_mit_magic_cookie(&"z".repeat(32)).is_err());
    }

    #[test]
    fn xauth_script_formatting_and_injection_rejection() {
        let cookie = generate_mit_magic_cookie().expect("cookie");
        let add = format_xauth_add_script("unix:10.0", X11_AUTH_PROTOCOL, &cookie).expect("add");
        assert_eq!(
            add,
            format!("remove unix:10.0\nadd unix:10.0 MIT-MAGIC-COOKIE-1 {cookie}\n")
        );

        let rem = format_xauth_remove_script("unix:10.0").expect("rem");
        assert_eq!(rem, "remove unix:10.0\n");

        // Reject newline/whitespace injection attempts.
        assert!(format_xauth_add_script("unix:10\nadd :0 . deadbeef", X11_AUTH_PROTOCOL, &cookie).is_err());
        assert!(format_xauth_remove_script("unix:10 extra").is_err());
    }

    #[tokio::test]
    async fn connect_local_x11_tcp_roundtrip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tcp");
        let port = listener.local_addr().expect("addr").port();
        let display = X11Display {
            raw: format!("127.0.0.1:{}", port.saturating_sub(X11_TCP_BASE_PORT)),
            host: Some("127.0.0.1".to_owned()),
            display_number: 0,
            screen_number: 0,
            endpoint: X11Endpoint::Tcp {
                host: "127.0.0.1".to_owned(),
                port,
            },
        };

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 16];
            let n = sock.read(&mut buf).await.expect("read");
            sock.write_all(&buf[..n]).await.expect("write");
        });

        let mut client = connect_local_x11(&display).await.expect("connect_local_x11");
        client.write_all(b"x11-hello").await.expect("write");
        let mut resp = [0u8; 16];
        let n = client.read(&mut resp).await.expect("read");
        assert_eq!(&resp[..n], b"x11-hello");
        server.await.expect("server join");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn connect_local_x11_unix_roundtrip_and_xauth_stdin() {
        use std::fs::Permissions;
        use std::os::unix::fs::PermissionsExt;

        let mut rnd = [0u8; 8];
        OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
        let dir = std::env::temp_dir().join(format!("oxssh-x11-{}", hex::encode(rnd)));
        crate::privsep::create_private_dir(&dir).expect("private dir");
        let sock_path = dir.join("X99");

        let listener = tokio::net::UnixListener::bind(&sock_path).expect("bind unix");
        let display = X11Display {
            raw: ":99".to_owned(),
            host: None,
            display_number: 99,
            screen_number: 0,
            endpoint: X11Endpoint::UnixSocket(sock_path.clone()),
        };

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 16];
            let n = sock.read(&mut buf).await.expect("read");
            sock.write_all(&buf[..n]).await.expect("write");
        });

        let mut client = connect_local_x11(&display).await.expect("connect unix x11");
        client.write_all(b"x11-unix").await.expect("write");
        let mut resp = [0u8; 16];
        let n = client.read(&mut resp).await.expect("read");
        assert_eq!(&resp[..n], b"x11-unix");
        server.await.expect("server join");

        // Verify xauth_add / xauth_remove pass `-q -` in argv and deliver
        // secret cookie exclusively via stdin.
        let capture = dir.join("xauth_stdin.txt");
        let argv_capture = dir.join("xauth_argv.txt");
        let fake_xauth = dir.join("fake-xauth.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s' \"$*\" > \"{}\"\ncat > \"{}\"\n",
            argv_capture.display(),
            capture.display()
        );
        std::fs::write(&fake_xauth, script).expect("write fake xauth");
        std::fs::set_permissions(&fake_xauth, Permissions::from_mode(0o700)).expect("chmod");

        let cookie = generate_mit_magic_cookie().expect("cookie");
        xauth_add(Some(&fake_xauth), "unix:10.0", X11_AUTH_PROTOCOL, &cookie)
            .await
            .expect("xauth_add");
        let captured_argv = std::fs::read_to_string(&argv_capture).expect("read argv");
        let captured_stdin = std::fs::read_to_string(&capture).expect("read stdin");
        assert_eq!(captured_argv, "-q -");
        assert!(!captured_argv.contains(&cookie));
        assert!(captured_stdin.contains(&format!("add unix:10.0 MIT-MAGIC-COOKIE-1 {cookie}")));

        xauth_remove(Some(&fake_xauth), "unix:10.0")
            .await
            .expect("xauth_remove");
        let captured_rem = std::fs::read_to_string(&capture).expect("read stdin rem");
        assert_eq!(captured_rem, "remove unix:10.0\n");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
