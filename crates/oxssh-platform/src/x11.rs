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

/// Async stream connected to a local X11 display server.
pub enum X11Stream {
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
    Tcp(tokio::net::TcpStream),
}

#[cfg(test)]
mod tests;

mod parse_display;
pub use parse_display::*;
mod xauth;
pub use xauth::*;
