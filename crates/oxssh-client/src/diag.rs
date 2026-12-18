//! OpenSSH-parity verbose diagnostics (`-v`/`-vv`/`-vvv`, `-o LogLevel=...`, `-E <log_file>`).
//!
//! Architectural invariants:
//! - `#![forbid(unsafe_code)]`: zero unsafe code.
//! - Zero locks: uses ONLY atomics (`AtomicU8`, `AtomicBool`), `OnceLock`, and POSIX
//!   `O_APPEND` file writes (`&std::fs::File: io::Write`). Never uses `Mutex` or `RwLock`.
//!
//! Level mapping:
//! - `-v` / `LogLevel=VERBOSE|DEBUG|DEBUG1`: version banner + `debug1:` lines
//! - `-vv` / `LogLevel=DEBUG2`: version banner + `debug1:` + `debug2:` lines
//! - `-vvv` / `LogLevel=DEBUG3`: version banner + `debug1:` + `debug2:` + `debug3:` lines
//!   (including fine-grained `oxssh_*` crate debug/trace events formatted as `debug3:`)
//! - `-q` / `LogLevel=QUIET`: suppresses warnings and all debug diagnostics
//!
//! Ambient `RUST_LOG` never suppresses explicit `-v`/`-vv`/`-vvv` or `-o LogLevel=DEBUG*`,
//! and noisy third-party tracing (`mio`, `quinn_proto`, `quinn_udp`, `rustls`, `h3`, `tokio`,
//! `russh`) is strictly excluded unless the user explicitly opts in via `RUST_LOG`.

use std::fmt::{self, Write as _};
use std::fs::{File, OpenOptions};
use std::io::{self, IsTerminal, Write as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use oxssh_config::{LogLevel, ResolvedHostConfig, expand_tilde};
use oxssh_core::{OxError, Result, TransportMode, paths};
use oxssh_platform::pty::RawModeGuard;
use tracing::field::{Field, Visit};
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::util::SubscriberInitExt;

use crate::cli::{CliArgs, VERSION_STRING};

/// Tracing target for OpenSSH `debug1:` diagnostic events emitted by library crates.
pub const TARGET_DEBUG1: &str = "oxssh_diag::d1";
/// Tracing target for OpenSSH `debug2:` diagnostic events emitted by library crates.
pub const TARGET_DEBUG2: &str = "oxssh_diag::d2";
/// Tracing target for OpenSSH `debug3:` diagnostic events emitted by library crates.
pub const TARGET_DEBUG3: &str = "oxssh_diag::d3";

/// Ordered internal diagnostic verbosity rank matching OpenSSH `LogLevel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum DiagLevel {
    Quiet = 0,
    Fatal = 1,
    Error = 2,
    Info = 3,
    Verbose = 4,
    Debug1 = 5,
    Debug2 = 6,
    Debug3 = 7,
}

static EFFECTIVE_LEVEL: AtomicU8 = AtomicU8::new(DiagLevel::Info as u8);
static RAW_MODE_ACTIVE: AtomicBool = AtomicBool::new(false);
static SESSION_ESTABLISHED: AtomicBool = AtomicBool::new(false);
static EXPLICIT_RUST_LOG: AtomicBool = AtomicBool::new(false);
static BANNER_EMITTED: AtomicBool = AtomicBool::new(false);
static LOG_FILE: OnceLock<File> = OnceLock::new();

/// RAII guard marking the remote session as established (suppressing unsolicited post-connect
/// stderr tracing diagnostics unless `-v`, `-E <log_file>`, or explicit `RUST_LOG` is active).
pub struct SessionEstablishedGuard {
    prev: bool,
}

/// RAII wrapper around [`RawModeGuard`] that flushes stderr cleanly before entering raw mode,
/// switches diagnostic line endings to `\r\n` while raw mode is active, and resets to `\n`
/// immediately after raw mode is restored.
pub struct RawModeDiagGuard {
    inner: Option<RawModeGuard>,
}

/// Lock-free `tracing` layer formatting OxSSH events cleanly in OpenSSH style.
pub struct OpenSshDiagLayer;

#[derive(Default)]
struct EventFieldVisitor {
    message: Option<String>,
    fields: Vec<(String, String)>,
}

/// Lock-free `MakeWriter` routing optional explicit `RUST_LOG` output to `-E <log_file>` or stderr.
#[derive(Clone, Copy)]
struct DiagMakeWriter;

struct DiagBufferWriter {
    buf: Vec<u8>,
}

/// Convenience macro for emitting OpenSSH `debug1:` lines in `oxssh-client`.
#[macro_export]
macro_rules! diag_debug1 {
    ($($arg:tt)*) => {
        $crate::diag::emit_debug1(format_args!($($arg)*))
    };
}

/// Convenience macro for emitting OpenSSH `debug2:` lines in `oxssh-client`.
#[macro_export]
macro_rules! diag_debug2 {
    ($($arg:tt)*) => {
        $crate::diag::emit_debug2(format_args!($($arg)*))
    };
}

/// Convenience macro for emitting OpenSSH `debug3:` lines in `oxssh-client`.
#[macro_export]
macro_rules! diag_debug3 {
    ($($arg:tt)*) => {
        $crate::diag::emit_debug3(format_args!($($arg)*))
    };
}

#[cfg(test)]
mod tests;

mod diag_level;
pub use diag_level::*;
mod output;
pub use output::*;
mod log_resolved_config;
pub use log_resolved_config::*;
mod event_field_visitor;
mod open_ssh_diag_layer;

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for DiagMakeWriter {
    type Writer = DiagBufferWriter;

    fn make_writer(&'a self) -> Self::Writer {
        DiagBufferWriter {
            buf: Vec::with_capacity(128),
        }
    }
}

mod install_subscriber;
use install_subscriber::*;
