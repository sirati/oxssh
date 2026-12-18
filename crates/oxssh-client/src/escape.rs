//! Pure lock-free OpenSSH start-of-line interactive escape processor (`~.`, `~C`,
//! `~#`, `~^Z`, `~D`, `~P`, `~H`, `~S`, `~0`, `~?`, `~~`) and `~C` interactive
//! command-line parser.
//!
//! Zero locks, zero `unsafe` code.

use oxssh_config::{EscapeChar, parse_dynamic_forward, parse_forward_spec};
use oxssh_core::{ForwardEndpoint, ForwardSpec, OxError, Result};

/// Live interactive terminal enhancement that can be toggled via escape sequences or `~C`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EscapeFeature {
    /// Double-sided screen-diff terminal buffering (`--screen-diff`).
    ScreenDiff,
    /// Predictive local echo (`--predict`).
    PredictiveEcho,
    /// Local Bash/Zsh history & completion assist (`--shell-assist`).
    ShellAssist,
    /// Draggable live connection-statistics floating HUD overlay (`~S`).
    StatsOverlay,
    /// All extra interactive terminal features at once (raw passthrough).
    All,
}

/// Event emitted by [`EscapeProcessor::feed`] when scanning raw interactive user input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscapeEvent {
    /// Ordinary bytes to forward to the remote session (including literal `~~` or unknown `~x`).
    ForwardBytes(Vec<u8>),
    /// `~.` — disconnect immediately.
    Disconnect,
    /// `~C` — open interactive command prompt (`-L`, `-R`, `-D`, `-KL`, `-KR`, `-KD`, feature toggles).
    OpenCommandLine,
    /// `~#` — list open forwarded listeners/connections.
    ListForwards,
    /// `~^Z` — suspend client process (`SIGTSTP` on Unix).
    Suspend,
    /// `~D` — toggle double-sided screen-diff terminal buffering on/off.
    ToggleScreenDiff,
    /// `~P` — toggle predictive local echo on/off.
    TogglePredictiveEcho,
    /// `~H` — toggle shell-assist local history and tab completion on/off.
    ToggleShellAssist,
    /// `~S` — toggle draggable floating connection statistics HUD overlay.
    ToggleStatsOverlay,
    /// `~0` — disable all extra terminal features and switch live session to raw passthrough.
    DisableAllEnhancements,
    /// `~?` — print supported escape sequences.
    PrintHelp,
}

/// Target specified to `-KL`, `-KR`, or `-KD` inside the `~C` interactive command prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelTarget {
    /// Exact [`ForwardSpec`] match (e.g. `-KL 8080:localhost:80`).
    ExactSpec(ForwardSpec),
    /// Cancel local forward by bind endpoint (e.g. `-KL 8080`, `-KL 127.0.0.1:8080`, `-KL /a.sock`).
    LocalBind(ForwardEndpoint),
    /// Cancel remote forward by bind endpoint (e.g. `-KR 9000`, `-KR 0.0.0.0:9000`, `-KR /r.sock`).
    RemoteBind(ForwardEndpoint),
    /// Cancel dynamic SOCKS forward by bind host/port (e.g. `-KD 1080`, `-KD 127.0.0.1:1080`).
    DynamicBind { bind_host: String, bind_port: u16 },
}

/// Parsed command entered at the `~C` (`oxssh>`) interactive prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscapeCommand {
    /// Blank line — do nothing and return to session.
    Noop,
    /// `help` / `?` — print `~C` command help.
    Help,
    /// `-L`, `-R`, or `-D` — add a live forwarding listener.
    AddForward(ForwardSpec),
    /// `-KL`, `-KR`, or `-KD` — cancel an active forwarding listener.
    CancelForward(CancelTarget),
    /// Toggle or explicitly set a live terminal enhancement (`raw`, `screen-diff`, `predict`, `shell-assist`).
    SetFeature {
        feature: EscapeFeature,
        /// `Some(true)` = enable, `Some(false)` = disable, `None` = toggle.
        enabled: Option<bool>,
    },
}

/// Pure, lock-free state machine implementing OpenSSH start-of-line escape sequences.
///
/// Escape sequences are recognized only at the beginning of a session or immediately
/// following a newline (`\r` or `\n`), across arbitrary input chunk boundaries.
#[derive(Debug, Clone)]
pub struct EscapeProcessor {
    escape: EscapeChar,
    at_line_start: bool,
    pending_escape: bool,
}

mod escape_processor;
pub use escape_processor::*;
mod parse_bind_only_endpoint;
use parse_bind_only_endpoint::*;
