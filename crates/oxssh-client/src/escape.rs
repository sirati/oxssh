//! Pure lock-free OpenSSH start-of-line interactive escape processor (`~.`, `~C`,
//! `~#`, `~^Z`, `~D`, `~P`, `~H`, `~S`, `~0`, `~?`, `~~`) and `~C` interactive
//! command-line parser.
//!
//! Zero locks, zero `unsafe` code.

use oxssh_config::{
    EscapeChar, parse_dynamic_forward, parse_forward_spec,
};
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

impl EscapeProcessor {
    /// Create a new escape processor using `escape` (typically `EscapeChar::Char(b'~')`).
    pub fn new(escape: EscapeChar) -> Self {
        Self {
            escape,
            at_line_start: true,
            pending_escape: false,
        }
    }

    /// Return the configured escape character.
    pub fn escape_char(&self) -> EscapeChar {
        self.escape
    }

    /// Reset line-boundary state (e.g. after returning from `~C` or `~^Z`).
    pub fn reset_line_start(&mut self) {
        self.at_line_start = true;
        self.pending_escape = false;
    }

    /// Feed a chunk of raw user keystrokes and collect all emitted [`EscapeEvent`]s in order.
    pub fn feed(&mut self, input: &[u8]) -> Vec<EscapeEvent> {
        let EscapeChar::Char(esc) = self.escape else {
            if input.is_empty() {
                return Vec::new();
            }
            return vec![EscapeEvent::ForwardBytes(input.to_vec())];
        };

        let mut events = Vec::new();
        let mut buf = Vec::new();

        let flush_buf = |buf: &mut Vec<u8>, events: &mut Vec<EscapeEvent>| {
            if !buf.is_empty() {
                events.push(EscapeEvent::ForwardBytes(std::mem::take(buf)));
            }
        };

        for &b in input {
            if self.pending_escape {
                self.pending_escape = false;
                match b {
                    b'.' => {
                        flush_buf(&mut buf, &mut events);
                        events.push(EscapeEvent::Disconnect);
                        self.at_line_start = true;
                    }
                    b'C' => {
                        flush_buf(&mut buf, &mut events);
                        events.push(EscapeEvent::OpenCommandLine);
                        self.at_line_start = true;
                    }
                    b'#' => {
                        flush_buf(&mut buf, &mut events);
                        events.push(EscapeEvent::ListForwards);
                        self.at_line_start = true;
                    }
                    0x1a => {
                        // Ctrl-Z (`^Z`)
                        flush_buf(&mut buf, &mut events);
                        events.push(EscapeEvent::Suspend);
                        self.at_line_start = true;
                    }
                    b'D' => {
                        flush_buf(&mut buf, &mut events);
                        events.push(EscapeEvent::ToggleScreenDiff);
                        self.at_line_start = true;
                    }
                    b'P' => {
                        flush_buf(&mut buf, &mut events);
                        events.push(EscapeEvent::TogglePredictiveEcho);
                        self.at_line_start = true;
                    }
                    b'H' => {
                        flush_buf(&mut buf, &mut events);
                        events.push(EscapeEvent::ToggleShellAssist);
                        self.at_line_start = true;
                    }
                    b'S' => {
                        flush_buf(&mut buf, &mut events);
                        events.push(EscapeEvent::ToggleStatsOverlay);
                        self.at_line_start = true;
                    }
                    b'0' => {
                        flush_buf(&mut buf, &mut events);
                        events.push(EscapeEvent::DisableAllEnhancements);
                        self.at_line_start = true;
                    }
                    b'?' => {
                        flush_buf(&mut buf, &mut events);
                        events.push(EscapeEvent::PrintHelp);
                        self.at_line_start = true;
                    }
                    c if c == esc => {
                        // `~~` sends one literal escape character and leaves line-start state.
                        buf.push(esc);
                        self.at_line_start = false;
                    }
                    other => {
                        // Unrecognized escape sequence: forward both escape char and `other`.
                        buf.push(esc);
                        buf.push(other);
                        self.at_line_start = matches!(other, b'\r' | b'\n');
                    }
                }
                continue;
            }

            if self.at_line_start && b == esc {
                self.pending_escape = true;
                continue;
            }

            buf.push(b);
            self.at_line_start = matches!(b, b'\r' | b'\n');
        }

        flush_buf(&mut buf, &mut events);
        events
    }
}

/// Format the OpenSSH-style `~?` help message using the configured escape character.
pub fn format_escape_help(escape: EscapeChar) -> String {
    let sym = match escape {
        EscapeChar::None => return "Escape character is disabled (none).\r\n".to_owned(),
        EscapeChar::Char(b) => EscapeChar::Char(b).to_string(),
    };
    format!(
        "Supported escape sequences:\r\n\
         {sym}.   - terminate connection (and any multiplexed sessions)\r\n\
         {sym}C   - open a command line (-L, -R, -D, -KL, -KR, -KD, raw, screen-diff, predict, shell-assist, stats)\r\n\
         {sym}#   - list forwarded connections\r\n\
         {sym}^Z  - suspend oxssh\r\n\
         {sym}D   - toggle screen-diff terminal buffering\r\n\
         {sym}P   - toggle predictive local echo\r\n\
         {sym}H   - toggle shell-assist local history and completion\r\n\
         {sym}S   - toggle draggable live connection statistics HUD\r\n\
         {sym}0   - disable all extra terminal features (raw passthrough)\r\n\
         {sym}?   - this message and live connection status\r\n\
         {sym}{sym}   - send the escape character by typing it twice\r\n\
         (Note that escapes are only recognized immediately after newline.)\r\n"
    )
}

/// Format the help message for the `~C` interactive command line.
pub fn format_command_line_help() -> &'static str {
    "Commands:\r\n\
      -L[bind_address:]port:host:hostport    Request local forward\r\n\
      -R[bind_address:]port:host:hostport    Request remote forward\r\n\
      -D[bind_address:]port                  Request dynamic forward\r\n\
      -KL[bind_address:]port                 Cancel local forward\r\n\
      -KR[bind_address:]port                 Cancel remote forward\r\n\
      -KD[bind_address:]port                 Cancel dynamic forward\r\n\
      screen-diff [on|off|toggle]            Toggle screen-diff buffering\r\n\
      predict [on|off|toggle]                Toggle predictive local echo\r\n\
      shell-assist [on|off|toggle]           Toggle local history and completion\r\n\
      stats [on|off|toggle]                  Toggle floating connection stats HUD\r\n\
      raw                                    Disable all extra terminal features\r\n"
}

/// Parse a line typed at the `~C` (`oxssh>`) interactive command prompt.
pub fn parse_escape_command(line: &str) -> Result<EscapeCommand> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(EscapeCommand::Noop);
    }
    if trimmed.eq_ignore_ascii_case("help") || trimmed == "?" {
        return Ok(EscapeCommand::Help);
    }

    let mut parts = trimmed.split_whitespace();
    let first = parts.next().unwrap_or("");
    let rest_str = parts.collect::<Vec<_>>().join(" ");

    let extract_arg = |prefix: &str| -> Result<String> {
        let attached = &first[prefix.len()..];
        let val = if !attached.is_empty() {
            if rest_str.is_empty() {
                attached.to_owned()
            } else {
                format!("{attached} {rest_str}")
            }
        } else {
            rest_str.clone()
        };
        let val = val.trim().to_owned();
        if val.is_empty() {
            return Err(OxError::Config(format!(
                "missing forwarding specification for {prefix}"
            )));
        }
        Ok(val)
    };

    if first.starts_with("-KL") {
        let arg = extract_arg("-KL")?;
        return Ok(EscapeCommand::CancelForward(parse_cancel_target(
            &arg, false, false,
        )?));
    }
    if first.starts_with("-KR") {
        let arg = extract_arg("-KR")?;
        return Ok(EscapeCommand::CancelForward(parse_cancel_target(
            &arg, true, false,
        )?));
    }
    if first.starts_with("-KD") {
        let arg = extract_arg("-KD")?;
        return Ok(EscapeCommand::CancelForward(parse_cancel_target(
            &arg, false, true,
        )?));
    }
    if first.starts_with("-L") {
        let arg = extract_arg("-L")?;
        return Ok(EscapeCommand::AddForward(parse_forward_spec(&arg, false)?));
    }
    if first.starts_with("-R") {
        let arg = extract_arg("-R")?;
        return Ok(EscapeCommand::AddForward(parse_forward_spec(&arg, true)?));
    }
    if first.starts_with("-D") {
        let arg = extract_arg("-D")?;
        return Ok(EscapeCommand::AddForward(parse_dynamic_forward(&arg)?));
    }

    let lower = first.to_ascii_lowercase();
    if lower == "raw" {
        if !rest_str.is_empty() {
            return Err(OxError::Config(format!(
                "unexpected arguments for 'raw': '{rest_str}'"
            )));
        }
        return Ok(EscapeCommand::SetFeature {
            feature: EscapeFeature::All,
            enabled: Some(false),
        });
    }
    let feature = match lower.as_str() {
        "screen-diff" | "screendiff" | "diff" | "buffer" => Some(EscapeFeature::ScreenDiff),
        "predict" | "predictive" | "predictive-echo" => Some(EscapeFeature::PredictiveEcho),
        "shell-assist" | "shellassist" | "history" | "assist" => Some(EscapeFeature::ShellAssist),
        "stats" | "hud" | "overlay" => Some(EscapeFeature::StatsOverlay),
        _ => None,
    };
    if let Some(feature) = feature {
        let arg = rest_str.trim().to_ascii_lowercase();
        let enabled = match arg.as_str() {
            "" | "toggle" => None,
            "on" | "yes" | "true" | "1" | "enable" => Some(true),
            "off" | "no" | "false" | "0" | "disable" => Some(false),
            _ => {
                return Err(OxError::Config(format!(
                    "invalid state '{rest_str}' for '{first}' (expected on, off, or toggle)"
                )));
            }
        };
        return Ok(EscapeCommand::SetFeature { feature, enabled });
    }

    Err(OxError::Config(format!(
        "unsupported command '{trimmed}' (type 'help' for supported commands)"
    )))
}

fn parse_cancel_target(arg: &str, is_remote: bool, is_dynamic: bool) -> Result<CancelTarget> {
    if is_dynamic {
        let spec = parse_dynamic_forward(arg)?;
        return match spec {
            ForwardSpec::DynamicSocks {
                bind_host,
                bind_port,
            } => Ok(CancelTarget::DynamicBind {
                bind_host,
                bind_port,
            }),
            other => Ok(CancelTarget::ExactSpec(other)),
        };
    }

    // First try full forward spec (e.g. `-KL 8080:localhost:80` or `-KL udp:5353:8.8.8.8:53`).
    if let Ok(spec) = parse_forward_spec(arg, is_remote) {
        // Note: `-KR 9000` parses as `ReverseDynamicSocks`, which could also mean canceling
        // a remote TCP forward bound on port 9000. Convert single bind-only specs cleanly.
        if is_remote
            && let ForwardSpec::ReverseDynamicSocks {
                bind_host,
                bind_port,
            } = spec
        {
            return Ok(CancelTarget::RemoteBind(ForwardEndpoint::Tcp {
                host: bind_host,
                port: bind_port,
            }));
        }
        return Ok(CancelTarget::ExactSpec(spec));
    }

    // Otherwise parse as a bind endpoint alone (`8080`, `127.0.0.1:8080`, `udp:5353`, `/a.sock`).
    let ep = parse_bind_only_endpoint(arg)?;
    if is_remote {
        Ok(CancelTarget::RemoteBind(ep))
    } else {
        Ok(CancelTarget::LocalBind(ep))
    }
}

fn parse_bind_only_endpoint(raw: &str) -> Result<ForwardEndpoint> {
    let trimmed = raw.trim();
    if let Some(p) = trimmed
        .strip_prefix("unix://")
        .or_else(|| trimmed.strip_prefix("unix:"))
    {
        return Ok(ForwardEndpoint::Unix(std::path::PathBuf::from(p)));
    }
    let (is_udp, body) = if let Some(rest) = trimmed
        .strip_prefix("udp://")
        .or_else(|| trimmed.strip_prefix("udp/"))
        .or_else(|| trimmed.strip_prefix("udp:"))
    {
        (true, rest)
    } else {
        (false, trimmed)
    };

    if !is_udp && (body.starts_with('/') || body.starts_with("./") || body.starts_with("../")) {
        return Ok(ForwardEndpoint::Unix(std::path::PathBuf::from(body)));
    }

    // Reuse `parse_dynamic_forward` for `[bind_host:]port` parsing (handles IPv6 brackets, `*`, empty `:port`).
    let ForwardSpec::DynamicSocks {
        bind_host,
        bind_port,
    } = parse_dynamic_forward(body)?
    else {
        return Err(OxError::Config(format!(
            "invalid cancel forward bind endpoint '{raw}'"
        )));
    };

    if is_udp {
        Ok(ForwardEndpoint::Udp {
            host: bind_host,
            port: bind_port,
        })
    } else {
        Ok(ForwardEndpoint::Tcp {
            host: bind_host,
            port: bind_port,
        })
    }
}
