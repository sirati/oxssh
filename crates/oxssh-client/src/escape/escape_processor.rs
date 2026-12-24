use super::*;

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

    /// Returns `true` if the escape processor is currently at a line boundary.
    #[must_use]
    pub const fn at_line_start(&self) -> bool {
        self.at_line_start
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
