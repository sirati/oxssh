use super::*;

impl CliArgs {
    pub(super) fn parse_long_option(
        &mut self,
        body: &str,
        argv: &[String],
        idx: &mut usize,
    ) -> Result<()> {
        let (name, inline_val) = match body.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (body, None),
        };

        let take_value = |inline: Option<&str>, idx: &mut usize| -> Result<String> {
            if let Some(v) = inline {
                return Ok(v.to_owned());
            }
            if *idx < argv.len() {
                let v = argv[*idx].clone();
                *idx += 1;
                Ok(v)
            } else {
                Err(OxError::Config(format!(
                    "option '--{name}' requires an argument"
                )))
            }
        };

        let reject_inline = |inline: Option<&str>| -> Result<()> {
            if inline.is_some() {
                return Err(OxError::Config(format!(
                    "option '--{name}' does not take a value"
                )));
            }
            Ok(())
        };

        match name {
            "help" => {
                reject_inline(inline_val)?;
                self.print_help = true;
            }
            "version" => {
                reject_inline(inline_val)?;
                self.print_version = true;
            }
            "transport" => {
                let v = take_value(inline_val, idx)?;
                self.transport = Some(parse_transport_mode(&v)?);
            }
            "redundancy" => {
                let v = take_value(inline_val, idx)?;
                self.redundancy = Some(parse_redundancy_mode(&v)?);
            }
            "udpmux-links" => {
                let v = take_value(inline_val, idx)?;
                let n: usize = v
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid --udpmux-links value '{v}'")))?;
                if n == 0 {
                    return Err(OxError::Config("--udpmux-links must be at least 1".into()));
                }
                self.udpmux_links = Some(n);
            }
            "quic-port" => {
                let v = take_value(inline_val, idx)?;
                let p = parse_port_nonzero(&v, "--quic-port")?;
                self.quic_port = Some(p);
            }
            "attach" => {
                let v = take_value(inline_val, idx)?;
                if v.is_empty() {
                    return Err(OxError::Config(
                        "--attach requires a session name or ID".into(),
                    ));
                }
                self.attach = Some(v);
            }
            "list-sessions" => {
                reject_inline(inline_val)?;
                self.list_sessions = true;
            }
            "end-session" => {
                let v = take_value(inline_val, idx)?;
                if v.is_empty() {
                    return Err(OxError::Config(
                        "--end-session requires a session name or ID".into(),
                    ));
                }
                self.end_session = Some(v);
            }
            "no-zero-rtt" => {
                reject_inline(inline_val)?;
                self.no_zero_rtt = true;
            }
            "url-path" => {
                let v = take_value(inline_val, idx)?;
                if !v.starts_with('/') {
                    return Err(OxError::Config(format!(
                        "--url-path must start with '/' (got '{v}')"
                    )));
                }
                self.url_path = Some(v);
            }
            "doctor" => {
                reject_inline(inline_val)?;
                self.doctor = true;
            }
            "screen-diff" => {
                let mode = if let Some(v) = inline_val {
                    parse_screen_diff_mode(v)?
                } else if *idx < argv.len()
                    && let Ok(parsed) = parse_screen_diff_mode(&argv[*idx])
                {
                    *idx += 1;
                    parsed
                } else {
                    ScreenDiffMode::Yes
                };
                self.screen_diff = Some(mode);
            }
            "predict" => {
                let mode = if let Some(v) = inline_val {
                    parse_predictive_echo_mode(v)?
                } else if *idx < argv.len()
                    && let Ok(parsed) = parse_predictive_echo_mode(&argv[*idx])
                {
                    *idx += 1;
                    parsed
                } else {
                    PredictiveEchoConfigMode::Auto
                };
                self.predictive_echo = Some(mode);
            }
            "predict-underline" => {
                reject_inline(inline_val)?;
                self.predict_underline = Some(true);
            }
            "no-predict-underline" => {
                reject_inline(inline_val)?;
                self.predict_underline = Some(false);
            }
            "predict-threshold-ms" => {
                let v = take_value(inline_val, idx)?;
                let ms: u32 = v.parse().map_err(|_| {
                    OxError::Config(format!("invalid --predict-threshold-ms value '{v}'"))
                })?;
                self.predict_threshold_ms = Some(ms);
            }
            "shell-assist" => {
                reject_inline(inline_val)?;
                self.shell_assist = Some(true);
            }
            "no-shell-assist" => {
                reject_inline(inline_val)?;
                self.shell_assist = Some(false);
            }
            "shell-assist-max-history" => {
                let v = take_value(inline_val, idx)?;
                let n: usize = v.parse().map_err(|_| {
                    OxError::Config(format!("invalid --shell-assist-max-history value '{v}'"))
                })?;
                self.shell_assist_max_history = Some(n);
            }
            "nested-passthrough" => {
                reject_inline(inline_val)?;
                self.nested_terminal_passthrough = Some(true);
            }
            "no-nested-passthrough" => {
                reject_inline(inline_val)?;
                self.nested_terminal_passthrough = Some(false);
            }
            "persist" => {
                reject_inline(inline_val)?;
                self.persist_session = Some(true);
            }
            "no-persist" => {
                reject_inline(inline_val)?;
                self.persist_session = Some(false);
            }
            "restore-terminal-session" => {
                reject_inline(inline_val)?;
                self.restore_terminal_session = true;
            }
            "wait-for-network" => {
                reject_inline(inline_val)?;
                self.wait_for_network = true;
            }
            "install-macos-reconnect" => {
                reject_inline(inline_val)?;
                self.install_macos_reconnect = true;
            }
            "uninstall-macos-reconnect" => {
                reject_inline(inline_val)?;
                self.uninstall_macos_reconnect = true;
            }
            "multipath" => {
                let v = take_value(inline_val, idx)?;
                self.multipath = Some(parse_multipath_mode(&v)?);
            }
            "tcp-companion" => {
                let mode = if let Some(v) = inline_val {
                    parse_tcp_companion_mode(v)?
                } else if *idx < argv.len()
                    && let Ok(parsed) = parse_tcp_companion_mode(&argv[*idx])
                {
                    *idx += 1;
                    parsed
                } else {
                    TcpCompanionMode::Yes
                };
                self.tcp_companion = Some(mode);
            }
            "no-tcp-companion" => {
                reject_inline(inline_val)?;
                self.tcp_companion = Some(TcpCompanionMode::No);
            }
            "alt-host" => {
                let v = take_value(inline_val, idx)?;
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    return Err(OxError::Config(
                        "--alt-host requires a non-empty target".into(),
                    ));
                }
                self.alt_hostnames.push(trimmed.to_owned());
            }
            "shell-init" => {
                let v = take_value(inline_val, idx)?;
                self.shell_init = Some(parse_shell_init_kind(&v)?);
            }
            "completions" => {
                let v = take_value(inline_val, idx)?;
                self.completions = Some(parse_completion_shell(&v)?);
            }
            other => {
                return Err(OxError::Config(format!("unknown option '--{other}'")));
            }
        }
        Ok(())
    }
}
