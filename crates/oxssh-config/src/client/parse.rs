use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn apply_directive_line(
    raw_line: &str,
    state: &mut PartialClientConfig,
    active: bool,
    ctx: &PassContext<'_>,
    flags: &mut PassFlags,
    base_dir: Option<&Path>,
    include_stack: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<()> {
    let Some((keyword, rest)) = split_keyword_and_rest(raw_line) else {
        return Ok(());
    };
    let lower = keyword.to_ascii_lowercase();

    if lower == "include" {
        if !active {
            return Ok(());
        }
        let patterns = split_config_tokens(&rest)?;
        if patterns.is_empty() {
            return Err(OxError::Config(
                "Include requires at least one path pattern".into(),
            ));
        }
        for pat in patterns {
            let expanded = expand_tilde(&pat, &ctx.env.home_dir);
            let resolved_pattern = if expanded.is_absolute() {
                expanded
            } else if let Some(dir) = base_dir {
                dir.join(expanded)
            } else {
                ctx.env.home_dir.join(".ssh").join(expanded)
            };

            let pat_str = resolved_pattern.to_string_lossy().into_owned();
            let has_glob = pat_str.contains('*') || pat_str.contains('?') || pat_str.contains('[');
            if has_glob {
                let mut matches: Vec<PathBuf> = match glob::glob(&pat_str) {
                    Ok(paths) => paths
                        .collect::<std::result::Result<_, _>>()
                        .map_err(|e| OxError::Config(format!("cannot expand Include: {e}")))?,
                    Err(e) => {
                        return Err(OxError::Config(format!(
                            "invalid Include glob pattern '{pat}': {e}"
                        )));
                    }
                };
                matches.sort();
                for path in matches {
                    if path.is_file() {
                        evaluate_file(
                            &path,
                            state,
                            ctx,
                            flags,
                            include_stack,
                            depth + 1,
                            base_dir,
                        )?;
                    }
                }
            } else if resolved_pattern.is_file() {
                evaluate_file(
                    &resolved_pattern,
                    state,
                    ctx,
                    flags,
                    include_stack,
                    depth + 1,
                    base_dir,
                )?;
            }
        }
        return Ok(());
    }

    // `IgnoreUnknown` must be recorded whenever active so subsequent unknown options are ignored.
    if lower == "ignoreunknown" {
        if active {
            let tokens = split_config_tokens(&rest)?;
            for tok in tokens {
                for pat in tok.split(',') {
                    let trimmed = pat.trim();
                    if !trimmed.is_empty() && !state.ignore_unknown.iter().any(|s| s == trimmed) {
                        state.ignore_unknown.push(trimmed.to_string());
                    }
                }
            }
        }
        return Ok(());
    }

    // Validate inactive blocks too, without applying settings or running commands.
    let mut inactive;
    let state = if active {
        state
    } else {
        if !is_known_client_keyword(&lower) && is_ignored_unknown(&lower, &state.ignore_unknown) {
            return Ok(());
        }
        inactive = PartialClientConfig::default();
        &mut inactive
    };
    directives::apply(state, &keyword, &lower, &rest)
}

pub(super) fn parse_forward_agent(v: &str) -> ForwardAgentRaw {
    match v.to_ascii_lowercase().as_str() {
        "no" | "false" => ForwardAgentRaw::No,
        "yes" | "true" => ForwardAgentRaw::Yes,
        _ => {
            if let Some(env_var) = v.strip_prefix('$') {
                ForwardAgentRaw::EnvVar(env_var.to_string())
            } else {
                ForwardAgentRaw::Path(v.to_string())
            }
        }
    }
}

pub(super) fn parse_escape_char(v: &str) -> Result<EscapeChar> {
    if v.eq_ignore_ascii_case("none") {
        return Ok(EscapeChar::None);
    }
    let bytes = v.as_bytes();
    if bytes.len() == 1 {
        return Ok(EscapeChar::Char(bytes[0]));
    }
    if bytes.len() == 2 && bytes[0] == b'^' {
        let ch = bytes[1].to_ascii_uppercase();
        if (b'@'..=b'_').contains(&ch) {
            return Ok(EscapeChar::Char(ch - b'@'));
        }
    }
    Err(OxError::Config(format!("invalid EscapeChar '{v}'")))
}

pub(super) fn parse_obscure_keystroke_timing(v: &str) -> Result<ObscureKeystrokeTiming> {
    let lower = v.to_ascii_lowercase();
    match lower.as_str() {
        "no" => Ok(ObscureKeystrokeTiming::No),
        "yes" => Ok(ObscureKeystrokeTiming::Yes),
        _ => {
            if let Some(ms_str) = lower.strip_prefix("interval:") {
                let ms: u32 = ms_str.parse().map_err(|_| {
                    OxError::Config(format!("invalid ObscureKeystrokeTiming '{v}'"))
                })?;
                Ok(ObscureKeystrokeTiming::IntervalMs(ms))
            } else {
                Err(OxError::Config(format!(
                    "invalid ObscureKeystrokeTiming '{v}'"
                )))
            }
        }
    }
}

pub(super) fn parse_log_level(v: &str) -> Result<LogLevel> {
    match v.to_ascii_uppercase().as_str() {
        "QUIET" => Ok(LogLevel::Quiet),
        "FATAL" => Ok(LogLevel::Fatal),
        "ERROR" => Ok(LogLevel::Error),
        "INFO" => Ok(LogLevel::Info),
        "VERBOSE" => Ok(LogLevel::Verbose),
        "DEBUG" => Ok(LogLevel::Debug),
        "DEBUG1" => Ok(LogLevel::Debug1),
        "DEBUG2" => Ok(LogLevel::Debug2),
        "DEBUG3" => Ok(LogLevel::Debug3),
        _ => Err(OxError::Config(format!("invalid LogLevel '{v}'"))),
    }
}

pub(super) fn parse_add_keys_to_agent(tokens: &[String]) -> Result<AddKeysToAgent> {
    match tokens {
        [v] => match v.to_ascii_lowercase().as_str() {
            "no" | "false" => Ok(AddKeysToAgent::No),
            "yes" | "true" => Ok(AddKeysToAgent::Yes),
            "ask" => Ok(AddKeysToAgent::Ask),
            "confirm" => Ok(AddKeysToAgent::Confirm),
            _ => Ok(AddKeysToAgent::Timeout(parse_ssh_duration(v)?)),
        },
        [first, second] if first.eq_ignore_ascii_case("confirm") => {
            Ok(AddKeysToAgent::ConfirmTimeout(parse_ssh_duration(second)?))
        }
        _ => Err(OxError::Config(format!(
            "invalid AddKeysToAgent '{tokens:?}'"
        ))),
    }
}

/// Parses an OxSSH `TransportMode` string (`auto|quic|ssh3|ssh2|udpmux`).
pub fn parse_transport_mode(v: &str) -> Result<TransportMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(TransportMode::Auto),
        "quic" => Ok(TransportMode::Quic),
        "ssh3" | "h3" => Ok(TransportMode::Ssh3),
        "ssh2" | "ssh2tcp" | "tcp" => Ok(TransportMode::Ssh2Tcp),
        "udpmux" | "quicoverudpmux" => Ok(TransportMode::QuicOverUdpMux),
        _ => Err(OxError::Config(format!(
            "invalid TransportMode '{v}': expected auto|quic|ssh3|ssh2|udpmux"
        ))),
    }
}

/// Parses an OxSSH `RedundancyMode` string (`auto|0|off|no|1|2|3`).
pub fn parse_redundancy_mode(v: &str) -> Result<RedundancyMode> {
    let lower = v.trim().to_ascii_lowercase();
    match lower.as_str() {
        "auto" => return Ok(RedundancyMode::Auto),
        "0" | "off" | "no" => return Ok(RedundancyMode::Fixed(0)),
        _ => {}
    }
    let n: u8 = lower
        .parse()
        .map_err(|_| OxError::Config(format!("invalid RedundancyMode '{v}'")))?;
    if !(1..=MAX_REDUNDANCY_FACTOR).contains(&n) {
        return Err(OxError::Config(format!(
            "RedundancyMode must be 'auto', '0'/'off'/'no', or 1..={MAX_REDUNDANCY_FACTOR}, got {n}"
        )));
    }
    Ok(RedundancyMode::Fixed(n))
}

/// Parses an OxSSH `ScreenDiff` setting (`no|auto|yes`).
pub fn parse_screen_diff_mode(v: &str) -> Result<ScreenDiffMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "no" | "off" | "false" => Ok(ScreenDiffMode::No),
        "auto" => Ok(ScreenDiffMode::Auto),
        "yes" | "on" | "true" => Ok(ScreenDiffMode::Yes),
        _ => Err(OxError::Config(format!(
            "invalid ScreenDiff '{v}' (expected no|auto|yes)"
        ))),
    }
}

/// Parses an OxSSH `PredictiveEcho` setting (`no|auto|yes`).
pub fn parse_predictive_echo_mode(v: &str) -> Result<PredictiveEchoConfigMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "no" | "off" | "false" => Ok(PredictiveEchoConfigMode::No),
        "auto" => Ok(PredictiveEchoConfigMode::Auto),
        "yes" | "on" | "always" | "true" => Ok(PredictiveEchoConfigMode::Yes),
        _ => Err(OxError::Config(format!(
            "invalid PredictiveEcho '{v}' (expected no|auto|yes)"
        ))),
    }
}

/// Parses an OxSSH `Multipath` setting (`auto|no|fastest|split`).
pub fn parse_multipath_mode(v: &str) -> Result<MultipathMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "auto" | "yes" | "on" => Ok(MultipathMode::Auto),
        "no" | "off" | "false" => Ok(MultipathMode::Off),
        "fastest" | "fastest-only" => Ok(MultipathMode::FastestOnly),
        "split" | "equal" | "balanced" => Ok(MultipathMode::EqualSplit),
        _ => Err(OxError::Config(format!(
            "invalid Multipath '{v}' (expected auto|no|fastest|split)"
        ))),
    }
}

/// Parses an OxSSH `TcpCompanion` setting (`auto|yes|no`).
pub fn parse_tcp_companion_mode(v: &str) -> Result<TcpCompanionMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(TcpCompanionMode::Auto),
        "yes" | "on" | "true" | "always" => Ok(TcpCompanionMode::Yes),
        "no" | "off" | "false" => Ok(TcpCompanionMode::No),
        _ => Err(OxError::Config(format!(
            "invalid TcpCompanion '{v}' (expected auto|yes|no)"
        ))),
    }
}

pub(super) fn is_ignored_unknown(keyword_lower: &str, patterns: &[String]) -> bool {
    match_pattern_list(keyword_lower, patterns, true)
}
