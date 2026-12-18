use super::*;
pub(super) fn apply(state: &mut PartialClientConfig, option: &Directive<'_>) -> Result<bool> {
    let rest = option.rest;
    match option.key {
        "requesttty" => {
            let v = option.single()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" => RequestTty::No,
                "yes" => RequestTty::Yes,
                "force" => RequestTty::Force,
                "auto" => RequestTty::Auto,
                _ => return Err(OxError::Config(format!("invalid RequestTTY '{v}'"))),
            };
            state.request_tty.get_or_insert(parsed);
        }
        "remotecommand" => {
            let v = unquote_single_value(rest);
            if state.remote_command.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.remote_command = Some(None);
                } else {
                    state.remote_command = Some(Some(v));
                }
            }
        }
        "localcommand" => {
            let v = unquote_single_value(rest);
            if state.local_command.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.local_command = Some(None);
                } else {
                    state.local_command = Some(Some(v));
                }
            }
        }
        "permitlocalcommand" => {
            let b = parse_bool_option(&option.single()?)?;
            state.permit_local_command.get_or_insert(b);
        }
        "sendenv" => {
            let tokens = split_config_tokens(rest)?;
            for tok in tokens {
                if let Some(neg) = tok.strip_prefix('-') {
                    state.send_env.retain(|p| !match_wildcard(p, neg, false));
                } else if !state.send_env.contains(&tok) {
                    state.send_env.push(tok);
                }
            }
        }
        "setenv" => {
            let tokens = split_config_tokens(rest)?;
            for tok in tokens {
                if tok.eq_ignore_ascii_case("none") {
                    continue;
                }
                let Some((k, v)) = tok.split_once('=') else {
                    return Err(OxError::Config(format!(
                        "invalid SetEnv '{tok}': expected NAME=VALUE"
                    )));
                };
                if !state.set_env.iter().any(|(existing, _)| existing == k) {
                    state.set_env.push((k.to_string(), v.to_string()));
                }
            }
        }
        "escapechar" => {
            let v = option.single()?;
            let parsed = parse_escape_char(&v)?;
            state.escape_char.get_or_insert(parsed);
        }
        "compression" => {
            let b = parse_bool_option(&option.single()?)?;
            state.compression.get_or_insert(b);
        }
        "obscurekeystroketiming" => {
            let v = option.single()?;
            let parsed = parse_obscure_keystroke_timing(&v)?;
            state.obscure_keystroke_timing.get_or_insert(parsed);
        }
        "forkafterauthentication" => {
            let b = parse_bool_option(&option.single()?)?;
            state.fork_after_authentication.get_or_insert(b);
        }
        "stdinnull" => {
            let b = parse_bool_option(&option.single()?)?;
            state.stdin_null.get_or_insert(b);
        }
        "sessiontype" => {
            let v = option.single()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "none" => SessionType::None,
                "subsystem" => SessionType::Subsystem,
                "default" => SessionType::Default,
                _ => return Err(OxError::Config(format!("invalid SessionType '{v}'"))),
            };
            state.session_type.get_or_insert(parsed);
        }
        "tag" => {
            let v = option.single()?;
            if state.tag.is_none() {
                state.tag = Some(v);
            }
        }
        "loglevel" => {
            let v = option.single()?;
            let parsed = parse_log_level(&v)?;
            state.log_level.get_or_insert(parsed);
        }
        "refuseconnection" => {
            let reason = split_config_tokens(rest)?;
            if reason.is_empty() {
                return Err(OxError::Config("missing RefuseConnection reason".into()));
            }
            // Preserve OxSSH's legacy boolean form, accepting OpenSSH's reason text.
            let refuse = reason.len() != 1 || parse_bool_option(&reason[0]).unwrap_or(true);
            state.refuse_connection.get_or_insert(refuse);
        }
        _ => return Ok(false),
    }
    Ok(true)
}
