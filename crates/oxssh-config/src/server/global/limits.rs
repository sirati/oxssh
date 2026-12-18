use super::*;
pub(super) fn apply(state: &mut SshdConfigParser, option: &Directive<'_>) -> Result<bool> {
    let rest = option.rest;
    match option.key {
        "maxstartups" => {
            if !state.global_set.max_startups {
                state.cfg.max_startups = MaxStartups::parse_str(&option.first()?)?;
                state.global_set.max_startups = true;
            }
        }
        "persourcemaxstartups" => {
            if !state.global_set.max_startups_per_ip {
                let v = option.first()?;
                if !v.eq_ignore_ascii_case("none") {
                    state.cfg.max_startups_per_ip = v.parse().map_err(|_| {
                        OxError::Config(format!("invalid PerSourceMaxStartups '{v}'"))
                    })?;
                }
                state.global_set.max_startups_per_ip = true;
            }
        }
        "maxconnections" => {
            if !state.global_set.max_connections {
                state.cfg.max_connections = option
                    .first()?
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid MaxConnections '{rest}'")))?;
                state.global_set.max_connections = true;
            }
        }
        "maxsessions" => {
            if !state.global_set.max_sessions {
                state.cfg.max_sessions = option
                    .first()?
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid MaxSessions '{rest}'")))?;
                state.global_set.max_sessions = true;
            }
        }
        "maxauthtries" => {
            if !state.global_set.max_auth_tries {
                state.cfg.max_auth_tries = option
                    .first()?
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid MaxAuthTries '{rest}'")))?;
                state.global_set.max_auth_tries = true;
            }
        }
        "logingracetime" => {
            if !state.global_set.login_grace_time_secs {
                state.cfg.login_grace_time_secs = parse_ssh_duration(&option.first()?)?;
                state.global_set.login_grace_time_secs = true;
            }
        }
        "persourcepenalties" => {
            if !state.global_set.per_source_penalties {
                state.cfg.per_source_penalties =
                    PenaltyConfig::parse_sshd_tokens(&option.tokens()?)?;
                state.global_set.per_source_penalties = true;
            }
        }
        "persourcepenaltyexemptlist" => {
            if !state.global_set.per_source_penalty_exempt_list {
                let raw = option.first()?;
                if raw.eq_ignore_ascii_case("none") {
                    state.cfg.per_source_penalty_exempt_list.clear();
                } else {
                    state.cfg.per_source_penalty_exempt_list = split_criteria_str(&raw);
                }
                state.global_set.per_source_penalty_exempt_list = true;
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}
