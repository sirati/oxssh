use super::*;

pub(super) fn evaluate_match_clause(
    clause: &str,
    state: &PartialClientConfig,
    ctx: &PassContext<'_>,
    flags: &mut PassFlags,
) -> Result<bool> {
    let raw_tokens = split_config_tokens(clause)?;
    if raw_tokens.is_empty() {
        return Err(OxError::Config("Match directive requires criteria".into()));
    }

    // Expand `key=value` tokens into separate `key` and `value` items while preserving quoted commands.
    let mut tokens: Vec<String> = Vec::with_capacity(raw_tokens.len());
    for tok in raw_tokens {
        if let Some((k, v)) = tok.split_once('=') {
            let kl = k.to_ascii_lowercase();
            let k_stripped = kl.strip_prefix('!').unwrap_or(&kl);
            if matches!(
                k_stripped,
                "host" | "originalhost" | "user" | "localuser" | "exec" | "tagged"
            ) {
                tokens.push(k.to_string());
                tokens.push(v.to_string());
                continue;
            }
        }
        tokens.push(tok);
    }

    // First scan criteria to record `canonical`/`final` pass requirements even if short-circuited.
    let mut parsed_criteria = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let raw_key = &tokens[i];
        let (negated, key_str) = match raw_key.strip_prefix('!') {
            Some(stripped) => (true, stripped),
            None => (false, raw_key.as_str()),
        };
        let key = key_str.to_ascii_lowercase();
        i += 1;

        match key.as_str() {
            "all" => {
                if negated || i != tokens.len() || parsed_criteria.len() > 1 {
                    return Err(OxError::Config("invalid use of 'Match all'".into()));
                }
                parsed_criteria.push(MatchCriterion::All);
            }
            "canonical" => {
                parsed_criteria.push(MatchCriterion::Canonical { negated });
            }
            "final" => {
                flags.saw_final_match = true;
                parsed_criteria.push(MatchCriterion::Final { negated });
            }
            "host" | "originalhost" | "user" | "localuser" | "tagged" | "exec" => {
                let arg = tokens.get(i).ok_or_else(|| {
                    OxError::Config(format!("Match criterion '{raw_key}' missing argument"))
                })?;
                i += 1;
                parsed_criteria.push(match key.as_str() {
                    "host" => MatchCriterion::Host {
                        negated,
                        patterns: split_comma_patterns(arg),
                    },
                    "originalhost" => MatchCriterion::OriginalHost {
                        negated,
                        patterns: split_comma_patterns(arg),
                    },
                    "user" => MatchCriterion::User {
                        negated,
                        patterns: split_comma_patterns(arg),
                    },
                    "localuser" => MatchCriterion::LocalUser {
                        negated,
                        patterns: split_comma_patterns(arg),
                    },
                    "tagged" => MatchCriterion::Tagged {
                        negated,
                        patterns: split_comma_patterns(arg),
                    },
                    "exec" => MatchCriterion::Exec {
                        negated,
                        command: arg.clone(),
                    },
                    _ => unreachable!(),
                });
            }
            other => {
                return Err(OxError::Config(format!(
                    "unsupported Match criterion '{other}'"
                )));
            }
        }
    }

    // Evaluate criteria left-to-right with short-circuiting so `exec` is not run unnecessarily.
    for criterion in parsed_criteria {
        let matched = match criterion {
            MatchCriterion::All => true,
            MatchCriterion::Canonical { negated } => ctx.is_final ^ negated,
            MatchCriterion::Final { negated } => ctx.is_final ^ negated,
            MatchCriterion::Host { negated, patterns } => {
                let host = state.current_hostname(ctx);
                match_pattern_list(&host, &patterns, true) ^ negated
            }
            MatchCriterion::OriginalHost { negated, patterns } => {
                match_pattern_list(ctx.original_host, &patterns, true) ^ negated
            }
            MatchCriterion::User { negated, patterns } => {
                let user = state.current_user(ctx);
                match_pattern_list(&user, &patterns, false) ^ negated
            }
            MatchCriterion::LocalUser { negated, patterns } => {
                match_pattern_list(&ctx.env.local_user, &patterns, false) ^ negated
            }
            MatchCriterion::Tagged { negated, patterns } => {
                let m = match state.tag.as_deref() {
                    Some(tag) => match_pattern_list(tag, &patterns, false),
                    None => false,
                };
                m ^ negated
            }
            MatchCriterion::Exec { negated, command } => {
                if !ctx.env.allow_match_exec {
                    return Err(OxError::Config("Match exec is disabled".into()));
                } else {
                    let token_ctx = state.current_token_ctx(ctx);
                    let expanded = crate::tokens::expand_command(&command, &token_ctx)?;
                    run_match_exec(&expanded)? ^ negated
                }
            }
        };
        if !matched {
            return Ok(false);
        }
    }

    Ok(true)
}

pub(super) fn split_comma_patterns(arg: &str) -> Vec<String> {
    arg.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

pub(super) fn run_match_exec(command: &str) -> Result<bool> {
    #[cfg(unix)]
    let status = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(command)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| OxError::Config(format!("Match exec failed to run '{command}': {e}")))?;

    #[cfg(windows)]
    let status = std::process::Command::new("cmd")
        .arg("/C")
        .arg(command)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| OxError::Config(format!("Match exec failed to run '{command}': {e}")))?;

    Ok(status.success())
}
