use super::*;
pub(super) fn apply(state: &mut SshdConfigParser, option: &Directive<'_>) -> Result<bool> {
    let rest = option.rest;
    match option.key {
        "permittty" => {
            if !state.global_set.permit_tty {
                state.cfg.permit_tty = parse_bool_option(&option.first()?)?;
                state.global_set.permit_tty = true;
            }
        }
        "forcecommand" => {
            if !state.global_set.force_command {
                let v = unquote_single_value(rest);
                state.cfg.force_command = normalize_none_string(&v);
                state.global_set.force_command = true;
            }
        }
        "chrootdirectory" => {
            if !state.global_set.chroot_directory {
                state.cfg.chroot_directory = normalize_none_path(Path::new(&option.first()?));
                state.global_set.chroot_directory = true;
            }
        }
        "banner" => {
            if !state.global_set.banner {
                state.cfg.banner = normalize_none_path(Path::new(&option.first()?));
                state.global_set.banner = true;
            }
        }
        "printmotd" => {
            if !state.global_set.print_motd {
                state.cfg.print_motd = parse_bool_option(&option.first()?)?;
                state.global_set.print_motd = true;
            }
        }
        "acceptenv" => {
            let toks = option.tokens()?;
            if toks.len() == 1 && toks[0].eq_ignore_ascii_case("none") {
                state.cfg.accept_env.clear();
            } else {
                state.cfg.accept_env.extend(toks);
            }
        }
        "setenv" => {
            for tok in option.tokens()? {
                if tok.eq_ignore_ascii_case("none") {
                    state.cfg.set_env.clear();
                    continue;
                }
                let Some((k, v)) = tok.split_once('=') else {
                    return Err(OxError::Config(format!(
                        "invalid SetEnv '{tok}': expected NAME=VALUE"
                    )));
                };
                state
                    .cfg
                    .set_env
                    .entry(k.to_string())
                    .or_insert_with(|| v.to_string());
            }
        }
        "subsystem" => {
            let mut parts = rest.trim().splitn(2, char::is_whitespace);
            let name = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| OxError::Config("Subsystem missing name".into()))?;
            let cmd = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| OxError::Config("Subsystem missing command".into()))?;
            if !state.subsystems_seen {
                state.cfg.subsystems.clear();
                state.subsystems_seen = true;
            }
            state
                .cfg
                .subsystems
                .entry(name.to_string())
                .or_insert_with(|| cmd.to_string());
        }
        "sessiontimeout" => {
            if !state.global_set.session_timeout_secs {
                state.cfg.session_timeout_secs = parse_ssh_duration(&option.first()?)?;
                state.global_set.session_timeout_secs = true;
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}
