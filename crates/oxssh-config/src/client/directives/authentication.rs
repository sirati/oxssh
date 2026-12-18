use super::*;
pub(super) fn apply(state: &mut PartialClientConfig, option: &Directive<'_>) -> Result<bool> {
    let rest = option.rest;
    match option.key {
        "identityfile" => {
            let v = option.single()?;
            if v.eq_ignore_ascii_case("none") {
                if state.identity_files.is_empty() {
                    state.identity_files_explicit_none = true;
                }
            } else if !state.identity_files.contains(&v) {
                state.identity_files.push(v);
            }
        }
        "certificatefile" => {
            let v = option.single()?;
            if !v.eq_ignore_ascii_case("none") && !state.certificate_files.contains(&v) {
                state.certificate_files.push(v);
            }
        }
        "identityagent" => {
            let v = option.single()?;
            if state.identity_agent.is_none() {
                state.identity_agent = Some(if v.eq_ignore_ascii_case("none") {
                    IdentityAgentRaw::Disabled
                } else if v == "SSH_AUTH_SOCK" {
                    IdentityAgentRaw::SshAuthSock
                } else {
                    IdentityAgentRaw::Path(v)
                });
            }
        }
        "identitiesonly" => {
            let b = parse_bool_option(&option.single()?)?;
            state.identities_only.get_or_insert(b);
        }
        "forwardagent" => {
            let v = option.single()?;
            if state.forward_agent.is_none() {
                state.forward_agent = Some(parse_forward_agent(&v));
            }
        }
        "stricthostkeychecking" => {
            let v = option.single()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "yes" => StrictHostKeyChecking::Yes,
                "no" => StrictHostKeyChecking::No,
                "ask" => StrictHostKeyChecking::Ask,
                "accept-new" => StrictHostKeyChecking::AcceptNew,
                "off" => StrictHostKeyChecking::Off,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid StrictHostKeyChecking '{v}'"
                    )));
                }
            };
            state.strict_host_key_checking.get_or_insert(parsed);
        }
        "userknownhostsfile" => {
            let tokens = split_config_tokens(rest)?;
            if state.user_known_hosts_files.is_none() {
                if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                    state.user_known_hosts_files = Some(Vec::new());
                } else {
                    state.user_known_hosts_files = Some(tokens);
                }
            }
        }
        "globalknownhostsfile" => {
            let tokens = split_config_tokens(rest)?;
            if state.global_known_hosts_files.is_none() {
                if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                    state.global_known_hosts_files = Some(Vec::new());
                } else {
                    state.global_known_hosts_files = Some(tokens);
                }
            }
        }
        "hashknownhosts" => {
            let b = parse_bool_option(&option.single()?)?;
            state.hash_known_hosts.get_or_insert(b);
        }
        "hostkeyalias" => {
            let v = option.single()?;
            if state.host_key_alias.is_none() {
                state.host_key_alias = Some(v);
            }
        }
        "batchmode" => {
            let b = parse_bool_option(&option.single()?)?;
            state.batch_mode.get_or_insert(b);
        }
        "passwordauthentication" => {
            let b = parse_bool_option(&option.single()?)?;
            state.password_authentication.get_or_insert(b);
        }
        "pubkeyauthentication" => {
            let v = option.single()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" | "false" => PubkeyAuthentication::No,
                "yes" | "true" => PubkeyAuthentication::Yes,
                "unbound" => PubkeyAuthentication::Unbound,
                "host-bound" => PubkeyAuthentication::HostBound,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid PubkeyAuthentication '{v}'"
                    )));
                }
            };
            state.pubkey_authentication.get_or_insert(parsed);
        }
        "kbdinteractiveauthentication" | "challengeresponseauthentication" => {
            let b = parse_bool_option(&option.single()?)?;
            state.kbd_interactive_authentication.get_or_insert(b);
        }
        "addkeystoagent" => {
            let tokens = split_config_tokens(rest)?;
            let parsed = parse_add_keys_to_agent(&tokens)?;
            state.add_keys_to_agent.get_or_insert(parsed);
        }
        _ => return Ok(false),
    }
    Ok(true)
}
