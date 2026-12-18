use super::*;
pub(super) fn apply(state: &mut SshdConfigParser, option: &Directive<'_>) -> Result<bool> {
    let rest = option.rest;
    match option.key {
        "trustedusercakeys" => {
            if !state.global_set.trusted_user_ca_keys {
                state.cfg.trusted_user_ca_keys = normalize_none_path(Path::new(&option.first()?));
                state.global_set.trusted_user_ca_keys = true;
            }
        }
        "revokedkeys" => {
            if !state.global_set.revoked_keys {
                state.cfg.revoked_keys = normalize_none_path(Path::new(&option.first()?));
                state.global_set.revoked_keys = true;
            }
        }
        "authorizedkeysfile" => {
            if !state.global_set.authorized_keys_files {
                let toks = option.tokens()?;
                if toks.len() == 1 && toks[0].eq_ignore_ascii_case("none") {
                    state.cfg.authorized_keys_files.clear();
                } else {
                    state.cfg.authorized_keys_files = toks;
                }
                state.global_set.authorized_keys_files = true;
            }
        }
        "authorizedkeyscommand" => {
            if !state.global_set.authorized_keys_command {
                let v = unquote_single_value(rest);
                state.cfg.authorized_keys_command = normalize_none_string(&v);
                state.global_set.authorized_keys_command = true;
            }
        }
        "authorizedkeyscommanduser" => {
            if !state.global_set.authorized_keys_command_user {
                state.cfg.authorized_keys_command_user = normalize_none_string(&option.first()?);
                state.global_set.authorized_keys_command_user = true;
            }
        }
        "allowusers" => state.cfg.allow_users.extend(option.tokens()?),
        "denyusers" => state.cfg.deny_users.extend(option.tokens()?),
        "allowgroups" => state.cfg.allow_groups.extend(option.tokens()?),
        "denygroups" => state.cfg.deny_groups.extend(option.tokens()?),
        "permitrootlogin" => {
            if !state.global_set.permit_root_login {
                state.cfg.permit_root_login = PermitRootLogin::parse_str(&option.first()?)?;
                state.global_set.permit_root_login = true;
            }
        }
        "passwordauthentication" => {
            if !state.global_set.password_authentication {
                state.cfg.password_authentication = parse_bool_option(&option.first()?)?;
                state.global_set.password_authentication = true;
            }
        }
        "pubkeyauthentication" => {
            if !state.global_set.pubkey_authentication {
                state.cfg.pubkey_authentication = parse_bool_option(&option.first()?)?;
                state.global_set.pubkey_authentication = true;
            }
        }
        "kbdinteractiveauthentication" | "challengeresponseauthentication" => {
            if !state.global_set.kbd_interactive_authentication {
                state.cfg.kbd_interactive_authentication = parse_bool_option(&option.first()?)?;
                state.global_set.kbd_interactive_authentication = true;
            }
        }
        "usepam" => {
            if !state.global_set.use_pam {
                state.cfg.use_pam = parse_bool_option(&option.first()?)?;
                state.global_set.use_pam = true;
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}
