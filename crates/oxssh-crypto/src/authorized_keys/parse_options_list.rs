use super::*;

/// Split the quote-aware options prefix from the remaining `<alg> <base64> [comment]` key string.
pub(super) fn split_options_and_key(line: &str) -> Result<(&str, &str)> {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut split_idx: Option<usize> = None;

    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            match ch {
                '\\' => escaped = true,
                '"' => in_quotes = false,
                _ => {}
            }
        } else {
            match ch {
                '"' => in_quotes = true,
                c if c.is_whitespace() => {
                    split_idx = Some(idx);
                    break;
                }
                _ => {}
            }
        }
    }

    if in_quotes {
        return Err(OxError::Config(
            "unterminated quoted option in authorized_keys".into(),
        ));
    }

    let idx = split_idx.ok_or_else(|| {
        OxError::Config("missing public key after options in authorized_keys".into())
    })?;
    let opts_str = &line[..idx];
    let rest = line[idx..].trim_start();
    if rest.is_empty() {
        return Err(OxError::Config(
            "missing public key after options in authorized_keys".into(),
        ));
    }
    Ok((opts_str, rest))
}

/// Parse comma-separated options strictly (fail-closed on any unknown or malformed option).
pub(super) fn parse_options_list(opts_str: &str) -> Result<AuthorizedKeyOptions> {
    let raw_items = split_comma_options(opts_str)?;
    if raw_items.is_empty() {
        return Err(OxError::Config("empty options field".into()));
    }

    let mut command: Option<String> = None;
    let mut from: Vec<SourceAddressList> = Vec::new();
    let mut restrict = false;

    // Explicit allow/deny flags so `restrict,pty` enables PTY while `no-pty` always denies.
    let mut allow_pty_explicit = false;
    let mut deny_pty = false;
    let mut allow_port_explicit = false;
    let mut deny_port = false;
    let mut allow_agent_explicit = false;
    let mut deny_agent = false;
    let mut allow_x11_explicit = false;
    let mut deny_x11 = false;
    let mut allow_rc_explicit = false;
    let mut deny_rc = false;

    let mut permit_open: Option<Vec<PermitTarget>> = None;
    let mut permit_listen: Option<Vec<PermitTarget>> = None;
    let mut environment: Vec<(String, String)> = Vec::new();
    let mut expiry_time: Option<u64> = None;
    let mut cert_authority = false;
    let mut principals: Option<Vec<String>> = None;
    let mut no_touch_required = false;
    let mut verify_required = false;

    for (name_raw, value_opt) in raw_items {
        let name = name_raw.to_ascii_lowercase();
        match name.as_str() {
            "command" => {
                let val = require_value(&name_raw, value_opt)?;
                if command.is_some() {
                    return Err(OxError::Config("duplicate command= option".into()));
                }
                command = Some(val);
            }
            "from" => {
                let val = require_value(&name_raw, value_opt)?;
                from.push(SourceAddressList::parse(&val, true)?);
            }
            "restrict" => {
                require_no_value(&name_raw, value_opt)?;
                restrict = true;
            }
            "pty" => {
                require_no_value(&name_raw, value_opt)?;
                allow_pty_explicit = true;
            }
            "no-pty" => {
                require_no_value(&name_raw, value_opt)?;
                deny_pty = true;
            }
            "port-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                allow_port_explicit = true;
            }
            "no-port-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                deny_port = true;
            }
            "agent-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                allow_agent_explicit = true;
            }
            "no-agent-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                deny_agent = true;
            }
            "x11-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                allow_x11_explicit = true;
            }
            "no-x11-forwarding" => {
                require_no_value(&name_raw, value_opt)?;
                deny_x11 = true;
            }
            "user-rc" => {
                require_no_value(&name_raw, value_opt)?;
                allow_rc_explicit = true;
            }
            "no-user-rc" => {
                require_no_value(&name_raw, value_opt)?;
                deny_rc = true;
            }
            "permitopen" => {
                let val = require_value(&name_raw, value_opt)?;
                let target = parse_permit_open(&val)?;
                permit_open.get_or_insert_with(Vec::new).push(target);
            }
            "permitlisten" => {
                let val = require_value(&name_raw, value_opt)?;
                let target = parse_permit_listen(&val)?;
                permit_listen.get_or_insert_with(Vec::new).push(target);
            }
            "environment" => {
                let val = require_value(&name_raw, value_opt)?;
                let (k, v) = val.split_once('=').ok_or_else(|| {
                    OxError::Config(format!(
                        "invalid environment= option (missing '='): {val:?}"
                    ))
                })?;
                if k.is_empty() {
                    return Err(OxError::Config(
                        "empty variable name in environment=".into(),
                    ));
                }
                environment.push((k.to_owned(), v.to_owned()));
            }
            "expiry-time" => {
                let val = require_value(&name_raw, value_opt)?;
                if expiry_time.is_some() {
                    return Err(OxError::Config("duplicate expiry-time= option".into()));
                }
                expiry_time = Some(parse_expiry_time(&val)?);
            }
            "cert-authority" => {
                require_no_value(&name_raw, value_opt)?;
                cert_authority = true;
            }
            "principals" => {
                let val = require_value(&name_raw, value_opt)?;
                let list: Vec<String> = val
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                if list.is_empty() {
                    return Err(OxError::Config("empty principals= option".into()));
                }
                principals.get_or_insert_with(Vec::new).extend(list);
            }
            "no-touch-required" => {
                require_no_value(&name_raw, value_opt)?;
                no_touch_required = true;
            }
            "verify-required" => {
                require_no_value(&name_raw, value_opt)?;
                verify_required = true;
            }
            unknown => {
                return Err(OxError::Config(format!(
                    "unrecognized authorized_keys option (fail-closed): {unknown:?}"
                )));
            }
        }
    }

    Ok(AuthorizedKeyOptions {
        command,
        from,
        restrict,
        allow_pty: (!restrict || allow_pty_explicit) && !deny_pty,
        allow_port_forwarding: (!restrict || allow_port_explicit) && !deny_port,
        allow_agent_forwarding: (!restrict || allow_agent_explicit) && !deny_agent,
        allow_x11_forwarding: (!restrict || allow_x11_explicit) && !deny_x11,
        allow_user_rc: (!restrict || allow_rc_explicit) && !deny_rc,
        permit_open,
        permit_listen,
        environment,
        expiry_time,
        cert_authority,
        principals,
        no_touch_required,
        verify_required,
    })
}

pub(super) fn require_value(name: &str, value: Option<String>) -> Result<String> {
    value.ok_or_else(|| {
        OxError::Config(format!(
            "authorized_keys option {name:?} requires a quoted value"
        ))
    })
}

pub(super) fn require_no_value(name: &str, value: Option<String>) -> Result<()> {
    if value.is_some() {
        return Err(OxError::Config(format!(
            "authorized_keys flag option {name:?} does not accept a value"
        )));
    }
    Ok(())
}
