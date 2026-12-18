//! Client directives. A handler claims only its own keys.
//! Parse errors propagate immediately, before any compatibility fallback.
use super::*;
mod authentication;
mod connection;
mod forwarding;
mod session;
mod terminal;
mod transport;

struct Directive<'a> {
    keyword: &'a str,
    key: &'a str,
    rest: &'a str,
}

impl Directive<'_> {
    fn single(&self) -> Result<String> {
        let keyword = self.keyword;
        let tokens = split_config_tokens(self.rest)?;
        match tokens.as_slice() {
            [value] if !value.is_empty() => Ok(value.clone()),
            [] | [_] => Err(OxError::Config(format!(
                "missing argument for option '{keyword}'"
            ))),
            _ => Err(OxError::Config(format!(
                "extra arguments for option '{keyword}'"
            ))),
        }
    }
}

pub(super) fn apply(
    state: &mut PartialClientConfig,
    keyword: &str,
    key: &str,
    rest: &str,
) -> Result<()> {
    let option = Directive { keyword, key, rest };
    if connection::apply(state, &option)?
        || authentication::apply(state, &option)?
        || forwarding::apply(state, &option)?
        || session::apply(state, &option)?
        || terminal::apply(state, &option)?
        || transport::apply(state, &option)?
    {
        return Ok(());
    }
    let other = if key == "pubkeyacceptedkeytypes" {
        "pubkeyacceptedalgorithms"
    } else {
        key
    };

    if is_compat_openssh_keyword(other) {
        let value = match other {
            "knownhostscommand" => unquote_single_value(rest),
            "ciphers"
            | "macs"
            | "kexalgorithms"
            | "hostkeyalgorithms"
            | "revokedhostkeys"
            | "casignaturealgorithms"
            | "requiredrsasize"
            | "preferredauthentications"
            | "kbdinteractivedevices"
            | "pubkeyacceptedalgorithms" => option.single()?,
            _ => split_config_tokens(rest)?.join(" "),
        };
        if value.is_empty() {
            return Err(OxError::Config(format!(
                "missing argument for option '{keyword}'"
            )));
        }
        state.compat_options.entry(other.into()).or_insert(value);
    } else if is_ignored_unknown(other, &state.ignore_unknown) {
        tracing::debug!(option = %keyword, "ignoring unknown ssh_config option per IgnoreUnknown");
    } else {
        return Err(OxError::Config(format!(
            "unknown ssh_config option '{keyword}'"
        )));
    }

    Ok(())
}
