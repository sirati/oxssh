//! ssh_config argument and policy handling shared by file and CLI parsing.
use super::{CLIENT_CONFIG_OPTIONS, OxError, ResolvedHostConfig, Result};

pub(super) const ALGORITHMS: [&str; 11] = [
    "ciphers",
    "kexalgorithms",
    "macs",
    "hostkeyalgorithms",
    "knownhostscommand",
    "revokedhostkeys",
    "casignaturealgorithms",
    "requiredrsasize",
    "preferredauthentications",
    "kbdinteractivedevices",
    "pubkeyacceptedalgorithms",
];

/// Active compatibility directives for which OxSSH cannot provide OpenSSH's behavior.
/// Report names only: values may contain commands, paths or private data.
pub fn unsupported_options(cfg: &ResolvedHostConfig) -> Vec<String> {
    CLIENT_CONFIG_OPTIONS
        .iter()
        .filter_map(|spec| {
            let key = spec.name.to_ascii_lowercase();
            let value = cfg.compat_options.get(&key)?;
            if ALGORITHMS.contains(&key.as_str())
                || (key == "checkhostip" && value.eq_ignore_ascii_case("no"))
            {
                return None;
            }
            Some(spec.name.to_owned())
        })
        .collect()
}

/// OpenSSH treats # as a comment only at a token boundary. Command options
/// consume the original line instead, leaving quotes and comments to the shell.
pub(super) fn split_config_tokens(input: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut started = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\0' {
            return Err(OxError::Config("NUL in configuration".into()));
        }
        if quote == Some(c) {
            quote = None;
        } else if c == '\\' && matches!(chars.peek(), Some('\\' | '\'' | '"')) {
            current.push(chars.next().expect("peeked escape"));
            started = true;
        } else if quote.is_some() {
            current.push(c);
        } else if matches!(c, '\'' | '"') {
            quote = Some(c);
            started = true;
        } else if !started && c == '#' {
            break;
        } else if c.is_whitespace() {
            if started {
                args.push(std::mem::take(&mut current));
                started = false;
            }
        } else {
            current.push(c);
            started = true;
        }
    }
    if quote.is_some() {
        return Err(OxError::Config(
            "unterminated quote in configuration".into(),
        ));
    }
    if started {
        args.push(current);
    }
    Ok(args)
}
