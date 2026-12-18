use super::*;

pub(super) fn parse_unix_endpoint(s: &str) -> ForwardEndpoint {
    let path = strip_unix_scheme(s).unwrap_or(s);
    ForwardEndpoint::Unix(PathBuf::from(path))
}

pub(super) fn normalize_bind_host(raw: &str) -> Result<String> {
    let unbracketed = strip_brackets(raw)?;
    if unbracketed.is_empty() || unbracketed == "*" {
        Ok("*".to_string())
    } else {
        Ok(unbracketed)
    }
}

pub(super) fn strip_brackets(s: &str) -> Result<String> {
    if let Some(inner) = s.strip_prefix('[') {
        if let Some(host) = inner.strip_suffix(']') {
            Ok(host.to_string())
        } else {
            Err(OxError::Config(format!("unclosed bracket in host '{s}'")))
        }
    } else if s.contains(']') {
        Err(OxError::Config(format!("unexpected ']' in host '{s}'")))
    } else {
        Ok(s.to_string())
    }
}

pub(super) fn parse_port(s: &str, allow_zero: bool) -> Result<u16> {
    let port: u16 = s
        .parse()
        .map_err(|_| OxError::Config(format!("invalid port number '{s}'")))?;
    if !allow_zero && port == 0 {
        return Err(OxError::Config(
            "target port must be in range 1..=65535".into(),
        ));
    }
    Ok(port)
}

/// Splits a colon-delimited forwarding string while preserving `[ipv6]` brackets
/// and inline `udp://`, `tcp://`, `unix://`, `unix:/...`, `udp:host:port` prefixes.
pub(super) fn split_colon_fields(input: &str) -> Result<Vec<String>> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_brackets = false;
    let bytes = input.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let ch = input[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();

        match ch {
            '[' => {
                in_brackets = true;
                current.push('[');
                i += ch_len;
            }
            ']' => {
                if !in_brackets {
                    return Err(OxError::Config(format!(
                        "unexpected ']' in forwarding specification '{input}'"
                    )));
                }
                in_brackets = false;
                current.push(']');
                i += ch_len;
            }
            ':' if !in_brackets => {
                let lower = current.to_ascii_lowercase();
                let rest = &input[i..];

                // Keep `udp://`, `tcp://`, `unix://` glued to their endpoint token.
                if matches!(lower.as_str(), "udp" | "tcp" | "unix") && rest.starts_with("://") {
                    current.push_str("://");
                    i += 3;
                    continue;
                }

                // Keep `unix:/path`, `unix:./path`, `unix:~/path` glued together.
                if lower == "unix"
                    && rest.len() > 1
                    && matches!(rest.as_bytes()[1], b'/' | b'.' | b'~' | b'\\')
                {
                    current.push(':');
                    i += 1;
                    continue;
                }

                // Keep `udp:` / `tcp:` glued to target host when another `:` follows outside brackets
                // (e.g. `5353:udp:1.1.1.1:53`), while allowing a host literally named `udp` in `5353:udp:53`.
                if matches!(lower.as_str(), "udp" | "tcp")
                    && has_later_unbracketed_colon(&input[i + 1..])
                {
                    current.push(':');
                    i += 1;
                    continue;
                }

                fields.push(std::mem::take(&mut current));
                i += 1;
            }
            _ => {
                current.push(ch);
                i += ch_len;
            }
        }
    }

    if in_brackets {
        return Err(OxError::Config(format!(
            "unclosed '[' in forwarding specification '{input}'"
        )));
    }
    fields.push(current);
    Ok(fields)
}

pub(super) fn has_later_unbracketed_colon(s: &str) -> bool {
    let mut in_brackets = false;
    for ch in s.chars() {
        match ch {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            ':' if !in_brackets => return true,
            _ => {}
        }
    }
    false
}
