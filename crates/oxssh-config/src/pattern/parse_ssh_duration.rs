use super::*;

/// Parses an OpenSSH time duration (`convtime`), e.g. `"600"`, `"10m"`, `"1h30m"`, `"2d"`, `"1w"`.
pub fn parse_ssh_duration(raw: &str) -> Result<u64> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(OxError::Config("empty duration".into()));
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(secs);
    }

    let mut total: u64 = 0;
    let mut current: u64 = 0;
    let mut has_digits = false;

    for ch in s.chars() {
        if let Some(d) = ch.to_digit(10) {
            has_digits = true;
            current = current
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(d)))
                .ok_or_else(|| OxError::Config(format!("duration overflow: '{raw}'")))?;
        } else {
            if !has_digits {
                return Err(OxError::Config(format!("invalid duration: '{raw}'")));
            }
            let mult: u64 = match ch.to_ascii_lowercase() {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                'w' => 604_800,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid duration unit '{ch}' in '{raw}'"
                    )));
                }
            };
            let part = current
                .checked_mul(mult)
                .ok_or_else(|| OxError::Config(format!("duration overflow: '{raw}'")))?;
            total = total
                .checked_add(part)
                .ok_or_else(|| OxError::Config(format!("duration overflow: '{raw}'")))?;
            current = 0;
            has_digits = false;
        }
    }

    if has_digits {
        total = total
            .checked_add(current)
            .ok_or_else(|| OxError::Config(format!("duration overflow: '{raw}'")))?;
    }

    Ok(total)
}

/// Splits a configuration line into `(keyword, rest_of_line)`, ignoring empty lines
/// and `#`-comment lines.
///
/// Supports `Keyword value`, `Keyword=value`, and `Keyword = value`.
pub fn split_keyword_and_rest(line: &str) -> Option<(String, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }

    let mut idx = 0;
    for (i, ch) in trimmed.char_indices() {
        if ch.is_whitespace() || ch == '=' {
            break;
        }
        idx = i + ch.len_utf8();
    }

    let keyword = trimmed[..idx].to_string();
    let mut rest = trimmed[idx..].trim_start();
    if let Some(after_eq) = rest.strip_prefix('=') {
        rest = after_eq.trim_start();
    }
    Some((keyword, rest.trim_end().to_string()))
}

/// Strips matching outer double quotes only if the entire string is a single quoted literal
/// with no unescaped interior closing quote before the end.
pub fn unquote_single_value(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        if !inner.contains('"') {
            return inner.to_string();
        }
    }
    trimmed.to_string()
}

/// Quote-aware whitespace tokenizer for OpenSSH config directive arguments.
///
/// Handles double quotes (`"..."`) for arguments containing spaces.
pub fn split_config_tokens(input: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut token_started = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                in_quotes = false;
            } else if ch == '\\' && chars.peek() == Some(&'"') {
                current.push('"');
                chars.next();
            } else {
                current.push(ch);
            }
        } else if ch == '"' {
            in_quotes = true;
            token_started = true;
        } else if ch.is_whitespace() {
            if token_started {
                tokens.push(std::mem::take(&mut current));
                token_started = false;
            }
        } else {
            token_started = true;
            current.push(ch);
        }
    }

    if in_quotes {
        return Err(OxError::Config(format!(
            "unterminated quote in configuration line: '{input}'"
        )));
    }
    if token_started {
        tokens.push(current);
    }
    Ok(tokens)
}
