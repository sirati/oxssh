//! OpenSSH glob pattern matching, CIDR address matching, duration parsing,
//! and quote-aware configuration line tokenization.

use oxssh_core::{OxError, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Matches `text` against an OpenSSH wildcard `pattern` supporting `*` and `?`.
///
/// Uses a non-recursive two-pointer algorithm with O(N * M) worst-case time
/// and zero backtracking stack risk.
pub fn match_wildcard(text: &str, pattern: &str, case_insensitive: bool) -> bool {
    let t: Vec<char> = if case_insensitive {
        text.chars().flat_map(char::to_lowercase).collect()
    } else {
        text.chars().collect()
    };
    let p: Vec<char> = if case_insensitive {
        pattern.chars().flat_map(char::to_lowercase).collect()
    } else {
        pattern.chars().collect()
    };

    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

/// Evaluates an OpenSSH pattern list (`Host` / `Match` semantics).
///
/// - Any matching negated pattern (`!pat`) immediately causes a non-match (`false`).
/// - Otherwise returns `true` iff at least one positive pattern matched.
pub fn match_pattern_list(text: &str, patterns: &[String], case_insensitive: bool) -> bool {
    let mut matched_positive = false;
    for raw in patterns {
        if let Some(neg) = raw.strip_prefix('!') {
            if match_wildcard(text, neg, case_insensitive) {
                return false;
            }
        } else if match_wildcard(text, raw, case_insensitive) {
            matched_positive = true;
        }
    }
    matched_positive
}

/// Evaluates a pattern list where a list containing *only* negated patterns
/// (for example `["!root"]` in server `[[match]]` blocks) implicitly matches
/// everything not excluded by the negated entries.
pub fn match_pattern_list_allow_neg_only(
    text: &str,
    patterns: &[String],
    case_insensitive: bool,
) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let has_positive = patterns.iter().any(|p| !p.starts_with('!'));
    let mut matched_positive = !has_positive;

    for raw in patterns {
        if let Some(neg) = raw.strip_prefix('!') {
            if match_wildcard(text, neg, case_insensitive) {
                return false;
            }
        } else if match_wildcard(text, raw, case_insensitive) {
            matched_positive = true;
        }
    }
    matched_positive
}

/// Parsed IPv4 or IPv6 CIDR block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CidrBlock {
    V4 { net: u32, prefix: u8 },
    V6 { net: u128, prefix: u8 },
}

impl CidrBlock {
    /// Parses either `ip/prefix` or a bare `ip` (as `/32` or `/128`).
    pub fn parse(spec: &str) -> Option<Self> {
        let s = spec.trim();
        if let Some((ip_part, prefix_part)) = s.split_once('/') {
            let ip: IpAddr = ip_part.trim().parse().ok()?;
            let prefix: u8 = prefix_part.trim().parse().ok()?;
            match ip {
                IpAddr::V4(v4) if prefix <= 32 => Some(Self::V4 {
                    net: mask_v4(u32::from(v4), prefix),
                    prefix,
                }),
                IpAddr::V6(v6) if prefix <= 128 => Some(Self::V6 {
                    net: mask_v6(u128::from(v6), prefix),
                    prefix,
                }),
                _ => None,
            }
        } else {
            let ip: IpAddr = s.parse().ok()?;
            match ip {
                IpAddr::V4(v4) => Some(Self::V4 {
                    net: u32::from(v4),
                    prefix: 32,
                }),
                IpAddr::V6(v6) => Some(Self::V6 {
                    net: u128::from(v6),
                    prefix: 128,
                }),
            }
        }
    }

    /// Returns `true` if `ip` belongs to this CIDR block.
    ///
    /// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are transparently unmapped
    /// when checked against IPv4 CIDR blocks.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { net, prefix }, IpAddr::V4(v4)) => mask_v4(u32::from(v4), prefix) == net,
            (Self::V4 { net, prefix }, IpAddr::V6(v6)) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    mask_v4(u32::from(v4), prefix) == net
                } else {
                    false
                }
            }
            (Self::V6 { net, prefix }, IpAddr::V6(v6)) => mask_v6(u128::from(v6), prefix) == net,
            (Self::V6 { net, prefix }, IpAddr::V4(v4)) => {
                let mapped: Ipv6Addr = v4.to_ipv6_mapped();
                mask_v6(u128::from(mapped), prefix) == net
            }
        }
    }
}

#[inline]
fn mask_v4(addr: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        addr & (!0u32 << (32 - prefix))
    }
}

#[inline]
fn mask_v6(addr: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        addr & (!0u128 << (128 - prefix))
    }
}

/// Normalizes IPv4-mapped IPv6 addresses back to IPv4 for string-glob comparisons.
fn normalize_ip_for_display(addr: IpAddr) -> IpAddr {
    match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(addr),
        IpAddr::V4(_) => addr,
    }
}

/// Checks whether a single non-negated address pattern (CIDR, exact IP, `*`, or glob) matches `addr`.
pub fn match_address_entry(addr: IpAddr, pattern: &str) -> bool {
    let pat = pattern.trim();
    if pat == "*" {
        return true;
    }
    if let Some(cidr) = CidrBlock::parse(pat) {
        return cidr.contains(addr);
    }
    let normalized = normalize_ip_for_display(addr);
    match_wildcard(&normalized.to_string(), pat, true)
        || match_wildcard(&addr.to_string(), pat, true)
}

/// Validates that an address pattern (optionally `!`-prefixed) is a valid CIDR, IP, or wildcard.
pub fn validate_address_pattern(raw: &str) -> Result<()> {
    let pat = raw.trim().strip_prefix('!').unwrap_or(raw.trim());
    if pat.is_empty() {
        return Err(OxError::Config("empty address pattern".into()));
    }
    if pat == "*" || pat.contains('*') || pat.contains('?') {
        return Ok(());
    }
    if CidrBlock::parse(pat).is_some() {
        return Ok(());
    }
    // Check if it looks like a malformed CIDR (e.g. 10.0.0.0/33) or bogus IP.
    if pat.contains('/') {
        return Err(OxError::Config(format!("invalid CIDR address '{raw}'")));
    }
    // Plain IP check.
    if pat.parse::<Ipv4Addr>().is_ok() || pat.parse::<Ipv6Addr>().is_ok() {
        return Ok(());
    }
    Err(OxError::Config(format!("invalid IP or CIDR address '{raw}'")))
}

/// Evaluates an OpenSSH address list (`Match Address` / `PerSourcePenaltyExemptList`).
pub fn match_address_list(addr: IpAddr, patterns: &[String], allow_neg_only: bool) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let has_positive = patterns.iter().any(|p| !p.trim().starts_with('!'));
    let mut matched_positive = allow_neg_only && !has_positive;

    for raw in patterns {
        let entry = raw.trim();
        if let Some(neg) = entry.strip_prefix('!') {
            if match_address_entry(addr, neg) {
                return false;
            }
        } else if match_address_entry(addr, entry) {
            matched_positive = true;
        }
    }
    matched_positive
}

/// Parses an OpenSSH boolean value (`yes`/`no`, also accepting `true`/`false`).
pub fn parse_bool_option(value: &str) -> Result<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" => Ok(true),
        "no" | "false" => Ok(false),
        other => Err(OxError::Config(format!(
            "expected 'yes' or 'no', got '{other}'"
        ))),
    }
}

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
                _ => return Err(OxError::Config(format!("invalid duration unit '{ch}' in '{raw}'"))),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matching_basic_and_star_dos() {
        assert!(match_wildcard("web-01.prod.example.com", "*.example.com", true));
        assert!(match_wildcard("WEB-01.PROD.EXAMPLE.COM", "*.example.com", true));
        assert!(!match_wildcard("WEB-01", "web-01", false));
        assert!(match_wildcard("host1", "host?", true));
        assert!(!match_wildcard("host12", "host?", true));
        // Pathological star pattern must complete instantly.
        assert!(!match_wildcard(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!",
            "*a*a*a*a*a*a*a*a*a*a*a*a*a*b",
            false
        ));
    }

    #[test]
    fn pattern_list_negation() {
        let pats = vec!["*.example.com".into(), "!bad.example.com".into()];
        assert!(match_pattern_list("good.example.com", &pats, true));
        assert!(!match_pattern_list("bad.example.com", &pats, true));
        assert!(!match_pattern_list("other.org", &pats, true));

        let neg_only = vec!["!root".into()];
        assert!(!match_pattern_list("alice", &neg_only, false));
        assert!(match_pattern_list_allow_neg_only("alice", &neg_only, false));
        assert!(!match_pattern_list_allow_neg_only("root", &neg_only, false));
    }

    #[test]
    fn cidr_and_address_matching() {
        let v4: IpAddr = "10.20.30.40".parse().unwrap();
        let mapped: IpAddr = "::ffff:10.20.30.40".parse().unwrap();
        let v6: IpAddr = "2001:db8::42".parse().unwrap();

        let block4 = CidrBlock::parse("10.0.0.0/8").unwrap();
        assert!(block4.contains(v4));
        assert!(block4.contains(mapped));
        assert!(!block4.contains("192.168.1.1".parse().unwrap()));

        let block6 = CidrBlock::parse("2001:db8::/32").unwrap();
        assert!(block6.contains(v6));
        assert!(!block6.contains("2001:db9::1".parse().unwrap()));

        let list = vec!["10.0.0.0/8".into(), "!10.20.30.40".into()];
        assert!(!match_address_list(v4, &list, false));
        assert!(match_address_list("10.20.30.41".parse().unwrap(), &list, false));
    }

    #[test]
    fn duration_parsing() {
        assert_eq!(parse_ssh_duration("600").unwrap(), 600);
        assert_eq!(parse_ssh_duration("10m").unwrap(), 600);
        assert_eq!(parse_ssh_duration("1h30m").unwrap(), 5400);
        assert_eq!(parse_ssh_duration("2d").unwrap(), 172_800);
        assert_eq!(parse_ssh_duration("1w").unwrap(), 604_800);
        assert!(parse_ssh_duration("abc").is_err());
    }

    #[test]
    fn config_line_tokenization() {
        assert_eq!(
            split_keyword_and_rest("  HostName = example.com  "),
            Some(("HostName".into(), "example.com".into()))
        );
        assert_eq!(
            split_keyword_and_rest("Port=2222"),
            Some(("Port".into(), "2222".into()))
        );
        assert_eq!(split_keyword_and_rest("  # comment"), None);
        assert_eq!(
            split_config_tokens(r#""/path/with spaces/id" other"#).unwrap(),
            vec!["/path/with spaces/id", "other"]
        );
    }
}
