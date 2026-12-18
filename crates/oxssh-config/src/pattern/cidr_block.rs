use super::*;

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
pub(super) fn mask_v4(addr: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        addr & (!0u32 << (32 - prefix))
    }
}

#[inline]
pub(super) fn mask_v6(addr: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        addr & (!0u128 << (128 - prefix))
    }
}

/// Normalizes IPv4-mapped IPv6 addresses back to IPv4 for string-glob comparisons.
pub(super) fn normalize_ip_for_display(addr: IpAddr) -> IpAddr {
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
    Err(OxError::Config(format!(
        "invalid IP or CIDR address '{raw}'"
    )))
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
