use super::*;

// ============================================================================
// Pattern matching helpers
// ============================================================================

impl HostPatternSpec {
    /// Returns `true` if this entry's host specification matches `(host, port)` strictly
    /// (unbracketed patterns match only port 22, unless the pattern is bare `*`).
    pub fn matches(&self, host: &str, port: u16) -> bool {
        self.matches_inner(host, port, false)
    }

    /// Like [`Self::matches`], except unbracketed patterns (such as `@cert-authority *.internal`
    /// or `@revoked host.example`) also match non-22 ports while explicit `[host]:port` patterns
    /// remain port-scoped.
    pub fn matches_any_port_if_unbracketed(&self, host: &str, port: u16) -> bool {
        self.matches_inner(host, port, true)
    }

    pub(super) fn matches_inner(&self, host: &str, port: u16, unbracketed_any_port: bool) -> bool {
        let clean = strip_brackets(host).to_ascii_lowercase();
        let bracketed = format!("[{clean}]:{port}");

        match self {
            Self::Hashed { salt, hash } => {
                let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, salt);
                if port == DEFAULT_OXSSH_PORT || unbracketed_any_port {
                    hmac::verify(&key, clean.as_bytes(), hash).is_ok()
                        || hmac::verify(&key, bracketed.as_bytes(), hash).is_ok()
                } else {
                    hmac::verify(&key, bracketed.as_bytes(), hash).is_ok()
                }
            }
            Self::Patterns(patterns) => {
                let mut matched_positive = false;
                for pat in patterns {
                    let (negated, body) = match pat.strip_prefix('!') {
                        Some(b) => (true, b),
                        None => (false, pat.as_str()),
                    };
                    let hit = match_host_pattern_candidate(
                        body,
                        &clean,
                        &bracketed,
                        port,
                        unbracketed_any_port,
                    );
                    if hit {
                        if negated {
                            return false;
                        }
                        matched_positive = true;
                    }
                }
                matched_positive
            }
        }
    }
}

pub(super) fn match_host_pattern_candidate(
    pattern: &str,
    clean_host: &str,
    bracketed: &str,
    port: u16,
    unbracketed_any_port: bool,
) -> bool {
    let pat_lower = pattern.to_ascii_lowercase();
    if pat_lower.starts_with('[') {
        wildcard_match(&pat_lower, bracketed)
    } else if port == DEFAULT_OXSSH_PORT || unbracketed_any_port {
        wildcard_match(&pat_lower, clean_host)
    } else {
        // A bare `*` matches any host/port (essential for `@revoked *` and `@cert-authority *`).
        pat_lower == "*"
    }
}

pub(super) fn parse_host_pattern_spec(field: &str) -> Result<HostPatternSpec> {
    if let Some(rest) = field.strip_prefix("|1|") {
        let parts: Vec<&str> = rest.split('|').collect();
        if parts.len() != 2 || parts[0].is_empty() || parts[1].is_empty() {
            return Err(OxError::Config("malformed hashed known_hosts entry".into()));
        }
        let salt = BASE64_STANDARD
            .decode(parts[0])
            .map_err(|e| OxError::Config(format!("invalid hashed known_hosts salt: {e}")))?;
        let hash = BASE64_STANDARD
            .decode(parts[1])
            .map_err(|e| OxError::Config(format!("invalid hashed known_hosts hmac: {e}")))?;
        if hash.len() != 20 {
            return Err(OxError::Config(
                "invalid HMAC-SHA1 hash length in known_hosts".into(),
            ));
        }
        return Ok(HostPatternSpec::Hashed { salt, hash });
    }
    if field.starts_with('|') {
        return Err(OxError::Config(format!(
            "unsupported known_hosts hash format: {field}"
        )));
    }

    let patterns: Vec<String> = field
        .split(',')
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if patterns.is_empty() {
        return Err(OxError::Config("empty host pattern in known_hosts".into()));
    }
    Ok(HostPatternSpec::Patterns(patterns))
}

pub(super) fn split_first_ws(s: &str) -> Option<(&str, &str)> {
    let idx = s.find(char::is_whitespace)?;
    let first = &s[..idx];
    let rest = s[idx..].trim_start();
    if rest.is_empty() {
        None
    } else {
        Some((first, rest))
    }
}

pub(super) fn strip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

/// Linear-time wildcard glob matcher supporting `*` (0+ chars) and `?` (1 char).
/// No recursion or regex backtracking.
pub(crate) fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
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
