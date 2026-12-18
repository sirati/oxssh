use super::*;

impl SourceAddressList {
    /// Parse a comma-separated OpenSSH `from=` or certificate `source-address` specification.
    ///
    /// Rejects invalid CIDR blocks or empty specs (fail-closed).
    pub fn parse(spec: &str, allow_wildcards_and_negation: bool) -> Result<Self> {
        let mut rules = Vec::new();
        for raw_item in spec.split(',') {
            let item = raw_item.trim();
            if item.is_empty() {
                return Err(OxError::Config(format!(
                    "empty entry in source address list: {spec:?}"
                )));
            }
            let (negated, body) = match item.strip_prefix('!') {
                Some(b) => {
                    if !allow_wildcards_and_negation {
                        return Err(OxError::Config(format!(
                            "negation not permitted in certificate source-address: {item:?}"
                        )));
                    }
                    (true, b.trim())
                }
                None => (false, item),
            };
            if body.is_empty() {
                return Err(OxError::Config(format!(
                    "empty negated pattern in source address list: {spec:?}"
                )));
            }

            let pattern = parse_source_pattern(body, allow_wildcards_and_negation)?;
            rules.push(FromRule { negated, pattern });
        }

        if rules.is_empty() {
            return Err(OxError::Config("empty source address list".into()));
        }
        Ok(Self { rules })
    }

    /// Evaluate whether `peer_ip` is permitted by this list.
    ///
    /// Rules:
    /// - Any matching negated rule immediately denies.
    /// - Otherwise, at least one positive rule must match.
    pub fn matches(&self, peer_ip: IpAddr) -> bool {
        let normalized = normalize_ip(peer_ip);
        let ip_text = normalized.to_string();
        let mut matched_positive = false;

        for rule in &self.rules {
            let hit = match &rule.pattern {
                SourcePattern::CidrV4 { network, mask } => match normalized {
                    IpAddr::V4(v4) => (u32::from(v4) & *mask) == *network,
                    IpAddr::V6(_) => false,
                },
                SourcePattern::CidrV6 { network, mask } => match normalized {
                    IpAddr::V6(v6) => (u128::from(v6) & *mask) == *network,
                    IpAddr::V4(_) => false,
                },
                SourcePattern::Wildcard(pat) => {
                    wildcard_match(&pat.to_ascii_lowercase(), &ip_text.to_ascii_lowercase())
                }
            };
            if hit {
                if rule.negated {
                    return false;
                }
                matched_positive = true;
            }
        }

        matched_positive
    }
}
