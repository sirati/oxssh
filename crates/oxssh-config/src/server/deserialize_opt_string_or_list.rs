use super::*;

pub(super) fn normalize_none_string(s: &str) -> Option<String> {
    if s.trim().eq_ignore_ascii_case("none") {
        None
    } else {
        Some(s.to_string())
    }
}

pub(super) fn normalize_none_path(p: &Path) -> Option<PathBuf> {
    if p.to_string_lossy().trim().eq_ignore_ascii_case("none") {
        None
    } else {
        Some(p.to_path_buf())
    }
}

pub(super) fn match_user_entry(user: &str, addr: IpAddr, pattern: &str) -> bool {
    if let Some((user_pat, host_pat)) = pattern.split_once('@') {
        match_wildcard(user, user_pat, false) && match_address_entry(addr, host_pat)
    } else {
        match_wildcard(user, pattern, false)
    }
}

pub(super) fn match_groups_list(groups: &[&str], patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let has_positive = patterns.iter().any(|p| !p.starts_with('!'));
    // If any of the user's groups matches a negated pattern, reject.
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!')
            && groups.iter().any(|g| match_wildcard(g, neg, false))
        {
            return false;
        }
    }
    if !has_positive {
        return true;
    }
    for pat in patterns {
        if !pat.starts_with('!') && groups.iter().any(|g| match_wildcard(g, pat, false)) {
            return true;
        }
    }
    false
}

pub(super) fn evaluate_login_access(
    eff: &EffectiveServerConfig,
    user: &str,
    groups: &[&str],
    addr: IpAddr,
) -> (bool, Option<String>) {
    if eff.refuse_connection {
        return (false, Some("RefuseConnection yes".into()));
    }
    if eff
        .deny_users
        .iter()
        .any(|pat| match_user_entry(user, addr, pat))
    {
        return (false, Some(format!("user '{user}' matched DenyUsers")));
    }
    if !eff.allow_users.is_empty()
        && !eff
            .allow_users
            .iter()
            .any(|pat| match_user_entry(user, addr, pat))
    {
        return (false, Some(format!("user '{user}' not in AllowUsers")));
    }
    if !eff.deny_groups.is_empty()
        && eff
            .deny_groups
            .iter()
            .any(|pat| groups.iter().any(|g| match_wildcard(g, pat, false)))
    {
        return (
            false,
            Some(format!("user '{user}' belongs to a group in DenyGroups")),
        );
    }
    if !eff.allow_groups.is_empty()
        && !eff
            .allow_groups
            .iter()
            .any(|pat| groups.iter().any(|g| match_wildcard(g, pat, false)))
    {
        return (false, Some(format!("user '{user}' not in any AllowGroups")));
    }
    if user == "root" && eff.permit_root_login == PermitRootLogin::No {
        return (
            false,
            Some("root login prohibited by PermitRootLogin".into()),
        );
    }
    (true, None)
}

pub(super) fn split_host_port_pattern(entry: &str) -> Option<(String, String)> {
    let s = entry.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        Some((host.to_string(), port.to_string()))
    } else {
        let (host, port) = s.rsplit_once(':')?;
        if host.is_empty() || port.is_empty() {
            return None;
        }
        Some((host.to_string(), port.to_string()))
    }
}

pub(super) fn validate_permit_open_list(list: &[String]) -> Result<()> {
    for entry in list {
        let trimmed = entry.trim();
        if trimmed.eq_ignore_ascii_case("any") || trimmed.eq_ignore_ascii_case("none") {
            continue;
        }
        let Some((host, port)) = split_host_port_pattern(trimmed) else {
            return Err(OxError::Config(format!(
                "invalid PermitOpen entry '{trimmed}': expected host:port, host:*, any, or none"
            )));
        };
        if host.is_empty() || (port != "*" && port.parse::<u16>().is_err()) {
            return Err(OxError::Config(format!(
                "invalid PermitOpen entry '{trimmed}'"
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_permit_listen_list(list: &[String]) -> Result<()> {
    for entry in list {
        let trimmed = entry.trim();
        if trimmed.eq_ignore_ascii_case("any")
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed == "*"
            || trimmed.parse::<u16>().is_ok()
        {
            continue;
        }
        let Some((host, port)) = split_host_port_pattern(trimmed) else {
            return Err(OxError::Config(format!(
                "invalid PermitListen entry '{trimmed}'"
            )));
        };
        if host.is_empty() || (port != "*" && port.parse::<u16>().is_err()) {
            return Err(OxError::Config(format!(
                "invalid PermitListen entry '{trimmed}'"
            )));
        }
    }
    Ok(())
}

/// Custom deserializer accepting either `"a,b"` / `"a"` or `["a", "b"]` for `[[match]]` criteria.
pub(super) fn deserialize_opt_string_or_list<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringOrListVisitor;
    impl<'de> Visitor<'de> for StringOrListVisitor {
        type Value = Option<Vec<String>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string or list of strings")
        }

        fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: Deserializer<'de>>(
            self,
            d: D2,
        ) -> std::result::Result<Self::Value, D2::Error> {
            d.deserialize_any(InnerVisitor).map(Some)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(Some(split_criteria_str(v)))
        }

        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                out.extend(split_criteria_str(&item));
            }
            Ok(Some(out))
        }
    }

    struct InnerVisitor;
    impl<'de> Visitor<'de> for InnerVisitor {
        type Value = Vec<String>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string or list of strings")
        }
        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(split_criteria_str(v))
        }
        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                out.extend(split_criteria_str(&item));
            }
            Ok(out)
        }
    }

    deserializer.deserialize_option(StringOrListVisitor)
}

pub(super) fn split_criteria_str(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToString::to_string)
        .collect()
}
