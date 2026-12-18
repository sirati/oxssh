use super::*;

/// Callback resolving Unix group names for a username so `Match Group`, `AllowGroups`,
/// and `DenyGroups` directives are enforced during SSHv2 policy evaluation.
pub type UserGroupsResolver = Arc<dyn Fn(&str) -> Vec<String> + Send + Sync>;

pub(super) fn lookup_unix_user_groups(username: &str) -> Vec<String> {
    #[cfg(unix)]
    {
        let identity = oxssh_platform::UserIdentity::lookup(username).ok();
        let gids: Vec<u32> = identity
            .as_ref()
            .map(|id| {
                let mut v = id.supplementary_gids.clone();
                if !v.contains(&id.gid) {
                    v.push(id.gid);
                }
                v
            })
            .unwrap_or_default();

        let mut names = Vec::new();
        if let Ok(content) = std::fs::read_to_string("/etc/group") {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let mut parts = trimmed.split(':');
                let Some(group_name) = parts.next() else {
                    continue;
                };
                let _passwd = parts.next();
                let gid = parts.next().and_then(|s| s.parse::<u32>().ok());
                let members = parts.next().unwrap_or("");
                let matched_gid = gid.is_some_and(|g| gids.contains(&g));
                let matched_member = members
                    .split(',')
                    .any(|m| !m.is_empty() && m.trim() == username);
                if (matched_gid || matched_member) && !names.iter().any(|n| n == group_name) {
                    names.push(group_name.to_owned());
                }
            }
        }
        names
    }
    #[cfg(not(unix))]
    {
        let _ = username;
        Vec::new()
    }
}
