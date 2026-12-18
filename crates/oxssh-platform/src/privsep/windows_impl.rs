use std::path::PathBuf;

use oxssh_core::{OxError, Result};

use super::UserIdentity;

pub(super) fn lookup_current() -> Result<UserIdentity> {
    let username = std::env::var("USERNAME").unwrap_or_else(|_| "user".to_owned());
    let home_dir = dirs::home_dir().unwrap_or_else(|| PathBuf::from(r"C:\"));
    let shell = std::env::var_os("ComSpec")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cmd.exe"));
    Ok(UserIdentity {
        username,
        uid: 0,
        gid: 0,
        supplementary_gids: Vec::new(),
        home_dir,
        shell,
    })
}

pub(super) fn lookup_by_name(username: &str) -> Result<UserIdentity> {
    let mut current = lookup_current()?;
    if !username.is_empty() && !current.username.eq_ignore_ascii_case(username) {
        return Err(OxError::AuthFailed(format!(
            "Windows fallback only supports current user ({}), requested {username}",
            current.username
        )));
    }
    if !username.is_empty() {
        current.username = username.to_owned();
    }
    Ok(current)
}
