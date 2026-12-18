use super::*;

#[cfg(not(target_os = "linux"))]
#[test]
fn unavailable_jail_is_rejected() {
    let dir = std::env::temp_dir();
    assert!(InternalSftpServer::new(SftpConfig::new(&dir).with_root_jail(&dir)).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn configured_jail_cannot_be_redirected_by_symlink() {
    let dir = make_temp_dir("oxssh-jail-config");
    let alias = dir.join("alias");
    std::os::unix::fs::symlink(&dir, &alias).unwrap();
    assert!(InternalSftpServer::new(SftpConfig::new(&dir).with_root_jail(alias)).is_err());
    std::fs::remove_dir_all(dir).unwrap();
}
