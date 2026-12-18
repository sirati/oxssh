use super::*;

/// Resolve once and run the verified path, even if a configured symlink changes
/// between the permission check and spawning the child.
pub(super) fn lookup_executable(program: &str, strict_modes: bool) -> Result<PathBuf> {
    let path = Path::new(program);
    if !path.is_absolute() {
        return Err(OxError::Config(
            "SSH lookup command must use an absolute path".into(),
        ));
    }
    let executable = std::fs::canonicalize(path)?;
    if !executable.is_file() {
        return Err(OxError::PermissionDenied(
            "SSH lookup command must be a regular file".into(),
        ));
    }
    if strict_modes {
        #[cfg(unix)]
        if executable.starts_with("/nix/store") {
            check_store_path(&executable)?;
            return Ok(executable);
        }
        // Unprivileged test instances may use executables owned by the daemon user.
        check_strict_modes(&executable, oxssh_platform::current_euid())?;
    }
    Ok(executable)
}

#[cfg(unix)]
fn check_store_path(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for component in path.ancestors() {
        let meta = std::fs::symlink_metadata(component)?;
        let mode = meta.mode();
        // NixOS uses root:nixbld 1775 for the store directory itself. The
        // sticky bit prevents build users replacing root-owned store entries.
        // Never allow this exception for a store entry or an executable.
        let store = component == Path::new("/nix/store")
            && meta.is_dir()
            && mode & 0o1000 != 0
            && mode & 0o002 == 0;
        if meta.uid() != 0 || meta.is_symlink() || (mode & 0o022 != 0 && !store) {
            return Err(OxError::PermissionDenied(format!(
                "insecure SSH lookup command path: {}",
                component.display()
            )));
        }
    }
    Ok(())
}
