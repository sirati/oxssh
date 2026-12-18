use super::*;

/// Returns `true` if `path`'s final filename is in [`TRUSTED_BINARY_ALLOWLIST`].
#[must_use]
pub fn is_allowlisted_basename(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };

    #[cfg(windows)]
    {
        let lowered = name.to_ascii_lowercase();
        let stem = lowered.strip_suffix(".exe").unwrap_or(&lowered);
        TRUSTED_BINARY_ALLOWLIST.contains(&stem)
    }

    #[cfg(not(windows))]
    {
        TRUSTED_BINARY_ALLOWLIST.contains(&name)
    }
}

/// Verify that `path` refers to a trusted, root-owned, non-writable allowlisted
/// shell or OxSSH binary, returning its canonicalized [`PathBuf`].
///
/// # Security checks
/// 1. `path` must be absolute and contain no `..` parent-directory components.
/// 2. Both the input basename and the canonicalized basename must appear in
///    [`TRUSTED_BINARY_ALLOWLIST`] (`bash`, `zsh`, `oxssh`, `oxsshd`).
/// 3. On Unix, every ancestor directory and intermediate symlink along both the
///    input path (recursively resolving symlinks) and the canonical path must be
///    owned by `root` (`uid == 0`) and neither group-writable nor world-writable
///    (with a tightly scoped exception for the immutable NixOS store root
///    `/nix/store` when `uid == 0`, sticky bit `0o1000` is set, not world-writable,
///    and its immediate child derivation entry is strictly `uid == 0` with
///    `(mode & 0o022) == 0`).
/// 4. The final canonical file must be a regular, executable, root-owned file
///    with neither group-write nor world-write bits set.
/// 5. On Windows, the canonical regular file must reside under a trusted system
///    root (`SystemRoot` / `ProgramFiles`) and never under temp or user profile paths.
pub fn verify_trusted_shell_binary(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(OxError::PermissionDenied(format!(
            "untrusted binary path must be absolute: {}",
            path.display()
        )));
    }

    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(OxError::PermissionDenied(format!(
                "untrusted binary path must not contain '..': {}",
                path.display()
            )));
        }
    }

    if !is_allowlisted_basename(path) {
        return Err(OxError::PermissionDenied(format!(
            "binary basename is not in trusted allowlist: {}",
            path.display()
        )));
    }

    #[cfg(unix)]
    {
        verify_unix(path)
    }

    #[cfg(windows)]
    {
        verify_windows(path)
    }

    #[cfg(not(any(unix, windows)))]
    {
        Err(OxError::Unsupported(
            "trusted shell binary verification is unsupported on this platform".into(),
        ))
    }
}
