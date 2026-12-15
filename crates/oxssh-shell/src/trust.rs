//! Root-owned, non-writable binary path verification for server-side shell
//! hook helpers.
//!
//! Security invariant: before the server ever executes a binary referenced or
//! triggered by a shell hook or ANSI extension message, it MUST pass
//! [`verify_trusted_shell_binary`].
//!
//! Pure Rust, zero locks, `#![forbid(unsafe_code)]`.

use std::path::{Component, Path, PathBuf};

use oxssh_core::{OxError, Result};

/// Strict allowlist of executable basenames permitted for server-side helper invocation.
pub const TRUSTED_BINARY_ALLOWLIST: &[&str] = &["bash", "zsh", "oxssh", "oxsshd"];

/// Maximum symlink indirection depth permitted while verifying a path chain.
#[cfg(unix)]
const MAX_SYMLINK_DEPTH: usize = 40;

/// Directories explicitly forbidden as ancestors of trusted shell binaries.
#[cfg(unix)]
const FORBIDDEN_UNIX_PREFIXES: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];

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

#[cfg(unix)]
fn verify_unix(path: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::MetadataExt as _;

    reject_forbidden_unix_prefix(path)?;

    // Walk every component of the input path, recursively verifying every
    // symlink target along the chain before trusting canonicalize().
    verify_path_chain_unix(path, 0)?;

    let canonical = std::fs::canonicalize(path).map_err(|e| {
        OxError::PermissionDenied(format!(
            "failed to canonicalize binary path {}: {e}",
            path.display()
        ))
    })?;

    reject_forbidden_unix_prefix(&canonical)?;

    if !is_allowlisted_basename(&canonical) {
        return Err(OxError::PermissionDenied(format!(
            "canonical binary basename is not in trusted allowlist: {}",
            canonical.display()
        )));
    }

    // Re-verify every ancestor component and the final file on the canonical path.
    verify_canonical_unix(&canonical)?;

    let final_meta = std::fs::symlink_metadata(&canonical).map_err(|e| {
        OxError::PermissionDenied(format!(
            "failed to stat canonical binary {}: {e}",
            canonical.display()
        ))
    })?;

    if !final_meta.file_type().is_file() {
        return Err(OxError::PermissionDenied(format!(
            "canonical binary is not a regular file: {}",
            canonical.display()
        )));
    }
    if final_meta.uid() != 0 {
        return Err(OxError::PermissionDenied(format!(
            "canonical binary is not owned by root (uid={}): {}",
            final_meta.uid(),
            canonical.display()
        )));
    }
    let mode = final_meta.mode();
    if (mode & 0o111) == 0 {
        return Err(OxError::PermissionDenied(format!(
            "canonical binary is not executable (mode={mode:o}): {}",
            canonical.display()
        )));
    }
    if (mode & 0o022) != 0 {
        return Err(OxError::PermissionDenied(format!(
            "canonical binary is group- or world-writable (mode={mode:o}): {}",
            canonical.display()
        )));
    }

    Ok(canonical)
}

#[cfg(unix)]
fn reject_forbidden_unix_prefix(path: &Path) -> Result<()> {
    for prefix in FORBIDDEN_UNIX_PREFIXES {
        if path.starts_with(prefix) {
            return Err(OxError::PermissionDenied(format!(
                "binary path lies in forbidden mutable prefix {prefix}: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Lexically normalize `.` and `..` components on an absolute path after joining
/// a symlink target with its parent directory.
#[cfg(unix)]
fn normalize_absolute_lexical(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(OxError::PermissionDenied(format!(
            "cannot normalize non-absolute path: {}",
            path.display()
        )));
    }
    let mut stack: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(part) => stack.push(part),
            Component::Prefix(_) => {}
        }
    }
    let mut out = PathBuf::from("/");
    for part in stack {
        out.push(part);
    }
    Ok(out)
}

#[cfg(unix)]
fn verify_trusted_directory_unix(
    dir_path: &Path,
    meta: &std::fs::Metadata,
    next_child: Option<&Path>,
) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    if meta.uid() != 0 {
        return Err(OxError::PermissionDenied(format!(
            "ancestor directory is not owned by root (uid={}): {}",
            meta.uid(),
            dir_path.display()
        )));
    }

    let mode = meta.mode();
    if (mode & 0o002) != 0 {
        return Err(OxError::PermissionDenied(format!(
            "ancestor directory is world-writable (mode={mode:o}): {}",
            dir_path.display()
        )));
    }

    if (mode & 0o020) != 0 {
        // Strict exception ONLY for NixOS immutable store root `/nix/store`
        // when root-owned, sticky-bit set, not world-writable, AND its
        // immediate child derivation directory is strictly root-owned and
        // neither group- nor world-writable.
        let is_valid_nix_store = dir_path == Path::new("/nix/store")
            && (mode & 0o1000) != 0
            && (mode & 0o002) == 0;

        if !is_valid_nix_store {
            return Err(OxError::PermissionDenied(format!(
                "ancestor directory is group-writable (mode={mode:o}): {}",
                dir_path.display()
            )));
        }

        let child = next_child.ok_or_else(|| {
            OxError::PermissionDenied(
                "/nix/store cannot itself be the final binary target".into(),
            )
        })?;
        let child_meta = std::fs::symlink_metadata(child).map_err(|e| {
            OxError::PermissionDenied(format!(
                "failed to stat /nix/store child {}: {e}",
                child.display()
            ))
        })?;
        if child_meta.file_type().is_symlink() {
            return Err(OxError::PermissionDenied(format!(
                "/nix/store derivation entry must not be a symlink: {}",
                child.display()
            )));
        }
        if child_meta.uid() != 0 || (child_meta.mode() & 0o022) != 0 {
            return Err(OxError::PermissionDenied(format!(
                "/nix/store derivation entry is not strictly root-owned and immutable (uid={}, mode={:o}): {}",
                child_meta.uid(),
                child_meta.mode(),
                child.display()
            )));
        }
    }

    Ok(())
}

#[cfg(unix)]
fn verify_path_chain_unix(path: &Path, depth: usize) -> Result<()> {
    use std::os::unix::fs::MetadataExt as _;

    if depth > MAX_SYMLINK_DEPTH {
        return Err(OxError::PermissionDenied(format!(
            "symlink depth exceeded while verifying {}",
            path.display()
        )));
    }

    reject_forbidden_unix_prefix(path)?;

    let parts: Vec<&std::ffi::OsStr> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p),
            _ => None,
        })
        .collect();

    if parts.is_empty() {
        return Err(OxError::PermissionDenied(format!(
            "binary path has no filename component: {}",
            path.display()
        )));
    }

    // Verify root directory `/`.
    let root = PathBuf::from("/");
    let root_meta = std::fs::symlink_metadata(&root).map_err(|e| {
        OxError::PermissionDenied(format!("failed to stat root directory '/': {e}"))
    })?;
    let first_child = root.join(parts[0]);
    verify_trusted_directory_unix(&root, &root_meta, Some(&first_child))?;

    let mut cur = root;
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        reject_forbidden_unix_prefix(&cur)?;

        let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
            OxError::PermissionDenied(format!(
                "failed to inspect path component {}: {e}",
                cur.display()
            ))
        })?;

        let is_last = idx + 1 == parts.len();
        let ftype = meta.file_type();

        if ftype.is_symlink() {
            if meta.uid() != 0 {
                return Err(OxError::PermissionDenied(format!(
                    "symlink component is not owned by root (uid={}): {}",
                    meta.uid(),
                    cur.display()
                )));
            }
            let target = std::fs::read_link(&cur).map_err(|e| {
                OxError::PermissionDenied(format!(
                    "failed to read symlink {}: {e}",
                    cur.display()
                ))
            })?;
            let mut resolved = if target.is_absolute() {
                target
            } else {
                cur.parent().unwrap_or_else(|| Path::new("/")).join(target)
            };
            for remaining in &parts[idx + 1..] {
                resolved.push(remaining);
            }
            let normalized = normalize_absolute_lexical(&resolved)?;
            return verify_path_chain_unix(&normalized, depth + 1);
        } else if ftype.is_dir() {
            if is_last {
                return Err(OxError::PermissionDenied(format!(
                    "binary path resolves to a directory, not a file: {}",
                    cur.display()
                )));
            }
            let next_child = cur.join(parts[idx + 1]);
            verify_trusted_directory_unix(&cur, &meta, Some(&next_child))?;
        } else if ftype.is_file() {
            if !is_last {
                return Err(OxError::PermissionDenied(format!(
                    "non-directory component encountered mid-path: {}",
                    cur.display()
                )));
            }
            if meta.uid() != 0 {
                return Err(OxError::PermissionDenied(format!(
                    "binary file is not owned by root (uid={}): {}",
                    meta.uid(),
                    cur.display()
                )));
            }
            let mode = meta.mode();
            if (mode & 0o111) == 0 || (mode & 0o022) != 0 {
                return Err(OxError::PermissionDenied(format!(
                    "binary file permissions are untrusted (mode={mode:o}): {}",
                    cur.display()
                )));
            }
        } else {
            return Err(OxError::PermissionDenied(format!(
                "unsupported special file type along path: {}",
                cur.display()
            )));
        }
    }

    Ok(())
}

#[cfg(unix)]
fn verify_canonical_unix(canonical: &Path) -> Result<()> {
    let parts: Vec<&std::ffi::OsStr> = canonical
        .components()
        .filter_map(|c| match c {
            Component::Normal(p) => Some(p),
            _ => None,
        })
        .collect();

    if parts.is_empty() {
        return Err(OxError::PermissionDenied(
            "canonical binary path has no components".into(),
        ));
    }

    let root = PathBuf::from("/");
    let root_meta = std::fs::symlink_metadata(&root).map_err(|e| {
        OxError::PermissionDenied(format!("failed to stat '/': {e}"))
    })?;
    verify_trusted_directory_unix(&root, &root_meta, Some(&root.join(parts[0])))?;

    let mut cur = root;
    for idx in 0..(parts.len() - 1) {
        cur.push(parts[idx]);
        let meta = std::fs::symlink_metadata(&cur).map_err(|e| {
            OxError::PermissionDenied(format!(
                "failed to stat canonical ancestor {}: {e}",
                cur.display()
            ))
        })?;
        if !meta.file_type().is_dir() {
            return Err(OxError::PermissionDenied(format!(
                "canonical ancestor is not a directory: {}",
                cur.display()
            )));
        }
        let next_child = cur.join(parts[idx + 1]);
        verify_trusted_directory_unix(&cur, &meta, Some(&next_child))?;
    }

    Ok(())
}

#[cfg(windows)]
fn verify_windows(path: &Path) -> Result<PathBuf> {
    let canonical = std::fs::canonicalize(path).map_err(|e| {
        OxError::PermissionDenied(format!(
            "failed to canonicalize binary path {}: {e}",
            path.display()
        ))
    })?;

    if !is_allowlisted_basename(&canonical) {
        return Err(OxError::PermissionDenied(format!(
            "canonical binary basename is not in trusted allowlist: {}",
            canonical.display()
        )));
    }

    let meta = std::fs::metadata(&canonical).map_err(|e| {
        OxError::PermissionDenied(format!(
            "failed to inspect canonical binary {}: {e}",
            canonical.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(OxError::PermissionDenied(format!(
            "canonical binary is not a regular file: {}",
            canonical.display()
        )));
    }

    let norm = normalize_windows_path(&canonical);

    for env_var in ["TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA"] {
        if let Ok(val) = std::env::var(env_var) {
            let forbidden = normalize_windows_path(Path::new(&val));
            if !forbidden.is_empty() && norm.starts_with(&forbidden) {
                return Err(OxError::PermissionDenied(format!(
                    "binary path resides under untrusted {env_var}: {}",
                    canonical.display()
                )));
            }
        }
    }

    let trusted_roots = ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)"]
        .into_iter()
        .filter_map(|v| std::env::var(v).ok())
        .map(|v| normalize_windows_path(Path::new(&v)))
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>();

    if !trusted_roots.iter().any(|root| norm.starts_with(root)) {
        return Err(OxError::PermissionDenied(format!(
            "binary path does not reside under a trusted Windows system directory: {}",
            canonical.display()
        )));
    }

    Ok(canonical)
}

#[cfg(windows)]
fn normalize_windows_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.to_ascii_lowercase().replace('/', "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_relative_and_parent_dir_paths() {
        assert!(verify_trusted_shell_binary(Path::new("bash")).is_err());
        assert!(verify_trusted_shell_binary(Path::new("./bash")).is_err());
        assert!(verify_trusted_shell_binary(Path::new("/usr/bin/../bin/bash")).is_err());
    }

    #[test]
    fn rejects_disallowed_basenames() {
        assert!(!is_allowlisted_basename(Path::new("/bin/rm")));
        assert!(!is_allowlisted_basename(Path::new("/bin/sh")));
        assert!(!is_allowlisted_basename(Path::new("/usr/bin/python3")));
        assert!(is_allowlisted_basename(Path::new("/bin/bash")));
        assert!(is_allowlisted_basename(Path::new("/usr/bin/zsh")));
        assert!(is_allowlisted_basename(Path::new("/usr/bin/oxssh")));
        assert!(is_allowlisted_basename(Path::new("/usr/sbin/oxsshd")));

        assert!(verify_trusted_shell_binary(Path::new("/bin/rm")).is_err());
        assert!(verify_trusted_shell_binary(Path::new("/bin/sh")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn rejects_temp_user_owned_file_and_symlink_into_tmp() {
        use std::os::unix::fs::PermissionsExt as _;

        let base = std::env::temp_dir().join(format!("oxssh-trust-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create temp test dir");

        let fake_bash = base.join("bash");
        std::fs::write(&fake_bash, b"#!/bin/sh\necho pwned\n").expect("write fake bash");
        std::fs::set_permissions(&fake_bash, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake bash");

        assert!(
            verify_trusted_shell_binary(&fake_bash).is_err(),
            "user-owned file in temp dir must be rejected"
        );

        let link_to_fake = base.join("zsh");
        std::os::unix::fs::symlink(&fake_bash, &link_to_fake).expect("create symlink");
        assert!(
            verify_trusted_shell_binary(&link_to_fake).is_err(),
            "symlink into temp dir must be rejected"
        );

        // Even a user-owned symlink pointing to a genuine root-owned bash must be rejected!
        if let Some(real_bash) = locate_system_bash() {
            let link_to_real = base.join("oxssh");
            std::os::unix::fs::symlink(&real_bash, &link_to_real).expect("symlink to real bash");
            assert!(
                verify_trusted_shell_binary(&link_to_real).is_err(),
                "user-owned symlink in /tmp pointing to real bash must be rejected"
            );
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    fn locate_system_bash() -> Option<PathBuf> {
        for candidate in [
            "/bin/bash",
            "/usr/bin/bash",
            "/run/current-system/sw/bin/bash",
        ] {
            let p = Path::new(candidate);
            if p.exists() {
                return Some(p.to_path_buf());
            }
        }
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let candidate = dir.join("bash");
                if candidate.exists() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    #[cfg(unix)]
    #[test]
    fn accepts_real_root_owned_system_bash() {
        let Some(bash_path) = locate_system_bash() else {
            return;
        };
        let canonical = verify_trusted_shell_binary(&bash_path)
            .expect("real root-owned system bash must be accepted");
        assert!(canonical.is_absolute());
        assert_eq!(canonical.file_name().and_then(|s| s.to_str()), Some("bash"));
    }
}
