use super::*;

#[cfg(unix)]
pub(super) fn verify_unix(path: &Path) -> Result<PathBuf> {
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
pub(super) fn reject_forbidden_unix_prefix(path: &Path) -> Result<()> {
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
pub(super) fn normalize_absolute_lexical(path: &Path) -> Result<PathBuf> {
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
pub(super) fn verify_trusted_directory_unix(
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
        let is_valid_nix_store =
            dir_path == Path::new("/nix/store") && (mode & 0o1000) != 0 && (mode & 0o002) == 0;

        if !is_valid_nix_store {
            return Err(OxError::PermissionDenied(format!(
                "ancestor directory is group-writable (mode={mode:o}): {}",
                dir_path.display()
            )));
        }

        let child = next_child.ok_or_else(|| {
            OxError::PermissionDenied("/nix/store cannot itself be the final binary target".into())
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
