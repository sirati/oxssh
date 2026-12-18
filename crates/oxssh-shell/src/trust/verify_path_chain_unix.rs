use super::*;

#[cfg(unix)]
pub(super) fn verify_path_chain_unix(path: &Path, depth: usize) -> Result<()> {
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
                OxError::PermissionDenied(format!("failed to read symlink {}: {e}", cur.display()))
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
pub(super) fn verify_canonical_unix(canonical: &Path) -> Result<()> {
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
    let root_meta = std::fs::symlink_metadata(&root)
        .map_err(|e| OxError::PermissionDenied(format!("failed to stat '/': {e}")))?;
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
