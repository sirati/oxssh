use super::*;

#[cfg(windows)]
pub(super) fn verify_windows(path: &Path) -> Result<PathBuf> {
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
pub(super) fn normalize_windows_path(path: &Path) -> String {
    let s = path.to_string_lossy();
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.to_ascii_lowercase().replace('/', "\\")
}
