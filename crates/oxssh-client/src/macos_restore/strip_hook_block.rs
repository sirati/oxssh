use super::*;

/// Remove the installed macOS Terminal reconnect hook script and any RC blocks we added.
pub fn uninstall_macos_reconnect() -> Result<Vec<PathBuf>> {
    let home = paths::home_dir()
        .ok_or_else(|| OxError::Config("cannot determine user home directory".into()))?;
    uninstall_macos_reconnect_in(&home, &paths::config_dir())
}

/// Hermetic implementation of [`uninstall_macos_reconnect`].
pub fn uninstall_macos_reconnect_in(home: &Path, config_dir: &Path) -> Result<Vec<PathBuf>> {
    let mut touched = Vec::new();
    let hook = config_dir.join("macos-terminal-reconnect.sh");
    if hook.exists() {
        let _ = std::fs::remove_file(&hook);
        touched.push(hook);
    }
    for name in [".bashrc", ".bash_aliases", ".zshrc"] {
        let p = home.join(name);
        if is_writable_regular_file(&p) && remove_hook_block(&p)? {
            touched.push(p);
        }
    }
    Ok(touched)
}

pub(super) fn is_writable_regular_or_missing(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
        Ok(meta) => meta.file_type().is_file() && !meta.permissions().readonly(),
    }
}

pub(super) fn is_writable_regular_file(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => meta.file_type().is_file() && !meta.permissions().readonly(),
        Err(_) => false,
    }
}

pub(super) fn bashrc_sources_bash_aliases(bashrc: &Path) -> bool {
    std::fs::read_to_string(bashrc)
        .map(|s| s.contains(".bash_aliases"))
        .unwrap_or(false)
}

pub(super) fn upsert_hook_block(path: &Path, block: &str) -> Result<()> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let stripped = strip_hook_block(&existing);
    let mut updated = stripped;
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(block);
    std::fs::write(path, updated)?;
    Ok(())
}

pub(super) fn remove_hook_block(path: &Path) -> Result<bool> {
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let stripped = strip_hook_block(&existing);
    if stripped == existing {
        return Ok(false);
    }
    std::fs::write(path, stripped)?;
    Ok(true)
}

pub(super) fn strip_hook_block(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut inside = false;
    for line in content.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed == HOOK_START_MARKER {
            inside = true;
            continue;
        }
        if inside {
            if trimmed == HOOK_END_MARKER {
                inside = false;
            }
            continue;
        }
        out.push_str(line);
    }
    out
}
