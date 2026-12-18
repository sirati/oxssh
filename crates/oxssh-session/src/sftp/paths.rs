use super::*;

impl InternalSftpServer {
    #[cfg(target_os = "linux")]
    pub(super) fn resolve_components(
        &self,
        jail: &Path,
        components: &[String],
        follow: bool,
    ) -> std::result::Result<PathBuf, SftpErr> {
        let root = self
            .jail
            .as_ref()
            .ok_or_else(|| SftpErr::permission_denied("missing jail"))?;
        if file_id(&std::fs::symlink_metadata(jail).map_err(SftpErr::from_io)?)
            != root.identity().map_err(SftpErr::from_io)?
        {
            return Err(SftpErr::permission_denied("root jail changed"));
        }
        root.resolve(components, follow)
    }
    #[cfg(not(target_os = "linux"))]
    pub(super) fn resolve_components(
        &self,
        _: &Path,
        _: &[String],
        _: bool,
    ) -> std::result::Result<PathBuf, SftpErr> {
        Err(SftpErr::unsupported("root jail unavailable"))
    }

    pub(super) async fn metadata(
        &self,
        path: &Path,
        follow: bool,
    ) -> std::io::Result<std::fs::Metadata> {
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.jail {
            return root.pin(path, follow)?.metadata();
        }
        if follow {
            tokio::fs::metadata(path).await
        } else {
            tokio::fs::symlink_metadata(path).await
        }
    }

    pub(super) fn handle_path(&self, path: PathBuf) -> PathBuf {
        if self.canonical_jail.is_some() {
            path
        } else {
            std::fs::canonicalize(&path).unwrap_or(path)
        }
    }

    pub(super) fn lexical_jailed_components(
        &self,
        raw_path: &str,
        base_rel: &[String],
    ) -> std::result::Result<Vec<String>, SftpErr> {
        let mut stack: Vec<String> = if raw_path.is_empty() || raw_path == "." {
            return Ok(base_rel.to_vec());
        } else if raw_path.starts_with('/') || raw_path.starts_with('\\') {
            Vec::new()
        } else {
            base_rel.to_vec()
        };

        // Split on both `/` and `\` to prevent backslash traversal tricks.
        for seg in raw_path.split(['/', '\\']) {
            match seg {
                "" | "." => {}
                ".." => {
                    if stack.pop().is_none() {
                        return Err(SftpErr::permission_denied(
                            "path traversal outside root jail rejected",
                        ));
                    }
                }
                normal => stack.push(normal.to_owned()),
            }
        }
        Ok(stack)
    }

    pub(super) fn resolve_unjailed_path(
        &self,
        raw_path: &str,
        follow_final_symlink: bool,
    ) -> std::result::Result<(PathBuf, String), SftpErr> {
        let combined = if raw_path.is_empty() || raw_path == "." {
            self.canonical_start_dir.clone()
        } else {
            let p = Path::new(raw_path);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                self.canonical_start_dir.join(p)
            }
        };

        let normalized = lexical_normalize(&combined);
        let final_path = if follow_final_symlink {
            std::fs::canonicalize(&normalized).unwrap_or(normalized)
        } else if let (Some(parent), Some(name)) = (normalized.parent(), normalized.file_name()) {
            match std::fs::canonicalize(parent) {
                Ok(canon_parent) => canon_parent.join(name),
                Err(_) => normalized,
            }
        } else {
            normalized
        };

        let display = path_to_sftp_string(&final_path);
        Ok((final_path, display))
    }
}

pub(super) fn host_to_virtual_path(
    jail: &Path,
    real: &Path,
) -> std::result::Result<String, SftpErr> {
    let rel = real
        .strip_prefix(jail)
        .map_err(|_| SftpErr::permission_denied("path outside root jail"))?;
    let mut parts = Vec::new();
    for c in rel.components() {
        if let Component::Normal(s) = c {
            parts.push(s.to_string_lossy().into_owned());
        }
    }
    if parts.is_empty() {
        Ok("/".to_owned())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

pub(super) fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

pub(super) fn path_to_sftp_string(path: &Path) -> String {
    #[cfg(unix)]
    {
        path.to_string_lossy().into_owned()
    }
    #[cfg(windows)]
    {
        path.to_string_lossy().replace('\\', "/")
    }
}

// ---------------------------------------------------------------------------
// Per-session mutable handle table & pipelined I/O (single-owner, zero locks)
// ---------------------------------------------------------------------------

pub(super) fn build_version_response() -> BytesMut {
    let mut resp = BytesMut::with_capacity(128);
    resp.put_u32(SFTP_PROTOCOL_VERSION);
    put_bytes(&mut resp, SFTP_EXT_POSIX_RENAME.as_bytes());
    put_bytes(&mut resp, b"1");
    put_bytes(&mut resp, SFTP_EXT_FSYNC.as_bytes());
    put_bytes(&mut resp, b"1");
    put_bytes(&mut resp, SFTP_EXT_OXSSH_BULK.as_bytes());
    put_bytes(&mut resp, b"1");
    resp
}
