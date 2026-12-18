use super::*;

impl<'a> SftpSessionState<'a> {
    pub(super) async fn handle_mkdir(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let raw_path = cur.read_string()?;
        let attrs = FileAttrs::decode(cur)?;
        let (real_path, _) = self.server.resolve_path(&raw_path, true)?;

        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.mkdir(
                &real_path,
                attrs.permissions.unwrap_or(0o777) & 0o777 & !self.server.umask.unwrap_or(0),
            )
            .map_err(SftpErr::from_io)?;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        tokio::fs::create_dir(&real_path)
            .await
            .map_err(SftpErr::from_io)?;

        #[cfg(unix)]
        if self.server.umask.is_some() || attrs.permissions.is_some() {
            use std::os::unix::fs::PermissionsExt;
            let base = attrs.permissions.map(|m| m & 0o777).unwrap_or(0o777);
            let mode = match self.server.umask {
                Some(mask) => base & !(mask & 0o777),
                None => base,
            };
            tokio::fs::set_permissions(&real_path, std::fs::Permissions::from_mode(mode))
                .await
                .map_err(SftpErr::from_io)?;
        }
        #[cfg(not(unix))]
        let _ = &attrs;

        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    pub(super) async fn handle_rmdir(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let raw_path = cur.read_string()?;
        let (real_path, _) = self.server.resolve_path(&raw_path, false)?;
        if self.server.canonical_jail.as_deref() == Some(real_path.as_path()) {
            return Err(SftpErr::permission_denied("cannot remove root jail"));
        }
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.remove(&real_path, true).map_err(SftpErr::from_io)?;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        tokio::fs::remove_dir(&real_path)
            .await
            .map_err(SftpErr::from_io)?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    pub(super) async fn handle_realpath(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let (_real_path, virtual_path) = self.server.resolve_path(&raw_path, true)?;

        let mut out = BytesMut::with_capacity(32 + virtual_path.len() * 2);
        out.put_u32(id);
        out.put_u32(1); // single name entry
        put_bytes(&mut out, virtual_path.as_bytes());
        put_bytes(&mut out, virtual_path.as_bytes());
        FileAttrs::default().encode(&mut out);
        Ok((SSH_FXP_NAME, out))
    }

    pub(super) async fn handle_rename(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
        allow_overwrite: bool,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let old_raw = cur.read_string()?;
        let new_raw = cur.read_string()?;
        let (old_real, _) = self.server.resolve_path(&old_raw, false)?;
        let (new_real, _) = self.server.resolve_path(&new_raw, false)?;

        if self.server.canonical_jail.as_deref() == Some(old_real.as_path())
            || self.server.canonical_jail.as_deref() == Some(new_real.as_path())
        {
            return Err(SftpErr::permission_denied("cannot rename root jail"));
        }

        self.check_lease_conflict(&old_real, None, false).await?;
        self.check_lease_conflict(&new_real, None, false).await?;
        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.rename(&old_real, &new_real, allow_overwrite)
                .map_err(SftpErr::from_io)?;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        if !allow_overwrite && tokio::fs::symlink_metadata(&new_real).await.is_ok() {
            return Err(SftpErr::failure("rename target already exists"));
        }

        tokio::fs::rename(&old_real, &new_real)
            .await
            .map_err(SftpErr::from_io)?;
        Ok(status_reply(id, SSH_FX_OK, "ok"))
    }

    pub(super) async fn handle_readlink(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        let raw_path = cur.read_string()?;
        let (real_path, _) = self.server.resolve_path(&raw_path, false)?;
        let target = match &self.server.canonical_jail {
            #[cfg(target_os = "linux")]
            Some(_) => self.server.jail.as_ref().unwrap().read_link(&real_path),
            _ => tokio::fs::read_link(&real_path).await,
        }
        .map_err(SftpErr::from_io)?;

        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.validate_target(&real_path, &target)?;
        }

        let display_target = if let Some(ref jail) = self.server.canonical_jail {
            if target.is_absolute() {
                if !target.starts_with(jail) {
                    return Err(SftpErr::permission_denied(
                        "symlink target points outside root jail",
                    ));
                }
                host_to_virtual_path(jail, &target)?
            } else {
                let parent = real_path.parent().unwrap_or(jail);
                let resolved = lexical_normalize(&parent.join(&target));
                if !resolved.starts_with(jail) {
                    return Err(SftpErr::permission_denied(
                        "symlink target escapes root jail",
                    ));
                }
                path_to_sftp_string(&target)
            }
        } else {
            path_to_sftp_string(&target)
        };

        let mut out = BytesMut::with_capacity(32 + display_target.len() * 2);
        out.put_u32(id);
        out.put_u32(1);
        put_bytes(&mut out, display_target.as_bytes());
        put_bytes(&mut out, display_target.as_bytes());
        FileAttrs::default().encode(&mut out);
        Ok((SSH_FXP_NAME, out))
    }

    /// Handle `SSH_FXP_SYMLINK`.
    ///
    /// Follows OpenSSH `PROTOCOL` section 4.1 argument order (`targetpath`,
    /// `linkpath`) used by OpenSSH `sftp`, `russh-sftp`, and all mainstream
    /// SFTP v3 clients.
    pub(super) async fn handle_symlink(
        &self,
        id: u32,
        cur: &mut WireReader<'_>,
    ) -> std::result::Result<(u8, BytesMut), SftpErr> {
        self.check_writable()?;
        let raw_target = cur.read_string()?;
        let raw_link = cur.read_string()?;

        if raw_target.contains('\0') {
            return Err(SftpErr::permission_denied(
                "symlink target contains NUL byte",
            ));
        }

        let (link_real, _) = self.server.resolve_path(&raw_link, false)?;
        if self.server.canonical_jail.as_deref() == Some(link_real.as_path()) {
            return Err(SftpErr::permission_denied("cannot overwrite root jail"));
        }

        let target_to_create: PathBuf = if let Some(ref jail) = self.server.canonical_jail {
            let link_parent = link_real.parent().unwrap_or(jail);
            let parent_rel: Vec<String> = link_parent
                .strip_prefix(jail)
                .map_err(|_| SftpErr::permission_denied("symlink parent outside root jail"))?
                .components()
                .filter_map(|c| match c {
                    Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
                    _ => None,
                })
                .collect();

            // Validate target cannot traverse above jail root.
            let target_comps = self
                .server
                .lexical_jailed_components(&raw_target, &parent_rel)?;

            if raw_target.starts_with('/') || raw_target.starts_with('\\') {
                // Absolute virtual target inside jail maps onto canonical jail prefix.
                let mut host_target = jail.clone();
                for c in target_comps {
                    host_target.push(c);
                }
                host_target
            } else {
                // Unix treats backslashes as filename bytes, while the
                // virtual path parser counts them as directory separators.
                #[cfg(unix)]
                if raw_target.contains('\\') {
                    return Err(SftpErr::permission_denied("ambiguous symlink target"));
                }
                PathBuf::from(&raw_target)
            }
        } else {
            PathBuf::from(&raw_target)
        };

        #[cfg(target_os = "linux")]
        if let Some(root) = &self.server.jail {
            root.validate_target(&link_real, &target_to_create)?;
            root.symlink(&target_to_create, &link_real)
                .map_err(SftpErr::from_io)?;
            return Ok(status_reply(id, SSH_FX_OK, "ok"));
        }
        #[cfg(unix)]
        {
            tokio::fs::symlink(&target_to_create, &link_real)
                .await
                .map_err(SftpErr::from_io)?;
            Ok(status_reply(id, SSH_FX_OK, "ok"))
        }

        #[cfg(windows)]
        {
            let res = if target_to_create.is_dir() {
                tokio::fs::symlink_dir(&target_to_create, &link_real).await
            } else {
                tokio::fs::symlink_file(&target_to_create, &link_real).await
            };
            res.map_err(SftpErr::from_io)?;
            Ok(status_reply(id, SSH_FX_OK, "ok"))
        }
    }
}
