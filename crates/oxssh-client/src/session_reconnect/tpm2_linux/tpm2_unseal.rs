use super::*;

pub(super) fn command_in_path(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let candidate = dir.join(bin);
        candidate.is_file()
            && fs::metadata(&candidate)
                .map(|m| (m.permissions().mode() & 0o111) != 0)
                .unwrap_or(false)
    })
}

/// Verify `shm_root` exists, is a directory, and is mounted on an in-RAM filesystem
/// (`tmpfs` or `ramfs`) according to `/proc/mounts` so transient TPM2 context files
/// NEVER touch persistent disk.
pub(in super::super) fn is_ram_backed_shm_dir(shm_root: &Path) -> bool {
    if !shm_root.is_dir() {
        return false;
    }
    let Ok(canon) = fs::canonicalize(shm_root) else {
        return false;
    };
    let Ok(mounts) = fs::read_to_string("/proc/mounts") else {
        return false;
    };

    // Pick the longest matching mount point covering `canon` and ensure its fstype is tmpfs/ramfs.
    let mut best_match: Option<(usize, &str)> = None;
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let Some(_dev) = parts.next() else {
            continue;
        };
        let Some(mnt) = parts.next() else {
            continue;
        };
        let Some(fstype) = parts.next() else {
            continue;
        };
        let mnt_path = Path::new(mnt);
        if canon.starts_with(mnt_path) {
            let len = mnt.len();
            if best_match.is_none_or(|(best_len, _)| len >= best_len) {
                best_match = Some((len, fstype));
            }
        }
    }
    matches!(best_match, Some((_, "tmpfs" | "ramfs")))
}

impl ShmTempDirGuard {
    pub(super) fn create(shm_root: &Path) -> Result<Self> {
        let mut rnd = [0u8; 8];
        fill_random(&mut rnd)?;
        let dir = shm_root.join(format!(
            "oxssh-tpm2-{}-{}",
            std::process::id(),
            hex::encode(rnd)
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(OxError::Io)?;
        Ok(Self { dir })
    }

    pub(super) fn path(&self) -> &Path {
        &self.dir
    }

    pub(super) fn write_private_file(&self, name: &str, bytes: &[u8]) -> Result<PathBuf> {
        let p = self.dir.join(name);
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&p)?;
        f.write_all(bytes)?;
        f.flush()?;
        Ok(p)
    }
}

impl Drop for ShmTempDirGuard {
    fn drop(&mut self) {
        if let Ok(entries) = fs::read_dir(&self.dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_file() {
                    if let Ok(meta) = fs::metadata(&p) {
                        let len = (meta.len() as usize).min(64 * 1024);
                        if len > 0
                            && let Ok(mut f) = OpenOptions::new().write(true).open(&p)
                        {
                            let _ = f.write_all(&vec![0u8; len]);
                        }
                    }
                    let _ = fs::remove_file(&p);
                }
            }
        }
        let _ = fs::remove_dir(&self.dir);
    }
}

pub(super) fn tpm2_cmd(bin: &str, device_path: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env(
        "TPM2TOOLS_TCTI",
        format!("device:{}", device_path.display()),
    );
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

pub(super) fn run_tpm2_unseal(
    device_path: &Path,
    shm_root: &Path,
    pub_blob: &[u8],
    priv_blob: &[u8],
) -> Result<Zeroizing<[u8; 32]>> {
    let scratch = ShmTempDirGuard::create(shm_root)?;
    let primary_ctx = scratch.path().join("primary.ctx");
    let sealed_pub = scratch.write_private_file("sealed.pub", pub_blob)?;
    let sealed_priv = scratch.write_private_file("sealed.priv", priv_blob)?;
    let sealed_ctx = scratch.path().join("sealed.ctx");

    // Owner hierarchy (`-C o`, Storage Primary Seed) persists across S3/S4 laptop sleep/wake
    // while the sealed blobs exist ONLY in this process's RAM and vanish on exit.
    let primary_out = tpm2_cmd("tpm2_createprimary", device_path)
        .args(["-Q", "-C", "o", "-g", "sha256", "-G", "ecc", "-c"])
        .arg(&primary_ctx)
        .output()
        .map_err(|e| OxError::Crypto(format!("tpm2_createprimary exec failed: {e}")))?;
    if !primary_out.status.success() {
        return Err(OxError::Crypto("tpm2_createprimary failed".into()));
    }

    let load_out = tpm2_cmd("tpm2_load", device_path)
        .args(["-Q", "-C"])
        .arg(&primary_ctx)
        .arg("-u")
        .arg(&sealed_pub)
        .arg("-r")
        .arg(&sealed_priv)
        .arg("-c")
        .arg(&sealed_ctx)
        .output()
        .map_err(|e| OxError::Crypto(format!("tpm2_load exec failed: {e}")))?;
    if !load_out.status.success() {
        return Err(OxError::Crypto("tpm2_load failed".into()));
    }

    let unseal_out = tpm2_cmd("tpm2_unseal", device_path)
        .args(["-Q", "-c"])
        .arg(&sealed_ctx)
        .output()
        .map_err(|e| OxError::Crypto(format!("tpm2_unseal exec failed: {e}")))?;
    if !unseal_out.status.success() {
        return Err(OxError::Crypto("tpm2_unseal failed".into()));
    }

    let stdout = Zeroizing::new(unseal_out.stdout);
    if stdout.len() != 32 {
        return Err(OxError::Crypto(format!(
            "tpm2_unseal returned unexpected key length {}",
            stdout.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&stdout);
    Ok(key)
}
