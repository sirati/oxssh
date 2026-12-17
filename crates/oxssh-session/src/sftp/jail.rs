//! Linux jail operations. Resolved names are display/lookup hints only.
//! Every lookup starts again at the retained root and the kernel rejects
//! symlinks in the walk. Namespace mutations take a pinned parent and one
//! component. Only the server's own /proc/self/fd links are used to reopen
//! an inode after checking its type.
use super::SftpErr;
use rustix::fs::{self, AtFlags, Mode, OFlags, RenameFlags, ResolveFlags};
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

#[derive(Debug)]
pub(super) struct Jail {
    root: File,
    name: PathBuf,
}

fn io_err(e: rustix::io::Errno) -> io::Error {
    match e {
        rustix::io::Errno::LOOP | rustix::io::Errno::XDEV => {
            io::Error::from(io::ErrorKind::PermissionDenied)
        }
        _ => e.into(),
    }
}

pub(super) fn fd_path(file: &File) -> PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}

impl Jail {
    pub fn new(configured: &Path, name: &Path) -> io::Result<Self> {
        let root = fs::openat2(
            fs::CWD,
            configured,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS,
        )?;
        let root = File::from(root);
        if super::file_id(&root.metadata()?) != super::file_id(&std::fs::symlink_metadata(name)?) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            root,
            name: name.into(),
        })
    }

    pub fn identity(&self) -> io::Result<(u64, u64)> {
        Ok(super::file_id(&self.root.metadata()?))
    }

    fn lookup(&self, path: &Path, flags: OFlags, mode: Mode) -> io::Result<File> {
        let rel = path
            .strip_prefix(&self.name)
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        let rel = if rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            rel
        };
        fs::openat2(
            &self.root,
            rel,
            flags | OFlags::CLOEXEC,
            mode,
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        )
        .map(File::from)
        .map_err(io_err)
    }

    pub fn pin(&self, path: &Path, follow: bool) -> io::Result<File> {
        let flags = if follow {
            OFlags::PATH
        } else {
            OFlags::PATH | OFlags::NOFOLLOW
        };
        self.lookup(path, flags, Mode::empty())
    }

    fn parent<'a>(&self, path: &'a Path) -> io::Result<(File, &'a OsStr)> {
        let name = path.file_name().ok_or(io::ErrorKind::PermissionDenied)?;
        let parent = path.parent().ok_or(io::ErrorKind::PermissionDenied)?;
        Ok((
            self.lookup(parent, OFlags::PATH | OFlags::DIRECTORY, Mode::empty())?,
            name,
        ))
    }

    fn link(file: &File) -> io::Result<PathBuf> {
        Ok(OsString::from_vec(fs::readlinkat(file, "", Vec::new())?.into_bytes()).into())
    }

    pub fn read_link(&self, path: &Path) -> io::Result<PathBuf> {
        Self::link(&self.pin(path, false)?)
    }

    // Expand links explicitly to support absolute in-jail targets as well
    // as dangling links. Never submit the target to ambient path resolution.
    pub fn resolve(&self, components: &[String], follow: bool) -> Result<PathBuf, SftpErr> {
        self.walk(components.iter().map(OsString::from).collect(), follow)
    }

    // Validate the actual stored spelling. Removing ".." before expanding
    // earlier symlinks can hide a traversal above the root.
    pub fn validate_target(&self, link: &Path, target: &Path) -> Result<(), SftpErr> {
        let parent = link
            .parent()
            .ok_or_else(|| SftpErr::permission_denied("invalid link"))?;
        let path = parent.join(target);
        let relative = path
            .strip_prefix(&self.name)
            .map_err(|_| SftpErr::permission_denied("symlink escapes root jail"))?;
        self.walk(relative.iter().map(OsString::from).collect(), true)?;
        Ok(())
    }

    fn walk(&self, mut pending: VecDeque<OsString>, follow: bool) -> Result<PathBuf, SftpErr> {
        let mut path = self.name.clone();
        let mut hops = 0;
        while let Some(part) = pending.pop_front() {
            if part == ".." {
                if path == self.name {
                    return Err(SftpErr::permission_denied("symlink escapes root jail"));
                }
                path.pop();
                continue;
            }
            path.push(part);
            if pending.is_empty() && !follow {
                break;
            }
            let file = match self.pin(&path, false) {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(SftpErr::from_io(e)),
            };
            if !file.metadata().map_err(SftpErr::from_io)?.is_symlink() {
                continue;
            }
            hops += 1;
            if hops > 40 {
                return Err(SftpErr::permission_denied("too many symlinks"));
            }
            let target = Self::link(&file).map_err(SftpErr::from_io)?;
            path.pop();
            let relative = if target.is_absolute() {
                path.clone_from(&self.name);
                target
                    .strip_prefix(&self.name)
                    .map_err(|_| SftpErr::permission_denied("symlink escapes root jail"))?
            } else {
                &target
            };
            for c in relative.components().rev() {
                match c {
                    Component::Normal(s) => pending.push_front(s.into()),
                    Component::ParentDir => pending.push_front("..".into()),
                    Component::CurDir => (),
                    _ => return Err(SftpErr::permission_denied("invalid link target")),
                }
            }
        }
        Ok(path)
    }

    pub fn open(
        &self,
        path: &Path,
        read: bool,
        write: bool,
        create_mode: Option<u32>,
        exclusive: bool,
        exact_mode: bool,
    ) -> Result<File, SftpErr> {
        let access = match (read, write) {
            (true, true) => OFlags::RDWR,
            (false, true) => OFlags::WRONLY,
            _ => OFlags::RDONLY,
        };
        if let Some(mode) = create_mode {
            match self.lookup(
                path,
                access | OFlags::CREATE | OFlags::EXCL,
                Mode::from_bits_truncate(mode),
            ) {
                Ok(file) => {
                    if exact_mode {
                        file.set_permissions(std::fs::Permissions::from_mode(mode))
                            .map_err(SftpErr::from_io)?;
                    }
                    return Ok(file);
                }
                Err(e) if !exclusive && e.kind() == io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(SftpErr::from_io(e)),
            }
        }
        let pin = self.pin(path, true).map_err(SftpErr::from_io)?;
        if !pin.metadata().map_err(SftpErr::from_io)?.is_file() {
            return Err(SftpErr::unsupported("jailed OPEN requires a regular file"));
        }
        File::options()
            .read(read)
            .write(write)
            .open(fd_path(&pin))
            .map_err(SftpErr::from_io)
    }

    pub fn read_dir(&self, path: &Path) -> io::Result<fs::Dir> {
        let file = self.lookup(path, OFlags::DIRECTORY | OFlags::RDONLY, Mode::empty())?;
        Ok(fs::Dir::new(file)?)
    }

    pub fn mkdir(&self, path: &Path, mode: u32) -> io::Result<()> {
        let (dir, name) = self.parent(path)?;
        Ok(fs::mkdirat(dir, name, Mode::from_bits_truncate(mode))?)
    }

    pub fn remove(&self, path: &Path, directory: bool) -> io::Result<()> {
        let (dir, name) = self.parent(path)?;
        Ok(fs::unlinkat(
            dir,
            name,
            if directory {
                AtFlags::REMOVEDIR
            } else {
                AtFlags::empty()
            },
        )?)
    }

    pub fn rename(&self, src: &Path, dst: &Path, overwrite: bool) -> io::Result<()> {
        let (old, name) = self.parent(src)?;
        let (new, target) = self.parent(dst)?;
        Ok(fs::renameat_with(
            old,
            name,
            new,
            target,
            if overwrite {
                RenameFlags::empty()
            } else {
                RenameFlags::NOREPLACE
            },
        )?)
    }

    pub fn symlink(&self, target: &Path, path: &Path) -> io::Result<()> {
        let (dir, name) = self.parent(path)?;
        Ok(fs::symlinkat(target, dir, name)?)
    }
}

// Keep ownership of the pin in the blocking task even if its caller is cancelled.
pub(super) fn set_attrs(pin: File, attrs: super::FileAttrs) -> Result<(), SftpErr> {
    use std::os::unix::fs::MetadataExt;
    let path = fd_path(&pin);
    if let Some(size) = attrs.size {
        File::options()
            .write(true)
            .open(&path)
            .and_then(|f| f.set_len(size))
            .map_err(SftpErr::from_io)?;
    }
    if let Some(mode) = attrs.permissions {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode & 0o7777))
            .map_err(SftpErr::from_io)?;
    }
    if let Some((atime, mtime)) = attrs.atime_mtime {
        let times = fs::Timestamps {
            last_access: fs::Timespec {
                tv_sec: atime.into(),
                tv_nsec: 0,
            },
            last_modification: fs::Timespec {
                tv_sec: mtime.into(),
                tv_nsec: 0,
            },
        };
        fs::utimensat(fs::CWD, &path, &times, AtFlags::empty())
            .map_err(|e| SftpErr::from_io(e.into()))?;
    }
    if let Some((uid, gid)) = attrs.uid_gid {
        let meta = pin.metadata().map_err(SftpErr::from_io)?;
        if uid != meta.uid() || gid != meta.gid() {
            return Err(SftpErr::unsupported(
                "changing file uid/gid is not supported by internal SFTP",
            ));
        }
    }
    Ok(())
}
