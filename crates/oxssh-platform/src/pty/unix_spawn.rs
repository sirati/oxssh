use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use oxssh_core::{OxError, Result};

use crate::privsep::{self, UserIdentity};

use super::PtyCommand;

/// Compute OpenSSH-compatible `(gid, mode)` for a Unix PTY slave device:
/// when the `"tty"` group exists, use `(tty_gid, 0o620)` so OS `wall` and
/// `shutdown` broadcasts can write directly to active PTYs; otherwise fall
/// back to `(user_gid, 0o600)`.
pub(super) fn pty_slave_gid_and_mode(user_gid: u32, tty_gid: Option<u32>) -> (u32, u32) {
    match tty_gid {
        Some(gid) => (gid, 0o620),
        None => (user_gid, 0o600),
    }
}

pub(super) fn configure_pty_slave_permissions(
    slave_path: &Path,
    owner_uid: u32,
    fallback_gid: u32,
) -> Result<()> {
    let (target_gid, target_mode) =
        pty_slave_gid_and_mode(fallback_gid, privsep::lookup_group_gid("tty"));
    privsep::chown_path(slave_path, owner_uid, target_gid)?;
    privsep::set_mode(slave_path, target_mode)?;
    Ok(())
}

fn configure_environment(
    cmd: &mut Command,
    identity: &UserIdentity,
    default_shell: &Path,
    env_vars: &[(String, String)],
) {
    if identity.uid != privsep::current_euid() || identity.uid != privsep::current_uid() {
        cmd.env_clear().env("PATH", "/usr/bin:/bin");
    }
    cmd.env("USER", &identity.username);
    cmd.env("LOGNAME", &identity.username);
    cmd.env("HOME", &identity.home_dir);
    cmd.env("SHELL", default_shell);
    for (k, v) in env_vars {
        cmd.env(k, v);
    }
}

#[test]
fn cross_uid_environment_starts_clean_and_applies_explicit_values() {
    let mut identity = UserIdentity::current().unwrap();
    identity.uid = privsep::current_euid().wrapping_add(1);
    let mut cmd = Command::new("/bin/sh");
    cmd.env("DAEMON_SECRET", "private");
    configure_environment(
        &mut cmd,
        &identity,
        Path::new("/bin/sh"),
        &[("SESSION_VAR".into(), "explicit".into())],
    );
    let output = cmd
        .args(["-c", r#"printf '%s' "$DAEMON_SECRET|$PATH|$SESSION_VAR""#])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"|/usr/bin:/bin|explicit");
}

#[allow(unsafe_code)]
pub(super) fn spawn_with_user_drop(
    command: &PtyCommand,
    env_vars: &[(String, String)],
    cwd: Option<&Path>,
    slave_path: &Path,
    identity: &UserIdentity,
) -> Result<Child> {
    // When running as root, assign ownership of the PTY slave to the target
    // user and group `tty` with mode `0620` (matching OpenSSH `pty_setowner`)
    // so OS `wall`/`shutdown` broadcasts can write directly to active PTYs.
    if privsep::current_euid() == 0 {
        configure_pty_slave_permissions(slave_path, identity.uid, identity.gid)?;
    }

    let slave_file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(slave_path)?;
    let stdin_file = slave_file.try_clone()?;
    let stdout_file = slave_file.try_clone()?;
    let stderr_file = slave_file;

    let default_shell = if identity.shell.exists() {
        identity.shell.as_path()
    } else {
        Path::new("/bin/sh")
    };

    let mut cmd = match command {
        PtyCommand::Shell(opt_shell) => {
            let shell = opt_shell.as_deref().unwrap_or(default_shell);
            let mut c = Command::new(shell);
            let basename = shell.file_name().and_then(|s| s.to_str()).unwrap_or("sh");
            c.arg0(format!("-{basename}"));
            c
        }
        PtyCommand::Command(cmdline) => {
            let mut c = Command::new(default_shell);
            c.args(["-c", cmdline.as_str()]);
            c
        }
        PtyCommand::Exec { program, args } => {
            let mut c = Command::new(program);
            c.args(args);
            c
        }
    };

    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    } else if identity.home_dir.is_dir() {
        cmd.current_dir(&identity.home_dir);
    }

    configure_environment(&mut cmd, identity, default_shell, env_vars);

    cmd.stdin(Stdio::from(stdin_file))
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file));

    let target_uid = identity.uid;
    let target_gid = identity.gid;
    let groups = identity.drop_groups();

    // SAFETY: Closure executes in the forked child before `exec` and uses
    // exclusively async-signal-safe syscalls with zero heap allocations.
    unsafe {
        cmd.pre_exec(move || {
            for signo in [
                libc::SIGCHLD,
                libc::SIGHUP,
                libc::SIGINT,
                libc::SIGQUIT,
                libc::SIGTERM,
                libc::SIGALRM,
                libc::SIGPIPE,
            ] {
                libc::signal(signo, libc::SIG_DFL);
            }

            let empty_set: libc::sigset_t = std::mem::zeroed();
            libc::sigprocmask(libc::SIG_SETMASK, &empty_set, std::ptr::null_mut());

            if libc::setsid() == -1 {
                return Err(io::Error::last_os_error());
            }

            #[allow(clippy::cast_lossless)]
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(io::Error::last_os_error());
            }

            privsep::close_extra_fds_pre_exec(&[0, 1, 2]);
            privsep::drop_privileges_pre_exec(target_uid, target_gid, &groups)?;
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(OxError::Io)?;
    Ok(child)
}
