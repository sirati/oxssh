use super::*;
use std::io::{Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::process::Command;

use oxssh_platform::pty::session_helper;
use zeroize::Zeroizing;

const PATH: &str = "/run/current-system/sw/bin:/usr/bin:/bin";

pub(super) fn worker() -> Result<(Command, tokio::net::UnixStream)> {
    let (parent, child) = std::os::unix::net::UnixStream::pair()?;
    parent.set_nonblocking(true)?;
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("--pam-exec")
        .env_clear()
        .env("PATH", PATH)
        .current_dir("/");
    session_helper::configure_control(&mut cmd, child)?;
    Ok((cmd, tokio::net::UnixStream::from_std(parent)?))
}

fn read_plan(socket: &mut impl Read) -> Result<Launch> {
    let mut len = [0; 4];
    socket.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > oxssh_core::MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: len,
            max: oxssh_core::MAX_FRAME_BYTES,
        });
    }
    let mut buf = Zeroizing::new(vec![0; len]);
    socket.read_exact(&mut buf)?;
    serde_json::from_slice(&buf).map_err(|_| OxError::Protocol("invalid login launch frame".into()))
}

fn validate_identity(account: &UserAccountSummary) -> Result<UserIdentity> {
    let id = UserIdentity::lookup(&account.username)?;
    let current = oxssh_platform::current_euid();
    if id != account.to_user_identity() || (current != 0 && current != id.uid) {
        return Err(OxError::PermissionDenied("PAM account changed".into()));
    }
    Ok(id)
}

fn pam_variable(name: &str) -> bool {
    matches!(
        name,
        "LANG"
            | "LANGUAGE"
            | "TZ"
            | "KRB5CCNAME"
            | "XDG_SESSION_ID"
            | "XDG_RUNTIME_DIR"
            | "XDG_SESSION_TYPE"
            | "XDG_SESSION_CLASS"
            | "XDG_SEAT"
            | "XDG_VTNR"
            | "DBUS_SESSION_BUS_ADDRESS"
    ) || (name.starts_with("LC_") && name.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'))
}

fn build_command(plan: Launch, id: &UserIdentity, env: &[(String, String)]) -> Result<Command> {
    let mut cmd = match plan.command {
        SpawnCommandSpec::Command(line) => {
            let mut cmd = Command::new(&id.shell);
            cmd.args(["-c", &line]);
            cmd
        }
        SpawnCommandSpec::Exec { program, args } => {
            let mut cmd = Command::new(program);
            cmd.args(args);
            cmd
        }
        SpawnCommandSpec::Shell(path) => {
            let shell = path.unwrap_or_else(|| id.shell.clone());
            let mut cmd = Command::new(&shell);
            let name = shell.file_name().and_then(|v| v.to_str()).unwrap_or("sh");
            cmd.arg0(format!("-{name}"));
            cmd
        }
    };
    cmd.env_clear()
        .env("PATH", PATH)
        .env("SHELL", &id.shell)
        .env("USER", &id.username)
        .env("LOGNAME", &id.username)
        .env("HOME", &id.home_dir);
    for (key, value) in env {
        if pam_variable(key) {
            cmd.env(key, value);
        }
    }
    cmd.envs(plan.env);
    if let Some(tty) = plan.tty {
        cmd.env("SSH_TTY", tty);
    }
    session_helper::configure_login_child(&mut cmd, id, plan.cwd.as_deref())?;
    Ok(cmd)
}

pub(super) fn run() -> Result<i32> {
    let mut socket = session_helper::worker_control()?;
    socket.set_read_timeout(Some(Duration::from_secs(8)))?;
    socket.set_write_timeout(Some(Duration::from_secs(8)))?;
    let plan = read_plan(&mut socket)?;
    let id = validate_identity(&plan.login.account)?;
    session_helper::initialize_groups(&id)?;
    let session = crate::pam::open_local(&id.username, plan.login.peer, plan.tty.as_deref())?;
    validate_identity(&plan.login.account)?;
    let root_sftp = plan.root_sftp;
    let mut cmd = build_command(plan, &id, session.environment())?;
    session_helper::catch_group_signals()?;
    socket.write_all(&[1])?;
    let mut go = [0];
    socket.read_exact(&mut go)?;
    if go != [1] {
        return Err(OxError::PermissionDenied("login canceled".into()));
    }
    drop(socket);
    if root_sftp {
        if id.uid != 0 || id.username != "root" {
            return Err(OxError::PermissionDenied(
                "invalid privileged SFTP identity".into(),
            ));
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let result = rt.block_on(crate::sftp_worker::run_authorized_root(id.gid));
        rt.shutdown_background();
        result?;
        return Ok(0);
    }
    let status = cmd.status()?;
    // Session limits and namespaces belong to this subprocess and are
    // inherited by its child. Close the same PAM transaction after wait.
    drop(session);
    Ok(status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_selected_pam_variables_cross_the_boundary() {
        for allowed in ["LC_TIME", "LANG", "XDG_RUNTIME_DIR", "KRB5CCNAME"] {
            assert!(pam_variable(allowed));
        }
        for forbidden in [
            "LD_PRELOAD",
            "HOME",
            "PATH",
            "USER",
            "SHELL",
            "SSH_AUTH_SOCK",
            "LC_BAD=1",
            "BASH_ENV",
        ] {
            assert!(!pam_variable(forbidden));
        }
    }

    #[test]
    fn launch_frame_and_account_cannot_be_substituted() {
        let malformed = u32::MAX.to_be_bytes();
        assert!(read_plan(&mut malformed.as_slice()).is_err());

        let me = UserIdentity::current().unwrap();
        let mut account = crate::auth::resolve_user_account(&me.username, true, false).unwrap();
        validate_identity(&account).unwrap();
        account.uid = account.uid.wrapping_add(1);
        assert!(validate_identity(&account).is_err());
    }
}
