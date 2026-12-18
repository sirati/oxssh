use super::*;

pub(super) fn spawn_session_process(cmd: SessionCommand) -> Result<SessionProcess> {
    match cmd {
        SessionCommand::Pty {
            command,
            size,
            mut env,
            cwd,
            user_drop,
        } => {
            #[cfg(target_os = "linux")]
            {
                let target_uid = user_drop
                    .as_ref()
                    .map(|u| u.uid)
                    .unwrap_or_else(oxssh_platform::current_euid);
                apply_linux_user_runtime_env(&mut env, target_uid);
            }
            let pty = spawn_pty(command, &env, cwd.as_deref(), size, user_drop)?;
            Ok(SessionProcess::Pty(pty))
        }
        SessionCommand::Piped {
            program,
            args,
            mut env,
            cwd,
            user_drop,
        } => {
            #[cfg(target_os = "linux")]
            {
                let target_uid = user_drop
                    .as_ref()
                    .map(|u| u.uid)
                    .unwrap_or_else(oxssh_platform::current_euid);
                apply_linux_user_runtime_env_with_base(
                    &mut env,
                    target_uid,
                    Path::new("/run/user"),
                    false,
                    false,
                );
            }
            let mut c = Command::new(program);
            c.args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            #[cfg(unix)]
            c.env_clear()
                .env("PATH", "/run/current-system/sw/bin:/usr/bin:/bin");
            if let Some(dir) = cwd {
                c.current_dir(dir);
            }
            for (k, v) in env {
                c.env(k, v);
            }
            if let Some(ref id) = user_drop {
                oxssh_platform::configure_command_user_drop(c.as_std_mut(), id);
            }
            Ok(SessionProcess::Piped(c.spawn()?))
        }
        SessionCommand::PipedShell {
            command,
            mut env,
            cwd,
            user_drop,
        } => {
            #[cfg(target_os = "linux")]
            {
                let target_uid = user_drop
                    .as_ref()
                    .map(|u| u.uid)
                    .unwrap_or_else(oxssh_platform::current_euid);
                apply_linux_user_runtime_env_with_base(
                    &mut env,
                    target_uid,
                    Path::new("/run/user"),
                    false,
                    false,
                );
            }
            #[cfg(unix)]
            let mut c = {
                let mut cmd = Command::new("/bin/sh");
                cmd.args(["-c", &command]);
                cmd
            };
            #[cfg(windows)]
            let mut c = {
                let shell = std::env::var_os("ComSpec")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("cmd.exe"));
                let mut cmd = Command::new(shell);
                cmd.args(["/C", &command]);
                cmd
            };
            c.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            #[cfg(unix)]
            c.env_clear()
                .env("PATH", "/run/current-system/sw/bin:/usr/bin:/bin");
            if let Some(dir) = cwd {
                c.current_dir(dir);
            }
            for (k, v) in env {
                c.env(k, v);
            }
            if let Some(ref id) = user_drop {
                oxssh_platform::configure_command_user_drop(c.as_std_mut(), id);
            }
            Ok(SessionProcess::Piped(c.spawn()?))
        }
    }
}
