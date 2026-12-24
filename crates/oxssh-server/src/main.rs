//! `oxsshd` server daemon binary entry point.
//!
//! Supports:
//! - Standard foreground (`-D`) and background daemon operation
//! - Config validation (`-t`) and effective config dumping (`-T -C user=...,addr=...`)
//! - Two-process Unix privilege separation (`--privsep-net-child`)
//! - Detached per-session holder subprocesses surviving daemon restarts (`--session-holder`)
//! - Unprivileged single-user mode (`--single-user`) and embedded/test mode (`--no-privsep`)
//! - Live `SIGHUP` config reload (zero locks via `watch::Sender<Arc<ServerConfig>>`)
//! - Graceful `SIGTERM`/`SIGINT` shutdown broadcasting `GracefulRestartNotice { retry_after_ms: 500 }`

#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::sync::Arc;

use clap::{CommandFactory, FromArgMatches};
use oxssh_core::Result;
#[cfg(not(unix))]
use oxssh_server::run_privsep_net_child;
use oxssh_server::{
    InProcessPrivsepConfig, OxsshdCli, PrivsepAuthHandle, PrivsepParentServer, RunningServer,
    RunningServerOptions, ServerAuthOverrides, close_child_extra_fds, generate_server_completions,
    load_and_apply_config, load_host_keys, resolve_data_dir, resolve_sessions_dir,
    run_dump_effective_mode, run_session_holder_subprocess, run_test_mode,
};
use tokio::process::Command;
use tokio::sync::watch;
#[cfg(unix)]
use tracing::warn;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

fn main() -> ExitCode {
    match std::env::args_os()
        .nth(1)
        .as_deref()
        .and_then(|s| s.to_str())
    {
        Some("--pam-worker") => {
            close_child_extra_fds();
            return match oxssh_server::pam::run_worker() {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            };
        }
        Some("--pam-exec") => {
            return ExitCode::from(oxssh_server::pam_exec::run_worker().unwrap_or(126) as u8);
        }
        _ => {}
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--sftp-worker")) {
        close_child_extra_fds();
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return ExitCode::FAILURE;
        };
        let result = rt.block_on(oxssh_server::sftp_worker::run());
        // A pending blocking stdin read must not hold up process exit on protocol errors.
        rt.shutdown_background();
        return if result.is_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    // sshd permits separate -C arguments. Keep the public parser's existing
    // Option<String> interface by passing one joined specification downstream.
    let mut matches = OxsshdCli::command()
        .mut_arg("connection_spec", |arg| arg.action(clap::ArgAction::Append))
        .get_matches();
    let specs = matches
        .get_many::<String>("connection_spec")
        .map(|values| values.cloned().collect::<Vec<_>>().join(","));
    let mut cli = OxsshdCli::from_arg_matches_mut(&mut matches).unwrap_or_else(|e| e.exit());
    cli.connection_spec = specs;

    if let Some(shell) = cli.completions {
        print!("{}", generate_server_completions(shell));
        return ExitCode::SUCCESS;
    }

    // Standalone subprocess roles MUST close inherited extra FDs BEFORE initializing the
    // Tokio runtime (closing FDs after Tokio creates its epoll/kqueue reactor aborts).
    if cli.session_holder {
        let _ = oxssh_platform::detach_daemon_session();
        close_child_extra_fds();
    } else if cli.privsep_net_child {
        close_child_extra_fds();
    }

    // Modes that produce structured output or framed IPC on stdout must log strictly to stderr.
    if let Err(error) = init_tracing(&cli) {
        eprintln!("oxsshd: failed to initialize diagnostics: {error}");
        return ExitCode::FAILURE;
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            fatal(format_args!("failed to initialize async runtime: {err}"));
            return ExitCode::FAILURE;
        }
    };

    match rt.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            fatal(format_args!("{err}"));
            ExitCode::FAILURE
        }
    }
}

mod run;
use run::*;
mod two_process_privsep_parent;
use two_process_privsep_parent::*;
