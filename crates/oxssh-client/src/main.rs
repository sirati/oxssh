//! `oxssh` — drop-in OpenSSH-compatible client binary (works identically when
//! invoked or symlinked as `ssh`).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use oxssh_client::{BG_READY_PATH_ENV, CliArgs, ClientRunner, EXIT_CODE_ERROR};
use oxssh_config::LogLevel;
use rand::RngCore;
use tracing_subscriber::EnvFilter;

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match CliArgs::parse_from(raw_args.iter().cloned()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("oxssh: {e}");
            std::process::exit(EXIT_CODE_ERROR);
        }
    };

    // Safe, zero-unsafe `-f` backgrounding supervisor:
    // Re-execs self with stdin/stderr inherited for interactive authentication, waits
    // for the child to write `OK\n` to a private readiness file once auth + forwards
    // succeed, and then returns exit code 0 to the shell while the detached child keeps running.
    if should_supervise_background(&parsed) {
        let code = run_background_supervisor(&raw_args);
        std::process::exit(code);
    }

    init_tracing(&parsed);

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("oxssh: failed to initialize async runtime: {e}");
            std::process::exit(EXIT_CODE_ERROR);
        }
    };

    let exit_code = rt.block_on(async move {
        match ClientRunner::run(parsed).await {
            Ok(code) => code,
            Err(e) => {
                eprintln!("oxssh: {e}");
                EXIT_CODE_ERROR
            }
        }
    });

    std::process::exit(exit_code);
}

fn should_supervise_background(args: &CliArgs) -> bool {
    if !args.fork_after_auth
        || args.print_version
        || args.print_help
        || args.print_config
        || args.doctor
        || args.control_command.is_some()
        || args.query_option.is_some()
        || args.shell_init.is_some()
    {
        return false;
    }
    std::env::var_os(BG_READY_PATH_ENV).is_none()
}

fn run_background_supervisor(raw_args: &[String]) -> i32 {
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("oxssh: failed to locate current executable for -f backgrounding");
        return EXIT_CODE_ERROR;
    };

    let mut rand_bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut rand_bytes);
    let ready_dir = oxssh_core::paths::runtime_dir();
    let _ = oxssh_platform::privsep::create_private_dir(&ready_dir);
    let ready_path: PathBuf = ready_dir.join(format!(
        "bg-ready-{}-{}.tmp",
        std::process::id(),
        hex::encode(rand_bytes)
    ));

    let mut child = match Command::new(&exe)
        .args(raw_args)
        .env(BG_READY_PATH_ENV, &ready_path)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("oxssh: failed to spawn background worker: {e}");
            return EXIT_CODE_ERROR;
        }
    };

    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Ok(content) = std::fs::read_to_string(&ready_path)
            && content.starts_with("OK")
        {
            let _ = std::fs::remove_file(&ready_path);
            return 0;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let _ = std::fs::remove_file(&ready_path);
                return status.code().unwrap_or(EXIT_CODE_ERROR);
            }
            Ok(None) => {}
            Err(_) => {
                let _ = std::fs::remove_file(&ready_path);
                return EXIT_CODE_ERROR;
            }
        }
        if Instant::now() >= deadline {
            let _ = std::fs::remove_file(&ready_path);
            eprintln!("oxssh: timed out waiting for background authentication");
            return EXIT_CODE_ERROR;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn init_tracing(args: &CliArgs) {
    let default_level = match args.cli_log_level() {
        Some(LogLevel::Quiet) => "error",
        Some(LogLevel::Debug1) => "info,oxssh_client=debug,oxssh_transport=debug",
        Some(LogLevel::Debug2) => "debug",
        Some(LogLevel::Debug3) => "trace",
        _ => "warn",
    };

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(default_level));

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(args.verbosity >= 2)
        .try_init();
}
