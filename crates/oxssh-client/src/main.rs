//! `oxssh` — drop-in OpenSSH-compatible client binary (works identically when
//! invoked or symlinked as `ssh`).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use oxssh_client::{
    BG_READY_PATH_ENV, CliArgs, ClientRunner, EXIT_CODE_ERROR, diag, generate_client_completions,
};
use rand::RngCore;

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.first().is_some_and(|s| s == "--forwards") {
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .and_then(|rt| rt.block_on(oxssh_platform::inventory::query(&raw_args[1..])));
        if let Err(e) = result {
            eprintln!("oxssh: {e}");
            std::process::exit(EXIT_CODE_ERROR);
        }
        return;
    }
    let parsed = match CliArgs::parse_from(raw_args.iter().cloned()) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("oxssh: {e}");
            std::process::exit(EXIT_CODE_ERROR);
        }
    };

    // Fast-path shell completion emission before initializing tracing or Tokio runtime.
    if let Some(shell) = parsed.completions {
        print!("{}", generate_client_completions(shell));
        std::process::exit(0);
    }

    // Safe, zero-unsafe `-f` backgrounding supervisor:
    // Re-execs self with stdin/stderr inherited for interactive authentication, waits
    // for the child to write `OK\n` to a private readiness file once auth + forwards
    // succeed, and then returns exit code 0 to the shell while the detached child keeps running.
    if should_supervise_background(&parsed) {
        let code = run_background_supervisor(&raw_args);
        std::process::exit(code);
    }

    if let Err(e) = diag::init_for_cli(&parsed) {
        eprintln!("oxssh: {e}");
        std::process::exit(EXIT_CODE_ERROR);
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            diag::emit_error(&format!("oxssh: failed to initialize async runtime: {e}"));
            std::process::exit(EXIT_CODE_ERROR);
        }
    };

    let exit_code = rt.block_on(async move {
        let _inventory = oxssh_platform::inventory::install();
        match ClientRunner::run(parsed).await {
            Ok(code) => code,
            Err(e) => {
                diag::emit_error(&format!("oxssh: {e}"));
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
        || args.completions.is_some()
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
    if let Err(e) = oxssh_platform::privsep::create_private_dir(&ready_dir) {
        eprintln!("oxssh: cannot prepare private background directory: {e}");
        return EXIT_CODE_ERROR;
    }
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
