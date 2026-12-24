//! Regression tests for Audit 10 Findings #2 and #4:
//! - `RestoreSession` must not load `saved_attach` or downgrade scope for `-s` subsystems
//!   (`sftp`/`scp`), `-W` stdio forwards, or CLI remote commands without explicit `--attach`,
//!   while preserving explicit `--attach <name> [cmd]` and `RestoreSession` + config `RemoteCommand`.
//! - `connect_with_config` treats `OxError::ReplayRejected` as fatal without retrying.

use oxssh_config::{PubkeyAuthentication, SessionType, parse_stdio_forward};
use oxssh_core::{ResumeSecret, SessionId};

use super::*;

fn sample_saved_record(quic_port: u16) -> SavedSessionRecord {
    SavedSessionRecord {
        remote_user: Some("alice".into()),
        host: "127.0.0.1".into(),
        quic_port,
        session_id: SessionId([0x51; 16]),
        name: Some("work".into()),
        resume_secret: ResumeSecret([0x52; 32]),
        server_x25519_pub: Some([0x53; 32]),
        host_key_fingerprint: Some("SHA256:audit10".into()),
    }
}

#[test]
fn audit10_2_restore_session_scope_and_saved_attach_guards() {
    let base_cfg = oxssh_config::resolve_from_str(
        "Host box\n  HostName 127.0.0.1\n  RestoreSession work\n  ZeroRtt yes\n  PubkeyAuthentication no\n",
        "box",
    )
    .expect("resolve ssh config");
    assert_eq!(base_cfg.restore_session.as_deref(), Some("work"));
    assert_eq!(base_cfg.pubkey_authentication, PubkeyAuthentication::No);
    let saved = sample_saved_record(base_cfg.effective_quic_port());

    // 1. `-s sftp` (`SessionType::Subsystem`): FullAccount required, saved_attach skipped even with `--attach`.
    let mut subsys_cfg = base_cfg.clone();
    subsys_cfg.session_type = SessionType::Subsystem;
    let subsys_args = CliArgs {
        subsystem: true,
        command: vec!["sftp".into()],
        ..CliArgs::default()
    };
    assert!(requires_full_account_scope(&subsys_cfg));
    assert!(!should_load_saved_attach(&subsys_args, &subsys_cfg));
    assert_eq!(effective_attach_name(&subsys_args, &subsys_cfg), None);
    let (v1_sub_direct, fs_sub_direct) = build_initial_zero_rtt_specs(&subsys_cfg, Some(&saved));
    assert!(v1_sub_direct.is_none() && fs_sub_direct.is_none());
    let (v1_sub_cli, fs_sub_cli) =
        build_initial_zero_rtt_specs_for_cli(&subsys_args, &subsys_cfg, Some(&saved));
    assert!(v1_sub_cli.is_none() && fs_sub_cli.is_none());

    let subsys_with_attach = CliArgs {
        attach: Some("work".into()),
        ..subsys_args
    };
    assert!(!should_load_saved_attach(&subsys_with_attach, &subsys_cfg));
    assert_eq!(effective_attach_name(&subsys_with_attach, &subsys_cfg), None);

    // 2. `-W host:port` (`stdio_forward`): FullAccount required and saved_attach skipped.
    let mut stdio_cfg = base_cfg.clone();
    stdio_cfg.stdio_forward = Some(parse_stdio_forward("internal.example:22").unwrap());
    let base_args = CliArgs::default();
    assert!(requires_full_account_scope(&stdio_cfg));
    assert!(!should_load_saved_attach(&base_args, &stdio_cfg));
    assert_eq!(effective_attach_name(&base_args, &stdio_cfg), None);
    let (v1_stdio, _) = build_initial_zero_rtt_specs_for_cli(&base_args, &stdio_cfg, Some(&saved));
    assert!(v1_stdio.is_none(), "-W stdio_forward must keep FullAccount scope");

    // 3. CLI remote command without `--attach`: saved_attach skipped and v1 ResumeSession suppressed.
    let cli_cmd_args = CliArgs {
        command: vec!["uname".into(), "-a".into()],
        ..CliArgs::default()
    };
    assert!(!should_load_saved_attach(&cli_cmd_args, &base_cfg));
    assert_eq!(effective_attach_name(&cli_cmd_args, &base_cfg), None);
    let (v1_cmd, _) =
        build_initial_zero_rtt_specs_for_cli(&cli_cmd_args, &base_cfg, Some(&saved));
    assert!(v1_cmd.is_none(), "CLI remote command without --attach must not resume saved session");

    // 4. Explicit `--attach <name> [cmd]`: preserved for reboot restore / named attach.
    let explicit_attach_cmd = CliArgs {
        attach: Some("work".into()),
        command: vec!["tmux".into(), "attach".into()],
        ..CliArgs::default()
    };
    assert!(should_load_saved_attach(&explicit_attach_cmd, &base_cfg));
    assert_eq!(
        effective_attach_name(&explicit_attach_cmd, &base_cfg).as_deref(),
        Some("work")
    );
    let (v1_attach, _) =
        build_initial_zero_rtt_specs_for_cli(&explicit_attach_cmd, &base_cfg, Some(&saved));
    assert!(matches!(
        v1_attach.as_ref().map(|s| &s.intent),
        Some(ZeroRttClientIntent::ResumeSession { session_id, .. }) if *session_id == saved.session_id
    ));

    // 5. `RestoreSession` + config `RemoteCommand` with no CLI command: still loads saved_attach.
    let remote_cmd_cfg = oxssh_config::resolve_from_str(
        "Host box\n  HostName 127.0.0.1\n  RestoreSession work\n  RemoteCommand tmux a\n  ZeroRtt yes\n  PubkeyAuthentication no\n",
        "box",
    )
    .expect("resolve ssh config with RemoteCommand");
    assert_eq!(remote_cmd_cfg.remote_command.as_deref(), Some("tmux a"));
    assert!(!requires_full_account_scope(&remote_cmd_cfg));
    assert!(should_load_saved_attach(&base_args, &remote_cmd_cfg));
    assert_eq!(
        effective_attach_name(&base_args, &remote_cmd_cfg).as_deref(),
        Some("work")
    );
    let (v1_remote_cmd, _) =
        build_initial_zero_rtt_specs_for_cli(&base_args, &remote_cmd_cfg, Some(&saved));
    assert!(matches!(
        v1_remote_cmd.as_ref().map(|s| &s.intent),
        Some(ZeroRttClientIntent::ResumeSession { session_id, .. }) if *session_id == saved.session_id
    ));

    // 6. Plain `RestoreSession` with no CLI command: still loads saved_attach.
    assert!(should_load_saved_attach(&base_args, &base_cfg));
    assert_eq!(effective_attach_name(&base_args, &base_cfg).as_deref(), Some("work"));
}

#[test]
fn audit10_4_connect_with_config_treats_replay_rejected_as_fatal() {
    assert!(is_fatal_connect_error(&OxError::ReplayRejected("replayed".into())));
    assert!(is_fatal_connect_error(&OxError::HostKeyMismatch("mismatch".into())));
    assert!(is_fatal_connect_error(&OxError::Config("bad config".into())));
    assert!(!is_fatal_connect_error(&OxError::Transport("transient".into())));
    assert!(!is_fatal_connect_error(&OxError::Timeout("timed out".into())));
    assert!(!is_fatal_connect_error(&OxError::AuthFailed("agent locked".into())));
}
