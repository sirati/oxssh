//! Regression tests for Audit 9A Finding #4: `RestoreSession` + `ZeroRtt=yes` +
//! `PubkeyAuthentication=no` must not downgrade `--list-sessions`, `--end-session`, or `-N`
//! (`SessionType::None`) connections to session-scoped v1 `ResumeSession` 0-RTT.

use oxssh_config::{PubkeyAuthentication, SessionType};
use oxssh_core::{ResumeSecret, SessionId};

use super::*;

#[test]
fn audit9a_4_restore_session_zero_rtt_no_pubkey_skips_session_scope_for_mgmt_and_no_command() {
    let cfg = oxssh_config::resolve_from_str(
        "Host box\n  HostName 127.0.0.1\n  RestoreSession work\n  ZeroRtt yes\n  PubkeyAuthentication no\n",
        "box",
    )
    .expect("resolve ssh config");
    assert_eq!(cfg.restore_session.as_deref(), Some("work"));
    assert!(cfg.zero_rtt);
    assert_eq!(cfg.pubkey_authentication, PubkeyAuthentication::No);
    assert_eq!(cfg.session_type, SessionType::Default);

    let saved = SavedSessionRecord {
        remote_user: Some("alice".into()),
        host: "127.0.0.1".into(),
        quic_port: cfg.effective_quic_port(),
        session_id: SessionId([0x41; 16]),
        name: Some("work".into()),
        resume_secret: ResumeSecret([0x42; 32]),
        server_x25519_pub: Some([0x43; 32]),
        host_key_fingerprint: Some("SHA256:audit9a".into()),
    };

    // Baseline: normal interactive attach still uses v1 ResumeSession when pubkey auth is off.
    let base_args = CliArgs::default();
    assert!(should_load_saved_attach(&base_args, &cfg));
    let (v1_base, fs_base) = build_initial_zero_rtt_specs_for_cli(&base_args, &cfg, Some(&saved));
    assert!(fs_base.is_none());
    assert!(matches!(
        v1_base.as_ref().map(|s| &s.intent),
        Some(ZeroRttClientIntent::ResumeSession { session_id, .. }) if *session_id == saved.session_id
    ));

    // 1. `--list-sessions` MUST skip `saved_attach` and suppress v1 `ResumeSession` 0-RTT.
    let list_args = CliArgs {
        list_sessions: true,
        ..CliArgs::default()
    };
    assert!(!should_load_saved_attach(&list_args, &cfg));
    let (v1_list, fs_list) = build_initial_zero_rtt_specs_for_cli(&list_args, &cfg, Some(&saved));
    assert!(v1_list.is_none(), "--list-sessions must keep FullAccount scope");
    assert!(fs_list.is_none());

    // 2. `--end-session <name>` MUST skip `saved_attach` and suppress v1 `ResumeSession` 0-RTT.
    let end_args = CliArgs {
        end_session: Some("work".into()),
        ..CliArgs::default()
    };
    assert!(!should_load_saved_attach(&end_args, &cfg));
    let (v1_end, fs_end) = build_initial_zero_rtt_specs_for_cli(&end_args, &cfg, Some(&saved));
    assert!(v1_end.is_none(), "--end-session must keep FullAccount scope");
    assert!(fs_end.is_none());

    // 3. `-N` / `SessionType::None` MUST skip `saved_attach` and suppress v1 `ResumeSession` 0-RTT.
    let mut no_cmd_cfg = cfg.clone();
    no_cmd_cfg.session_type = SessionType::None;
    assert!(requires_full_account_scope(&no_cmd_cfg));
    assert!(!should_load_saved_attach(&base_args, &no_cmd_cfg));
    let (v1_direct, fs_direct) = build_initial_zero_rtt_specs(&no_cmd_cfg, Some(&saved));
    assert!(v1_direct.is_none(), "SessionType::None must suppress v1 ResumeSession");
    assert!(fs_direct.is_none());
    let (v1_cli, fs_cli) =
        build_initial_zero_rtt_specs_for_cli(&base_args, &no_cmd_cfg, Some(&saved));
    assert!(v1_cli.is_none(), "-N must keep FullAccount scope");
    assert!(fs_cli.is_none());
}
