use super::*;
use oxssh_term::ScreenDiffEngine;

pub(super) fn expect_nested_host_config(
    writer_rx: &mut mpsc::Receiver<SessionWriteCmd>,
    predict_active: bool,
    screen_diff_active: bool,
    shell_assist_active: bool,
) {
    let Ok(SessionWriteCmd::ShellAssistPayload { payload, .. }) = writer_rx.try_recv() else {
        panic!("expected ShellAssistPayload(NestedHostConfig)");
    };
    assert_eq!(
        decode_shell_assist_payload(&payload),
        Some(AnsiExtMessage::NestedHostConfig {
            predict_active,
            screen_diff_active,
            shell_assist_active,
            upstream_screen_diff_active: false,
        })
    );
}

mod alert_and_disconnect_tests;
mod audit2a_alerts_and_disconnect_tests;
mod audit2a_nested_and_security_tests;
mod audit3a_regressions;
mod audit4a_regressions;
mod audit6a_regressions;
mod audit7a_alert_restart_tests;
mod audit7a_session_regressions;
mod audit8a_regressions;
mod audit9a_regressions;
mod audit10_regressions;
mod audit_regressions;
mod audit_regressions_extra;
mod deepest_capable_nested_hop_tests;
mod format_connection_status_includes_protocol_tests;
mod half_close_tests;
mod live_escape_toggles_disable_and_tests;
mod nested_hop_coordination_tests;
mod overlay_audit2a_regressions;
mod shell_assist_status_resyncs_prompt_tests;
