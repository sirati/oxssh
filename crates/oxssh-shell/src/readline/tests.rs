use super::*;

fn active_readline() -> LocalReadline {
    let mut rl = LocalReadline::new(LocalReadlineConfig {
        enabled: true,
        ..LocalReadlineConfig::default()
    });
    rl.set_server_confirmed(true);
    rl
}

mod colored_prompt_preserved_across_typing_tests;
mod history_paging_and_ctrl_r_fallback_tests;
mod passthrough_typeahead_reconciles_full_command_tests;
mod tab_handoff_and_post_btop_tests;
