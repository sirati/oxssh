use super::*;
pub(super) fn apply(state: &mut SshdConfigParser, option: &Directive<'_>) -> Result<bool> {
    let rest = option.rest;
    match option.key {
        "zerorttsiblingwindowms" => {
            if !state.global_set.zero_rtt_sibling_window_ms {
                state.cfg.zero_rtt_sibling_window_ms = option.first()?.parse().map_err(|_| {
                    OxError::Config(format!("invalid ZeroRttSiblingWindowMs '{rest}'"))
                })?;
                state.global_set.zero_rtt_sibling_window_ms = true;
            }
        }
        "zerorttchallengepoolsize" => {
            if !state.global_set.zero_rtt_challenge_pool_size {
                state.cfg.zero_rtt_challenge_pool_size = option.first()?.parse().map_err(|_| {
                    OxError::Config(format!("invalid ZeroRttChallengePoolSize '{rest}'"))
                })?;
                state.global_set.zero_rtt_challenge_pool_size = true;
            }
        }
        "permitbulkrelay" => {
            if !state.global_set.permit_bulk_relay {
                state.cfg.permit_bulk_relay = parse_bool_option(&option.first()?)?;
                state.global_set.permit_bulk_relay = true;
            }
        }
        "relaycustodyrammb" => {
            if !state.global_set.relay_custody_ram_mb {
                state.cfg.relay_custody_ram_mb = option
                    .first()?
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid RelayCustodyRamMb '{rest}'")))?;
                state.global_set.relay_custody_ram_mb = true;
            }
        }
        "permitrichtransport" => {
            if !state.global_set.permit_rich_transport {
                state.cfg.permit_rich_transport = parse_bool_option(&option.first()?)?;
                state.global_set.permit_rich_transport = true;
            }
        }
        "requirepostquantum" => {
            if !state.global_set.require_post_quantum {
                state.cfg.require_post_quantum = parse_bool_option(&option.first()?)?;
                state.global_set.require_post_quantum = true;
            }
        }
        "ssh3enabled" => {
            if !state.global_set.ssh3_enabled {
                state.cfg.ssh3_enabled = parse_bool_option(&option.first()?)?;
                state.global_set.ssh3_enabled = true;
            }
        }
        "ssh3urlpath" => {
            if !state.global_set.ssh3_url_path {
                state.cfg.ssh3_url_path = option.first()?;
                state.global_set.ssh3_url_path = true;
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}
