use super::*;
pub(super) fn apply(state: &mut SshdConfigParser, option: &Directive<'_>) -> Result<bool> {
    let rest = option.rest;
    match option.key {
        "allowtcpforwarding" => {
            if !state.global_set.allow_tcp_forwarding {
                state.cfg.allow_tcp_forwarding = AllowForwarding::parse_str(&option.first()?)?;
                state.global_set.allow_tcp_forwarding = true;
            }
        }
        "allowudpforwarding" => {
            if !state.global_set.allow_udp_forwarding {
                state.cfg.allow_udp_forwarding = AllowForwarding::parse_str(&option.first()?)?;
                state.global_set.allow_udp_forwarding = true;
            }
        }
        "allowstreamlocalforwarding" => {
            if !state.global_set.allow_stream_local_forwarding {
                state.cfg.allow_stream_local_forwarding =
                    AllowForwarding::parse_str(&option.first()?)?;
                state.global_set.allow_stream_local_forwarding = true;
            }
        }
        "allowagentforwarding" => {
            if !state.global_set.allow_agent_forwarding {
                state.cfg.allow_agent_forwarding = parse_bool_option(&option.first()?)?;
                state.global_set.allow_agent_forwarding = true;
            }
        }
        "gatewayports" => {
            if !state.global_set.gateway_ports {
                state.cfg.gateway_ports = ServerGatewayPorts::parse_str(&option.first()?)?;
                state.global_set.gateway_ports = true;
            }
        }
        "x11forwarding" => {
            if !state.global_set.x11_forwarding {
                state.cfg.x11_forwarding = parse_bool_option(&option.first()?)?;
                state.global_set.x11_forwarding = true;
            }
        }
        "x11displayoffset" => {
            if !state.global_set.x11_display_offset {
                state.cfg.x11_display_offset = option
                    .first()?
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid X11DisplayOffset '{rest}'")))?;
                state.global_set.x11_display_offset = true;
            }
        }
        "x11uselocalhost" => {
            if !state.global_set.x11_use_localhost {
                state.cfg.x11_use_localhost = parse_bool_option(&option.first()?)?;
                state.global_set.x11_use_localhost = true;
            }
        }
        "permittunnel" => {
            if !state.global_set.permit_tunnel {
                state.cfg.permit_tunnel = PermitTunnel::parse_str(&option.first()?)?;
                state.global_set.permit_tunnel = true;
            }
        }
        "permitopen" => {
            if !state.global_set.permit_open {
                state.cfg.permit_open = option.tokens()?;
                state.global_set.permit_open = true;
            }
        }
        "permitlisten" => {
            if !state.global_set.permit_listen {
                state.cfg.permit_listen = option.tokens()?;
                state.global_set.permit_listen = true;
            }
        }
        "disableforwarding" => {
            if !state.global_set.disable_forwarding {
                state.cfg.disable_forwarding = parse_bool_option(&option.first()?)?;
                state.global_set.disable_forwarding = true;
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}
