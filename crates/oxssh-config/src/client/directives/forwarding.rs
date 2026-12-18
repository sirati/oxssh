use super::*;
pub(super) fn apply(state: &mut PartialClientConfig, option: &Directive<'_>) -> Result<bool> {
    let rest = option.rest;
    match option.key {
        "localforward" => {
            let tokens = split_config_tokens(rest)?;
            let (spec, bind_implicit) = match tokens.as_slice() {
                [single] => parse_forward_spec_with_meta(single, false, false)?,
                [bind, target] => parse_config_forward(bind, Some(target), false, false)?,
                _ => {
                    return Err(OxError::Config(format!("invalid LocalForward '{rest}'")));
                }
            };
            state.local_forwards.push(PendingForward {
                spec,
                bind_implicit,
            });
        }
        "remoteforward" => {
            let tokens = split_config_tokens(rest)?;
            let (spec, bind_implicit) = match tokens.as_slice() {
                [bind] => {
                    if bind.contains(':') && bind.matches(':').count() >= 2 {
                        parse_forward_spec_with_meta(bind, true, false)?
                    } else {
                        parse_config_forward(bind, None, true, false)?
                    }
                }
                [bind, target] => parse_config_forward(bind, Some(target), true, false)?,
                _ => {
                    return Err(OxError::Config(format!("invalid RemoteForward '{rest}'")));
                }
            };
            state.remote_forwards.push(PendingForward {
                spec,
                bind_implicit,
            });
        }
        "udplocalforward" => {
            let tokens = split_config_tokens(rest)?;
            let (spec, bind_implicit) = match tokens.as_slice() {
                [bind, target] => parse_config_forward(bind, Some(target), false, true)?,
                [single] => parse_forward_spec_with_meta(single, false, true)?,
                _ => {
                    return Err(OxError::Config(format!("invalid UdpLocalForward '{rest}'")));
                }
            };
            state.local_forwards.push(PendingForward {
                spec,
                bind_implicit,
            });
        }
        "udpremoteforward" => {
            let tokens = split_config_tokens(rest)?;
            let (spec, bind_implicit) = match tokens.as_slice() {
                [bind, target] => parse_config_forward(bind, Some(target), true, true)?,
                [single] => parse_forward_spec_with_meta(single, true, true)?,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid UdpRemoteForward '{rest}'"
                    )));
                }
            };
            state.remote_forwards.push(PendingForward {
                spec,
                bind_implicit,
            });
        }
        "dynamicforward" => {
            let v = option.single()?;
            let bind_implicit = !v.contains(':');
            let spec = parse_dynamic_forward(&v)?;
            state.dynamic_forwards.push(PendingForward {
                spec,
                bind_implicit,
            });
        }
        "clearallforwardings" => {
            let b = parse_bool_option(&option.single()?)?;
            state.clear_all_forwardings.get_or_insert(b);
        }
        "gatewayports" => {
            let b = parse_bool_option(&option.single()?)?;
            state.gateway_ports.get_or_insert(b);
        }
        "exitonforwardfailure" => {
            let b = parse_bool_option(&option.single()?)?;
            state.exit_on_forward_failure.get_or_insert(b);
        }
        "forwardx11" => {
            let b = parse_bool_option(&option.single()?)?;
            state.forward_x11.get_or_insert(b);
        }
        "forwardx11trusted" => {
            let b = parse_bool_option(&option.single()?)?;
            state.forward_x11_trusted.get_or_insert(b);
        }
        "forwardx11timeout" => {
            let v = option.single()?;
            let secs = parse_ssh_duration(&v)?;
            state.forward_x11_timeout_secs.get_or_insert(secs);
        }
        "xauthlocation" => {
            let v = option.single()?;
            if state.xauth_location.is_none() {
                state.xauth_location = Some(PathBuf::from(v));
            }
        }
        "tunnel" => {
            let v = option.single()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" | "false" => TunnelOption::No,
                "yes" | "true" => TunnelOption::Yes,
                "point-to-point" => TunnelOption::PointToPoint,
                "ethernet" => TunnelOption::Ethernet,
                _ => return Err(OxError::Config(format!("invalid Tunnel '{v}'"))),
            };
            state.tunnel.get_or_insert(parsed);
        }
        "tunneldevice" => {
            let v = option.single()?;
            let (local, remote) = parse_tunnel_device(&v)?;
            state
                .tunnel_device
                .get_or_insert(TunnelDeviceSpec { local, remote });
        }
        "streamlocalbindmask" => {
            let v = option.single()?;
            let stripped = v.trim_start_matches("0o").trim_start_matches("0O");
            let mask = u32::from_str_radix(stripped, 8)
                .map_err(|_| OxError::Config(format!("invalid octal StreamLocalBindMask '{v}'")))?;
            state.stream_local_bind_mask.get_or_insert(mask);
        }
        "streamlocalbindunlink" => {
            let b = parse_bool_option(&option.single()?)?;
            state.stream_local_bind_unlink.get_or_insert(b);
        }
        _ => return Ok(false),
    }
    Ok(true)
}
