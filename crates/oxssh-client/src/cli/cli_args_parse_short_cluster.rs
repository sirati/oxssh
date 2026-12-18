use super::*;

impl CliArgs {
    pub(super) fn parse_short_cluster(
        &mut self,
        cluster: &str,
        argv: &[String],
        idx: &mut usize,
    ) -> Result<()> {
        for (byte_pos, ch) in cluster.char_indices() {
            let remainder = &cluster[byte_pos + ch.len_utf8()..];

            let mut take_arg = |flag: char| -> Result<(String, bool)> {
                if !remainder.is_empty() {
                    Ok((remainder.to_owned(), true))
                } else if *idx < argv.len() {
                    let v = argv[*idx].clone();
                    *idx += 1;
                    Ok((v, false))
                } else {
                    Err(OxError::Config(format!(
                        "option '-{flag}' requires an argument"
                    )))
                }
            };

            match ch {
                // Boolean flags (cluster continues)
                'A' => self.forward_agent = Some(ForwardAgent::Yes),
                'a' => self.forward_agent = Some(ForwardAgent::No),
                'X' => {
                    self.forward_x11 = Some(true);
                    self.forward_x11_trusted = Some(false);
                }
                'x' => {
                    self.forward_x11 = Some(false);
                    self.forward_x11_trusted = Some(false);
                }
                'Y' => {
                    self.forward_x11 = Some(true);
                    self.forward_x11_trusted = Some(true);
                }
                't' => {
                    self.tty_count = self.tty_count.saturating_add(1);
                    self.request_tty = Some(if self.tty_count >= 2 {
                        RequestTty::Force
                    } else {
                        RequestTty::Yes
                    });
                }
                'T' => {
                    self.request_tty = Some(RequestTty::No);
                }
                'N' => self.no_command = true,
                'n' => self.stdin_null = true,
                'f' => {
                    self.fork_after_auth = true;
                    self.stdin_null = true;
                }
                'g' => self.gateway_ports = true,
                's' => self.subsystem = true,
                '4' => self.address_family = Some(AddressFamily::Inet),
                '6' => self.address_family = Some(AddressFamily::Inet6),
                'C' => self.compression = true,
                'q' => self.quiet = true,
                'v' => self.verbosity = self.verbosity.saturating_add(1),
                'G' => self.print_config = true,
                'V' => self.print_version = true,
                'M' => self.master_mode_count = self.master_mode_count.saturating_add(1),
                'h' => self.print_help = true,
                // OpenSSH compatibility no-op flags passed by legacy scripts/tools
                '2' | 'k' | 'K' => {}

                // Argument-taking short flags (consume remainder of cluster OR next argv)
                'p' => {
                    let (v, consumed_rest) = take_arg('p')?;
                    self.port = Some(parse_port_nonzero(&v, "-p")?);
                    if consumed_rest {
                        break;
                    }
                }
                'l' => {
                    let (v, consumed_rest) = take_arg('l')?;
                    if v.is_empty() {
                        return Err(OxError::Config("empty login name for -l".into()));
                    }
                    self.login_name = Some(v);
                    if consumed_rest {
                        break;
                    }
                }
                'i' => {
                    let (v, consumed_rest) = take_arg('i')?;
                    self.identity_files.push(v);
                    if consumed_rest {
                        break;
                    }
                }
                'F' => {
                    let (v, consumed_rest) = take_arg('F')?;
                    self.config_file = Some(PathBuf::from(v));
                    if consumed_rest {
                        break;
                    }
                }
                'o' => {
                    let (v, consumed_rest) = take_arg('o')?;
                    self.options.push(v);
                    if consumed_rest {
                        break;
                    }
                }
                'L' => {
                    let (v, consumed_rest) = take_arg('L')?;
                    let implicit = is_implicit_bind_local_forward(&v);
                    let spec = parse_forward_spec(&v, false)?;
                    self.local_forwards.push(spec);
                    self.local_forwards_implicit_bind.push(implicit);
                    if consumed_rest {
                        break;
                    }
                }
                'R' => {
                    let (v, consumed_rest) = take_arg('R')?;
                    let spec = parse_forward_spec(&v, true)?;
                    self.remote_forwards.push(spec);
                    if consumed_rest {
                        break;
                    }
                }
                'D' => {
                    let (v, consumed_rest) = take_arg('D')?;
                    let implicit = is_implicit_bind_dynamic(&v);
                    let spec = parse_dynamic_forward(&v)?;
                    self.dynamic_forwards.push(spec);
                    self.dynamic_forwards_implicit_bind.push(implicit);
                    if consumed_rest {
                        break;
                    }
                }
                'W' => {
                    let (v, consumed_rest) = take_arg('W')?;
                    let spec = parse_stdio_forward(&v)?;
                    self.stdio_forward = Some(spec);
                    if consumed_rest {
                        break;
                    }
                }
                'J' => {
                    let (v, consumed_rest) = take_arg('J')?;
                    let hops = parse_jump_hosts(&v)?;
                    match &mut self.proxy_jump {
                        Some(existing) if !hops.is_empty() => existing.extend(hops),
                        _ => self.proxy_jump = Some(hops),
                    }
                    if consumed_rest {
                        break;
                    }
                }
                'w' => {
                    let (v, consumed_rest) = take_arg('w')?;
                    let (local, remote) = parse_tunnel_device(&v)?;
                    self.tunnel_device = Some(TunnelDeviceSpec { local, remote });
                    if consumed_rest {
                        break;
                    }
                }
                'e' => {
                    let (v, consumed_rest) = take_arg('e')?;
                    self.escape_char = Some(parse_escape_char(&v)?);
                    if consumed_rest {
                        break;
                    }
                }
                'b' => {
                    let (v, consumed_rest) = take_arg('b')?;
                    self.bind_address = Some(v);
                    if consumed_rest {
                        break;
                    }
                }
                'B' => {
                    let (v, consumed_rest) = take_arg('B')?;
                    self.bind_interface = Some(v);
                    if consumed_rest {
                        break;
                    }
                }
                'S' => {
                    let (v, consumed_rest) = take_arg('S')?;
                    if v.eq_ignore_ascii_case("none") {
                        self.control_path = Some(None);
                    } else {
                        self.control_path = Some(Some(v));
                    }
                    if consumed_rest {
                        break;
                    }
                }
                'O' => {
                    let (v, consumed_rest) = take_arg('O')?;
                    self.control_command = Some(v.parse()?);
                    if consumed_rest {
                        break;
                    }
                }
                'P' => {
                    let (v, consumed_rest) = take_arg('P')?;
                    self.tag = Some(v);
                    if consumed_rest {
                        break;
                    }
                }
                'E' => {
                    let (v, consumed_rest) = take_arg('E')?;
                    self.log_file = Some(PathBuf::from(v));
                    if consumed_rest {
                        break;
                    }
                }
                'c' => {
                    let (v, consumed_rest) = take_arg('c')?;
                    self.options.push(format!("Ciphers={v}"));
                    if consumed_rest {
                        break;
                    }
                }
                'm' => {
                    let (v, consumed_rest) = take_arg('m')?;
                    self.options.push(format!("MACs={v}"));
                    if consumed_rest {
                        break;
                    }
                }
                'Q' => {
                    let (v, consumed_rest) = take_arg('Q')?;
                    self.query_option = Some(v);
                    if consumed_rest {
                        break;
                    }
                }
                'I' => {
                    // PKCS#11 provider compatibility option (accepted & ignored)
                    let (_, consumed_rest) = take_arg('I')?;
                    if consumed_rest {
                        break;
                    }
                }
                other => {
                    return Err(OxError::Config(format!("unknown option '-{other}'")));
                }
            }
        }
        Ok(())
    }

    /// Effective remote username from `-l` or `user@host` (with `-l` taking precedence).
    pub fn effective_cli_user(&self) -> Option<String> {
        self.login_name
            .clone()
            .or_else(|| self.destination_user.clone())
    }

    /// Effective remote port from `-p` or `ssh://host:port` (with `-p` taking precedence).
    pub fn effective_cli_port(&self) -> Option<u16> {
        self.port.or(self.destination_port)
    }
}
