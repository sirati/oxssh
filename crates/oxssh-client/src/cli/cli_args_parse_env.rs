use super::*;

impl CliArgs {
    /// Parse arguments from `std::env::args()` (skipping `argv[0]`).
    pub fn parse_env() -> Result<Self> {
        let raw: Vec<String> = std::env::args().skip(1).collect();
        Self::parse_from(raw)
    }

    /// Parse arguments from an iterator of argument strings (excluding `argv[0]`).
    pub fn parse_from<I, S>(iter: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let argv: Vec<String> = iter.into_iter().map(Into::into).collect();
        let mut args = Self {
            raw_argv: argv.clone(),
            ..Self::default()
        };

        // Handle top-level helper subcommand: `oxssh shell-init <bash|zsh>`.
        if argv.first().map(String::as_str) == Some("shell-init") {
            let Some(shell_arg) = argv.get(1) else {
                return Err(OxError::Config(
                    "subcommand 'shell-init' requires a shell argument (bash|zsh)".into(),
                ));
            };
            if argv.len() > 2 {
                return Err(OxError::Config(format!(
                    "unexpected extra argument '{}' after 'shell-init {shell_arg}'",
                    argv[2]
                )));
            }
            args.shell_init = Some(parse_shell_init_kind(shell_arg)?);
            return Ok(args);
        }

        let mut idx = 0usize;
        let mut stop_options = false;

        while idx < argv.len() {
            let token = &argv[idx];

            // Once `--` or a remote command token has been seen, all remaining
            // tokens belong verbatim to the remote command (or destination if not yet set).
            if stop_options {
                args.push_positional(token)?;
                idx += 1;
                continue;
            }

            if token == "--" {
                stop_options = true;
                idx += 1;
                continue;
            }

            if let Some(long_body) = token.strip_prefix("--") {
                idx += 1;
                args.parse_long_option(long_body, &argv, &mut idx)?;
                continue;
            }

            if token.starts_with('-') && token.len() > 1 {
                let cluster = &token[1..];
                idx += 1;
                args.parse_short_cluster(cluster, &argv, &mut idx)?;
                continue;
            }

            // Positional token:
            // - First positional token is `destination`.
            // - Second positional token begins the remote command and stops option parsing
            //   so `oxssh host ls -la` forwards `-la` to `ls` rather than treating `-l a` as an oxssh option!
            //   Meanwhile `oxssh host -p 2222 -N` keeps parsing trailing options after `host`!
            if args.destination.is_none() {
                args.set_destination(token)?;
            } else {
                args.command.push(token.clone());
                stop_options = true;
            }
            idx += 1;
        }

        // Validate that a destination is present unless an early-exit informational or restore flag is set.
        if !args.print_version
            && !args.print_help
            && args.query_option.is_none()
            && args.shell_init.is_none()
            && args.completions.is_none()
            && !args.restore_terminal_session
            && !args.install_macos_reconnect
            && !args.uninstall_macos_reconnect
            && args.host.is_none()
        {
            return Err(OxError::Config(
                "missing destination host (run with --help for usage)".into(),
            ));
        }

        // Apply `-g` (`GatewayPorts`) promotion to CLI forwards whose bind address was omitted.
        if args.gateway_ports {
            for (spec, implicit) in args
                .local_forwards
                .iter_mut()
                .zip(args.local_forwards_implicit_bind.iter().copied())
            {
                if implicit && let ForwardSpec::Local { bind, .. } = spec {
                    promote_bind_wildcard(bind);
                }
            }
            for (spec, implicit) in args
                .dynamic_forwards
                .iter_mut()
                .zip(args.dynamic_forwards_implicit_bind.iter().copied())
            {
                if implicit && let ForwardSpec::DynamicSocks { bind_host, .. } = spec {
                    *bind_host = "*".to_owned();
                }
            }
        }

        Ok(args)
    }

    pub(super) fn push_positional(&mut self, token: &str) -> Result<()> {
        if self.destination.is_none() {
            self.set_destination(token)
        } else {
            self.command.push(token.to_owned());
            Ok(())
        }
    }

    pub(super) fn set_destination(&mut self, raw: &str) -> Result<()> {
        let (user, host, port) = parse_destination(raw)?;
        self.destination = Some(raw.to_owned());
        self.host = Some(host);
        if self.destination_user.is_none() {
            self.destination_user = user;
        }
        if self.destination_port.is_none() {
            self.destination_port = port;
        }
        Ok(())
    }
}
