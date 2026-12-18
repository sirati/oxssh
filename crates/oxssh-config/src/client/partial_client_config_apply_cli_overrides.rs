use super::*;

impl PartialClientConfig {
    pub(super) fn apply_cli_overrides(&mut self, cli: &CliOverrides) {
        if let Some(ref u) = cli.user {
            self.user = Some(u.clone());
        }
        if let Some(p) = cli.port {
            self.port = Some(p);
        }
        for id in &cli.identity_files {
            self.identity_files.push(id.clone());
        }
        for f in &cli.local_forwards {
            self.local_forwards.push(PendingForward {
                spec: f.clone(),
                bind_implicit: false,
            });
        }
        for f in &cli.remote_forwards {
            self.remote_forwards.push(PendingForward {
                spec: f.clone(),
                bind_implicit: false,
            });
        }
        for f in &cli.dynamic_forwards {
            self.dynamic_forwards.push(PendingForward {
                spec: f.clone(),
                bind_implicit: false,
            });
        }
        if let Some(ref s) = cli.stdio_forward {
            self.stdio_forward = Some(s.clone());
        }
        if let Some(ref pj) = cli.proxy_jump {
            self.proxy_jump = Some(pj.clone());
        }
        if let Some(ref fa) = cli.forward_agent {
            self.forward_agent = Some(match fa {
                ForwardAgent::No => ForwardAgentRaw::No,
                ForwardAgent::Yes => ForwardAgentRaw::Yes,
                ForwardAgent::Path(p) => ForwardAgentRaw::Path(p.to_string_lossy().into_owned()),
                ForwardAgent::EnvVar(v) => ForwardAgentRaw::EnvVar(v.clone()),
            });
        }
        if let Some(x) = cli.forward_x11 {
            self.forward_x11 = Some(x);
        }
        if let Some(xt) = cli.forward_x11_trusted {
            self.forward_x11_trusted = Some(xt);
        }
        if let Some(tty) = cli.request_tty {
            self.request_tty = Some(tty);
        }
        if let Some(af) = cli.address_family {
            self.address_family = Some(af);
        }
        if let Some(ref ba) = cli.bind_address {
            self.bind_address = Some(Some(ba.clone()));
        }
        if let Some(ref bi) = cli.bind_interface {
            self.bind_interface = Some(Some(bi.clone()));
        }
        if let Some(c) = cli.compression {
            self.compression = Some(c);
        }
        if let Some(ec) = cli.escape_char {
            self.escape_char = Some(ec);
        }
        if let Some(cm) = cli.control_master {
            self.control_master = Some(cm);
        }
        if let Some(ref cp) = cli.control_path {
            self.control_path = Some(cp.clone());
        }
        if let Some(f) = cli.fork_after_authentication {
            self.fork_after_authentication = Some(f);
        }
        if let Some(s) = cli.stdin_null {
            self.stdin_null = Some(s);
        }
        if let Some(st) = cli.session_type {
            self.session_type = Some(st);
        }
        if let Some(gp) = cli.gateway_ports {
            self.gateway_ports = Some(gp);
        }
        if let Some(ll) = cli.log_level {
            self.log_level = Some(ll);
        }
        if let Some(t) = cli.tunnel {
            self.tunnel = Some(t);
        }
        if let Some(td) = cli.tunnel_device {
            self.tunnel_device = Some(td);
        }
        if let Some(bm) = cli.batch_mode {
            self.batch_mode = Some(bm);
        }
        if let Some(tm) = cli.transport_mode {
            self.transport_mode = Some(tm);
        }
        if let Some(qp) = cli.quic_port {
            self.quic_port = Some(qp);
        }
        if let Some(ul) = cli.udpmux_links {
            self.udpmux_links = Some(ul);
        }
        if let Some(rm) = cli.redundancy_mode {
            self.redundancy_mode = Some(rm);
        }
        if let Some(ps) = cli.persist_session {
            self.persist_session = Some(ps);
        }
        if let Some(ref rs) = cli.restore_session {
            self.restore_session = Some(rs.clone());
        }
        if let Some(zr) = cli.zero_rtt {
            self.zero_rtt = Some(zr);
        }
        if let Some(ref up) = cli.url_path {
            self.url_path = Some(up.clone());
        }
        if let Some(sd) = cli.screen_diff {
            self.screen_diff = Some(sd);
        }
        if let Some(pe) = cli.predictive_echo {
            self.predictive_echo = Some(pe);
        }
        if let Some(pu) = cli.predict_underline {
            self.predict_underline = Some(pu);
        }
        if let Some(pt) = cli.predict_threshold_ms {
            self.predict_threshold_ms = Some(pt);
        }
        if let Some(sa) = cli.shell_assist {
            self.shell_assist = Some(sa);
        }
        if let Some(mh) = cli.shell_assist_max_history {
            self.shell_assist_max_history = Some(mh);
        }
        if let Some(np) = cli.nested_terminal_passthrough {
            self.nested_terminal_passthrough = Some(np);
        }
        for alt in &cli.alt_hostnames {
            if !alt.is_empty() && !self.alt_hostnames.contains(alt) {
                self.alt_hostnames.push(alt.clone());
            }
        }
        if let Some(mp) = cli.multipath {
            self.multipath = Some(mp);
        }
        if let Some(pq) = cli.require_post_quantum {
            self.require_post_quantum = Some(pq);
        }
        if let Some(tc) = cli.tcp_companion {
            self.tcp_companion = Some(tc);
        }
        if let Some(fd) = cli.rich_transport_fd {
            self.rich_transport_fd = Some(Some(fd));
        }
        if let Some(mb) = cli.bulk_ram_mb {
            self.bulk_ram_mb = Some(mb);
        }
    }

    pub(super) fn current_hostname(&self, ctx: &PassContext<'_>) -> String {
        self.hostname.as_ref().map_or_else(
            || ctx.match_host.to_string(),
            |h| expand_hostname_tokens(h, ctx.match_host).unwrap_or_else(|_| h.clone()),
        )
    }

    pub(super) fn current_user(&self, ctx: &PassContext<'_>) -> String {
        self.user
            .clone()
            .unwrap_or_else(|| ctx.env.local_user.clone())
    }

    pub(super) fn current_token_ctx(&self, ctx: &PassContext<'_>) -> TokenContext {
        let remote_host = self.current_hostname(ctx);
        let remote_user = self.current_user(ctx);
        let remote_port = self.port.unwrap_or(DEFAULT_OXSSH_PORT);
        let jump_host = self.proxy_jump.as_ref().filter(|j| !j.is_empty()).map(|j| {
            j.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        });
        TokenContext {
            remote_host,
            original_host: ctx.original_host.to_string(),
            remote_port,
            remote_user,
            local_user: ctx.env.local_user.clone(),
            local_uid: ctx.env.local_uid,
            local_hostname: ctx.env.local_hostname.clone(),
            home_dir: ctx.env.home_dir.clone(),
            host_key_alias: self.host_key_alias.clone(),
            jump_host,
            tunnel_device: self
                .tunnel_device
                .and_then(|td| td.local.map(|n| format!("tun{n}"))),
        }
    }
}
