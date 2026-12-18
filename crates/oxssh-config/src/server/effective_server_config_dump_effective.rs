use super::*;

impl EffectiveServerConfig {
    /// Dumps effective settings in OpenSSH `sshd -T` lowercase `key value\n` format.
    pub fn dump_effective(&self) -> String {
        let mut out = String::with_capacity(2048);
        self.dump_auth_policy(&mut out);
        let yn = |b: bool| if b { "yes" } else { "no" };

        out.push_str(&format!("refuseconnection {}\n", yn(self.refuse_connection)));
        for addr in &self.listen_addrs {
            out.push_str(&format!("listenaddress {addr}\n"));
        }
        out.push_str(&format!("udpenabled {}\n", yn(self.udp_enabled)));
        out.push_str(&format!("tcpenabled {}\n", yn(self.tcp_enabled)));
        for key in &self.host_keys {
            out.push_str(&format!("hostkey {}\n", key.display()));
        }
        for cert in &self.host_certificates {
            out.push_str(&format!("hostcertificate {}\n", cert.display()));
        }
        out.push_str(&format!(
            "trustedusercakeys {}\n",
            self.trusted_user_ca_keys
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".into())
        ));
        out.push_str(&format!(
            "revokedkeys {}\n",
            self.revoked_keys
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".into())
        ));
        out.push_str(&format!(
            "authorizedkeysfile {}\n",
            self.authorized_keys_files.join(" ")
        ));
        out.push_str(&format!(
            "authorizedkeyscommand {}\n",
            self.authorized_keys_command.as_deref().unwrap_or("none")
        ));
        out.push_str(&format!(
            "authorizedkeyscommanduser {}\n",
            self.authorized_keys_command_user
                .as_deref()
                .unwrap_or("none")
        ));
        if !self.allow_users.is_empty() {
            out.push_str(&format!("allowusers {}\n", self.allow_users.join(" ")));
        }
        if !self.deny_users.is_empty() {
            out.push_str(&format!("denyusers {}\n", self.deny_users.join(" ")));
        }
        if !self.allow_groups.is_empty() {
            out.push_str(&format!("allowgroups {}\n", self.allow_groups.join(" ")));
        }
        if !self.deny_groups.is_empty() {
            out.push_str(&format!("denygroups {}\n", self.deny_groups.join(" ")));
        }
        out.push_str(&format!("permitrootlogin {}\n", self.permit_root_login));
        out.push_str(&format!(
            "passwordauthentication {}\n",
            yn(self.password_authentication)
        ));
        out.push_str(&format!(
            "pubkeyauthentication {}\n",
            yn(self.pubkey_authentication)
        ));
        out.push_str(&format!(
            "kbdinteractiveauthentication {}\n",
            yn(self.kbd_interactive_authentication)
        ));
        out.push_str(&format!("usepam {}\n", yn(self.use_pam)));
        out.push_str(&format!(
            "allowtcpforwarding {}\n",
            self.allow_tcp_forwarding
        ));
        out.push_str(&format!(
            "allowudpforwarding {}\n",
            self.allow_udp_forwarding
        ));
        out.push_str(&format!(
            "allowstreamlocalforwarding {}\n",
            self.allow_stream_local_forwarding
        ));
        out.push_str(&format!(
            "allowagentforwarding {}\n",
            yn(self.allow_agent_forwarding)
        ));
        out.push_str(&format!("gatewayports {}\n", self.gateway_ports));
        out.push_str(&format!("x11forwarding {}\n", yn(self.x11_forwarding)));
        out.push_str(&format!("x11displayoffset {}\n", self.x11_display_offset));
        out.push_str(&format!("x11uselocalhost {}\n", yn(self.x11_use_localhost)));
        out.push_str(&format!("permittunnel {}\n", self.permit_tunnel));
        out.push_str(&format!("permittty {}\n", yn(self.permit_tty)));
        out.push_str(&format!("permitopen {}\n", self.permit_open.join(" ")));
        out.push_str(&format!("permitlisten {}\n", self.permit_listen.join(" ")));
        out.push_str(&format!(
            "disableforwarding {}\n",
            yn(self.disable_forwarding)
        ));
        if let Some(ref fc) = self.force_command {
            out.push_str(&format!("forcecommand {fc}\n"));
        }
        out.push_str(&format!(
            "chrootdirectory {}\n",
            self.chroot_directory
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".into())
        ));
        out.push_str(&format!(
            "banner {}\n",
            self.banner
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".into())
        ));
        out.push_str(&format!("printmotd {}\n", yn(self.print_motd)));
        for env in &self.accept_env {
            out.push_str(&format!("acceptenv {env}\n"));
        }
        if !self.set_env.is_empty() {
            let pairs: Vec<String> = self
                .set_env
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            out.push_str(&format!("setenv {}\n", pairs.join(" ")));
        }
        for (name, cmd) in &self.subsystems {
            out.push_str(&format!("subsystem {name} {cmd}\n"));
        }
        out.push_str(&format!("maxstartups {}\n", self.max_startups));
        out.push_str(&format!(
            "persourcemaxstartups {}\n",
            self.max_startups_per_ip
        ));
        out.push_str(&format!("maxconnections {}\n", self.max_connections));
        out.push_str(&format!("maxsessions {}\n", self.max_sessions));
        out.push_str(&format!("maxauthtries {}\n", self.max_auth_tries));
        out.push_str(&format!("logingracetime {}\n", self.login_grace_time_secs));
        out.push_str(&format!(
            "persourcepenalties {}\n",
            self.per_source_penalties.format_sshd()
        ));
        out.push_str(&format!(
            "persourcepenaltyexemptlist {}\n",
            if self.per_source_penalty_exempt_list.is_empty() {
                "none".to_string()
            } else {
                self.per_source_penalty_exempt_list.join(",")
            }
        ));
        out.push_str(&format!("sessiontimeout {}\n", self.session_timeout_secs));
        out.push_str(&format!(
            "zerorttsiblingwindowms {}\n",
            self.zero_rtt_sibling_window_ms
        ));
        out.push_str(&format!(
            "zerorttchallengepoolsize {}\n",
            self.zero_rtt_challenge_pool_size
        ));
        out.push_str(&format!("permitbulkrelay {}\n", yn(self.permit_bulk_relay)));
        out.push_str(&format!(
            "relaycustodyrammb {}\n",
            self.relay_custody_ram_mb
        ));
        out.push_str(&format!(
            "permitrichtransport {}\n",
            yn(self.permit_rich_transport)
        ));
        out.push_str(&format!(
            "requirepostquantum {}\n",
            yn(self.require_post_quantum)
        ));
        out.push_str(&format!("ssh3enabled {}\n", yn(self.ssh3_enabled)));
        out.push_str(&format!("ssh3urlpath {}\n", self.ssh3_url_path));
        out.push_str(&format!("privsepuser {}\n", self.privsep_user));

        out
    }
}
