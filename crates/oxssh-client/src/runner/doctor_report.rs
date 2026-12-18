use super::*;

impl DoctorReport {
    /// Format a human-readable diagnostic summary.
    pub fn format_report(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("OxSSH Doctor — {}\n", VERSION_STRING));
        out.push_str(&format!(
            "Target: {} (TCP port {}, QUIC/UDP port {})\n",
            self.host, self.port, self.quic_port
        ));

        match self.dns_latency {
            Some(lat) => {
                let addrs: Vec<String> = self
                    .resolved_addrs
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                out.push_str(&format!(
                    "[OK]   DNS resolution ({:.1} ms): {}\n",
                    lat.as_secs_f64() * 1000.0,
                    addrs.join(", ")
                ));
            }
            None => {
                out.push_str("[FAIL] DNS resolution failed\n");
            }
        }

        if self.tcp_reachable {
            let rtt_str = self
                .tcp_rtt
                .map(|d| format!("{:.1} ms", d.as_secs_f64() * 1000.0))
                .unwrap_or_else(|| "n/a".into());
            let banner = self.ssh_banner.as_deref().unwrap_or("(no banner)");
            out.push_str(&format!(
                "[OK]   TCP:{port} reachable ({rtt_str}) banner={banner}\n",
                port = self.port
            ));
        } else {
            out.push_str(&format!("[FAIL] TCP:{} unreachable\n", self.port));
        }

        let udp_tag = if self.udp_bind_ok { "[OK]  " } else { "[WARN]" };
        out.push_str(&format!(
            "{udp_tag} UDP/QUIC:{port} — {note}\n",
            port = self.quic_port,
            note = self.quic_probe_note
        ));

        let agent_tag = if self.agent_available {
            "[OK]  "
        } else {
            "[INFO]"
        };
        out.push_str(&format!(
            "{agent_tag} SSH agent: {}\n",
            if self.agent_available {
                "reachable"
            } else {
                "not available"
            }
        ));

        for (path, status) in &self.identity_checks {
            out.push_str(&format!("       Identity {}: {status}\n", path.display()));
        }

        let yn = |b: bool| if b { "yes" } else { "no" };
        out.push_str(&format!(
            "[INFO] Multipath: {}{}\n",
            self.multipath,
            if self.alt_hostnames.is_empty() {
                String::new()
            } else {
                format!(" (alt hosts: {})", self.alt_hostnames.join(", "))
            }
        ));
        out.push_str(&format!(
            "[INFO] ScreenDiff: {}, PredictiveEcho: {}, ShellAssist: {}, NestedTerminalPassthrough: {}\n",
            self.screen_diff,
            self.predictive_echo,
            yn(self.shell_assist),
            yn(self.nested_terminal_passthrough)
        ));
        out.push_str(&format!(
            "[INFO] 0-RTT Challenge Vault backend: {}\n",
            self.zero_rtt_vault_backend
        ));

        out
    }
}
