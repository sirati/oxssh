use super::*;

impl ServerConfig {
    /// Resolves effective server settings and access control for a specific login attempt.
    ///
    /// Matching `[[match]]` blocks override global settings; among multiple matching
    /// `[[match]]` blocks, the first block to specify a given setting wins (matching
    /// OpenSSH `sshd_config(5)` semantics).
    pub fn resolve_for_login(
        &self,
        user: &str,
        groups: &[&str],
        addr: IpAddr,
    ) -> EffectiveServerConfig {
        let mut eff = self.base_effective();

        // Track which fields were already set by an earlier matching Match block (first-match-wins).
        let mut set = MatchedFields::default();
        let mut methods = None;
        let mut refusal = None;
        let mut key_policy = ServerKeyPolicy::default();

        for block in &self.match_blocks {
            if !block.matches(user, groups, addr) {
                continue;
            }
            if methods.is_none() {
                methods = block.authentication_methods.as_ref();
            }
            refusal = refusal.or(block.refuse_connection);
            key_policy.inherit(&block.key_policy);
            if !set.trusted_user_ca_keys
                && let Some(ref v) = block.trusted_user_ca_keys
            {
                eff.trusted_user_ca_keys = normalize_none_path(v);
                set.trusted_user_ca_keys = true;
            }
            if !set.revoked_keys
                && let Some(ref v) = block.revoked_keys
            {
                eff.revoked_keys = normalize_none_path(v);
                set.revoked_keys = true;
            }
            if !set.authorized_keys_files
                && let Some(ref v) = block.authorized_keys_files
            {
                eff.authorized_keys_files = v.clone();
                set.authorized_keys_files = true;
            }
            if !set.authorized_keys_command
                && let Some(ref v) = block.authorized_keys_command
            {
                eff.authorized_keys_command = normalize_none_string(v);
                set.authorized_keys_command = true;
            }
            if !set.authorized_keys_command_user
                && let Some(ref v) = block.authorized_keys_command_user
            {
                eff.authorized_keys_command_user = normalize_none_string(v);
                set.authorized_keys_command_user = true;
            }
            if !set.allow_users
                && let Some(ref v) = block.allow_users
            {
                eff.allow_users = v.clone();
                set.allow_users = true;
            }
            if !set.deny_users
                && let Some(ref v) = block.deny_users
            {
                eff.deny_users = v.clone();
                set.deny_users = true;
            }
            if !set.allow_groups
                && let Some(ref v) = block.allow_groups
            {
                eff.allow_groups = v.clone();
                set.allow_groups = true;
            }
            if !set.deny_groups
                && let Some(ref v) = block.deny_groups
            {
                eff.deny_groups = v.clone();
                set.deny_groups = true;
            }
            if !set.permit_root_login
                && let Some(v) = block.permit_root_login
            {
                eff.permit_root_login = v;
                set.permit_root_login = true;
            }
            if !set.password_authentication
                && let Some(v) = block.password_authentication
            {
                eff.password_authentication = v;
                set.password_authentication = true;
            }
            if !set.pubkey_authentication
                && let Some(v) = block.pubkey_authentication
            {
                eff.pubkey_authentication = v;
                set.pubkey_authentication = true;
            }
            if !set.kbd_interactive_authentication
                && let Some(v) = block.kbd_interactive_authentication
            {
                eff.kbd_interactive_authentication = v;
                set.kbd_interactive_authentication = true;
            }
            if !set.allow_tcp_forwarding
                && let Some(v) = block.allow_tcp_forwarding
            {
                eff.allow_tcp_forwarding = v;
                set.allow_tcp_forwarding = true;
            }
            if !set.allow_udp_forwarding
                && let Some(v) = block.allow_udp_forwarding
            {
                eff.allow_udp_forwarding = v;
                set.allow_udp_forwarding = true;
            }
            if !set.allow_stream_local_forwarding
                && let Some(v) = block.allow_stream_local_forwarding
            {
                eff.allow_stream_local_forwarding = v;
                set.allow_stream_local_forwarding = true;
            }
            if !set.allow_agent_forwarding
                && let Some(v) = block.allow_agent_forwarding
            {
                eff.allow_agent_forwarding = v;
                set.allow_agent_forwarding = true;
            }
            if !set.gateway_ports
                && let Some(v) = block.gateway_ports
            {
                eff.gateway_ports = v;
                set.gateway_ports = true;
            }
            if !set.x11_forwarding
                && let Some(v) = block.x11_forwarding
            {
                eff.x11_forwarding = v;
                set.x11_forwarding = true;
            }
            if !set.x11_display_offset
                && let Some(v) = block.x11_display_offset
            {
                eff.x11_display_offset = v;
                set.x11_display_offset = true;
            }
            if !set.x11_use_localhost
                && let Some(v) = block.x11_use_localhost
            {
                eff.x11_use_localhost = v;
                set.x11_use_localhost = true;
            }
            if !set.permit_tunnel
                && let Some(v) = block.permit_tunnel
            {
                eff.permit_tunnel = v;
                set.permit_tunnel = true;
            }
            if !set.permit_tty
                && let Some(v) = block.permit_tty
            {
                eff.permit_tty = v;
                set.permit_tty = true;
            }
            if !set.permit_open
                && let Some(ref v) = block.permit_open
            {
                eff.permit_open = v.clone();
                set.permit_open = true;
            }
            if !set.permit_listen
                && let Some(ref v) = block.permit_listen
            {
                eff.permit_listen = v.clone();
                set.permit_listen = true;
            }
            if !set.disable_forwarding
                && let Some(v) = block.disable_forwarding
            {
                eff.disable_forwarding = v;
                set.disable_forwarding = true;
            }
            if !set.force_command
                && let Some(ref v) = block.force_command
            {
                eff.force_command = normalize_none_string(v);
                set.force_command = true;
            }
            if !set.chroot_directory
                && let Some(ref v) = block.chroot_directory
            {
                eff.chroot_directory = normalize_none_path(v);
                set.chroot_directory = true;
            }
            if !set.banner
                && let Some(ref v) = block.banner
            {
                eff.banner = normalize_none_path(v);
                set.banner = true;
            }
            if !set.print_motd
                && let Some(v) = block.print_motd
            {
                eff.print_motd = v;
                set.print_motd = true;
            }
            if !set.accept_env
                && let Some(ref v) = block.accept_env
            {
                eff.accept_env = v.clone();
                set.accept_env = true;
            }
            if !set.set_env
                && let Some(ref v) = block.set_env
            {
                eff.set_env = v.clone();
                set.set_env = true;
            }
            if !set.subsystems
                && let Some(ref v) = block.subsystems
            {
                eff.subsystems = v.clone();
                set.subsystems = true;
            }
            if !set.max_sessions
                && let Some(v) = block.max_sessions
            {
                eff.max_sessions = v;
                set.max_sessions = true;
            }
            if !set.max_auth_tries
                && let Some(v) = block.max_auth_tries
            {
                eff.max_auth_tries = v;
                set.max_auth_tries = true;
            }
            if !set.session_timeout_secs
                && let Some(v) = block.session_timeout_secs
            {
                eff.session_timeout_secs = v;
                set.session_timeout_secs = true;
            }
            if !set.require_post_quantum
                && let Some(v) = block.require_post_quantum
            {
                eff.require_post_quantum = v;
                set.require_post_quantum = true;
            }
            if !set.permit_bulk_relay
                && let Some(v) = block.permit_bulk_relay
            {
                eff.permit_bulk_relay = v;
                set.permit_bulk_relay = true;
            }
            if !set.relay_custody_ram_mb
                && let Some(v) = block.relay_custody_ram_mb
            {
                eff.relay_custody_ram_mb = v;
                set.relay_custody_ram_mb = true;
            }
            if !set.permit_rich_transport
                && let Some(v) = block.permit_rich_transport
            {
                eff.permit_rich_transport = v;
                set.permit_rich_transport = true;
            }
        }

        if let Some(methods) = methods {
            eff.authentication_methods.clone_from(methods);
        }
        eff.refuse_connection = refusal.unwrap_or(self.refuse_connection);
        key_policy.inherit(&eff.key_policy);
        eff.key_policy = key_policy;

        // `DisableForwarding yes` overrides all individual forwarding toggles.
        if eff.disable_forwarding {
            eff.allow_tcp_forwarding = AllowForwarding::No;
            eff.allow_udp_forwarding = AllowForwarding::No;
            eff.allow_stream_local_forwarding = AllowForwarding::No;
            eff.allow_agent_forwarding = false;
            eff.x11_forwarding = false;
            eff.permit_tunnel = PermitTunnel::No;
        }

        // Evaluate OpenSSH access control lists in strict order:
        // RefuseConnection -> user and group ACLs -> PermitRootLogin.
        let (allowed, reason) = evaluate_login_access(&eff, user, groups, addr);
        eff.login_allowed = allowed;
        eff.deny_reason = reason;
        eff
    }
}
