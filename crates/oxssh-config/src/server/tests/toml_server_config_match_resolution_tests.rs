use super::*;

#[test]
fn toml_server_config_match_resolution_and_access_control() {
    let toml_cfg = r#"
listen_addrs = ["0.0.0.0:2222", "[::]:2222"]
udp_enabled = true
tcp_enabled = true
host_keys = ["/etc/oxssh/ssh_host_ed25519_key"]
host_certificates = ["/etc/oxssh/ssh_host_ed25519_key-cert.pub"]
trusted_user_ca_keys = "/etc/oxssh/user_ca.pub"
revoked_keys = "/etc/oxssh/revoked_keys"
authorized_keys_files = [".ssh/authorized_keys"]
authorized_keys_command = "/usr/libexec/oxssh-keys"
authorized_keys_command_user = "nobody"
allow_users = ["alice", "bob@10.0.0.0/8", "sftpuser", "root"]
deny_users = ["mallory"]
allow_groups = ["sshusers", "sftp", "wheel"]
deny_groups = ["banned"]
permit_root_login = "prohibit-password"
password_authentication = false
pubkey_authentication = true
kbd_interactive_authentication = false
use_pam = false
allow_tcp_forwarding = "yes"
allow_udp_forwarding = "local"
allow_stream_local_forwarding = true
allow_agent_forwarding = true
gateway_ports = "clientspecified"
x11_forwarding = true
x11_display_offset = 10
x11_use_localhost = true
permit_tunnel = "point-to-point"
permit_tty = true
permit_open = ["127.0.0.1:8080", "10.0.0.*:*"]
permit_listen = ["8000", "127.0.0.1:9000"]
disable_forwarding = false
print_motd = false
accept_env = ["LANG", "LC_*"]
max_startups = "10:30:100"
max_startups_per_ip = 8
max_connections = 500
max_sessions = 10
max_auth_tries = 4
login_grace_time_secs = 60
per_source_penalty_exempt_list = ["127.0.0.1/32", "10.0.0.0/8"]
session_timeout_secs = 7200
require_post_quantum = true
ssh3_url_path = "/ssh3-term"
privsep_user = "_oxssh"

[set_env]
OXSSH_ROLE = "default"

[subsystems]
sftp = "internal-sftp"

[per_source_penalties]
enabled = true
crash_secs = 90
authfail_secs = 5
noauth_secs = 1
min_secs = 15
max_secs = 600

[[match]]
group = "sftp"
chroot_directory = "/srv/sftp/%u"
force_command = "internal-sftp"
disable_forwarding = true
permit_tty = false

[[match]]
user = ["alice"]
address = ["10.0.0.0/8", "!10.0.0.99"]
password_authentication = true
allow_udp_forwarding = "yes"
max_sessions = 20

[[match]]
user = ["!root"]
max_sessions = 5
"#;

    let cfg = ServerConfig::from_toml_str(toml_cfg).unwrap();
    cfg.validate().unwrap();
    assert_eq!(
        cfg.max_startups,
        MaxStartups {
            start: 10,
            rate: 30,
            full: 100
        }
    );

    // 1. SFTP user matches group="sftp": DisableForwarding zeroes ALL forwarding types!
    let sftp_eff = cfg.resolve_for_login("sftpuser", &["sftp"], "203.0.113.5".parse().unwrap());
    assert!(sftp_eff.login_allowed);
    assert_eq!(sftp_eff.force_command.as_deref(), Some("internal-sftp"));
    assert_eq!(
        sftp_eff.chroot_directory,
        Some(PathBuf::from("/srv/sftp/%u"))
    );
    assert!(!sftp_eff.permit_tty);
    assert_eq!(sftp_eff.allow_tcp_forwarding, AllowForwarding::No);
    assert_eq!(sftp_eff.allow_udp_forwarding, AllowForwarding::No);
    assert_eq!(sftp_eff.allow_stream_local_forwarding, AllowForwarding::No);
    assert!(!sftp_eff.allow_agent_forwarding);
    assert!(!sftp_eff.x11_forwarding);
    assert_eq!(sftp_eff.permit_tunnel, PermitTunnel::No);
    // Also matched later [[match]] user=["!root"] for max_sessions (first-match-wins didn't set it in sftp block)
    assert_eq!(sftp_eff.max_sessions, 5);

    // 2. Alice from 10.0.0.5 matches block #2 (max_sessions = 20 beats block #3's max_sessions = 5!)
    let alice_lan = cfg.resolve_for_login("alice", &["sshusers"], "10.0.0.5".parse().unwrap());
    assert!(alice_lan.login_allowed);
    assert!(alice_lan.password_authentication);
    assert_eq!(alice_lan.allow_udp_forwarding, AllowForwarding::Yes);
    assert_eq!(alice_lan.max_sessions, 20);
    assert!(alice_lan.is_penalty_exempt("10.0.0.5".parse().unwrap()));
    assert!(!alice_lan.is_penalty_exempt("198.51.100.1".parse().unwrap()));
    assert!(alice_lan.is_open_permitted("127.0.0.1", 8080));
    assert!(alice_lan.is_open_permitted("10.0.0.42", 443));
    assert!(!alice_lan.is_open_permitted("192.168.1.1", 80));
    assert!(alice_lan.is_listen_permitted(None, 8000));
    assert!(alice_lan.is_listen_permitted(Some("127.0.0.1"), 9000));
    assert!(!alice_lan.is_listen_permitted(Some("0.0.0.0"), 9000));
    assert!(alice_lan.is_env_accepted("LC_CTYPE"));
    assert!(!alice_lan.is_env_accepted("PATH"));

    // 3. Alice from negated IP 10.0.0.99 skips block #2, hits block #3 (!root -> max_sessions = 5)
    let alice_neg = cfg.resolve_for_login("alice", &["sshusers"], "10.0.0.99".parse().unwrap());
    assert!(alice_neg.login_allowed);
    assert!(!alice_neg.password_authentication);
    assert_eq!(alice_neg.allow_udp_forwarding, AllowForwarding::Local);
    assert_eq!(alice_neg.max_sessions, 5);

    // 4. Bob from 10.1.2.3 allowed via bob@10.0.0.0/8, Bob from 198.51.100.1 denied!
    assert!(
        cfg.resolve_for_login("bob", &["sshusers"], "10.1.2.3".parse().unwrap())
            .login_allowed
    );
    assert!(
        !cfg.resolve_for_login("bob", &["sshusers"], "198.51.100.1".parse().unwrap())
            .login_allowed
    );

    // 5. DenyUsers and DenyGroups beat AllowUsers/AllowGroups
    assert!(
        !cfg.resolve_for_login("mallory", &["sshusers"], "10.0.0.5".parse().unwrap())
            .login_allowed
    );
    assert!(
        !cfg.resolve_for_login(
            "alice",
            &["sshusers", "banned"],
            "10.0.0.5".parse().unwrap()
        )
        .login_allowed
    );

    // 6. Root login check
    let root_eff = cfg.resolve_for_login("root", &["wheel"], "10.0.0.5".parse().unwrap());
    assert!(root_eff.login_allowed); // prohibit-password permits pubkey login
    assert!(!root_eff.allows_password_for("root"));
    assert_eq!(root_eff.max_sessions, 10); // did NOT match `!root`

    // 7. Dump effective output
    let dump = alice_lan.dump_effective();
    assert!(dump.contains("listenaddress 0.0.0.0:2222\n"));
    assert!(dump.contains("maxstartups 10:30:100\n"));
    assert!(dump.contains("requirepostquantum yes\n"));
    assert!(dump.contains("subsystem sftp internal-sftp\n"));
}

#[test]
fn parses_openssh_sshd_config_with_match_and_include() {
    let dir = make_temp_dir("sshd");
    let dropin_dir = dir.join("sshd_config.d");
    std::fs::create_dir_all(&dropin_dir).unwrap();

    std::fs::write(
        dropin_dir.join("10-hardening.conf"),
        r#"
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
"#,
    )
    .unwrap();

    let main_path = dir.join("sshd_config");
    std::fs::write(
        &main_path,
        r#"
Include sshd_config.d/*.conf
Port 2222
ListenAddress 127.0.0.1
ListenAddress [::1]:2223
HostKey /etc/ssh/ssh_host_ed25519_key
AuthorizedKeysFile .ssh/authorized_keys
AllowTcpForwarding local
AllowAgentForwarding no
GatewayPorts clientspecified
X11Forwarding yes
X11DisplayOffset 12
PermitTunnel ethernet
MaxStartups 15:40:80
PerSourceMaxStartups 6
LoginGraceTime 1m30s
PerSourcePenalties crash:120 authfail:10 min:20 max:300 overflow:permissive
PerSourcePenaltyExemptList 127.0.0.1/32,::1/128
Subsystem sftp internal-sftp
AllowUsers ops admin root

Match Group admins Address 10.0.0.0/8,!10.0.0.1
    AllowTcpForwarding yes
    AllowAgentForwarding yes

Match !User admin
    PermitTTY no
"#,
    )
    .unwrap();

    let cfg = ServerConfig::from_sshd_config_file(&main_path).unwrap();
    cfg.validate().unwrap();

    assert_eq!(
        cfg.listen_addrs,
        vec![
            "127.0.0.1:2222".parse::<SocketAddr>().unwrap(),
            "[::1]:2223".parse::<SocketAddr>().unwrap(),
        ]
    );
    assert_eq!(cfg.permit_root_login, PermitRootLogin::No);
    assert!(!cfg.password_authentication);
    assert_eq!(cfg.max_auth_tries, 3);
    assert_eq!(cfg.login_grace_time_secs, 90);
    assert_eq!(cfg.max_startups_per_ip, 6);
    assert_eq!(cfg.per_source_penalties.crash_secs, 120);
    assert_eq!(cfg.per_source_penalties.authfail_secs, 10);
    assert_eq!(
        cfg.per_source_penalties.overflow_mode,
        PenaltyOverflowMode::Permissive
    );

    let admin_eff = cfg.resolve_for_login("admin", &["admins"], "10.0.0.5".parse().unwrap());
    assert!(admin_eff.login_allowed);
    assert_eq!(admin_eff.allow_tcp_forwarding, AllowForwarding::Yes);
    assert!(admin_eff.allow_agent_forwarding);
    assert!(admin_eff.permit_tty);

    let ops_eff = cfg.resolve_for_login("ops", &["users"], "10.0.0.5".parse().unwrap());
    assert!(ops_eff.login_allowed);
    assert_eq!(ops_eff.allow_tcp_forwarding, AllowForwarding::Local);
    assert!(!ops_eff.permit_tty); // matched `Match !User admin`

    let root_eff = cfg.resolve_for_login("root", &["wheel"], "10.0.0.5".parse().unwrap());
    assert!(!root_eff.login_allowed); // PermitRootLogin no

    let _ = std::fs::remove_dir_all(&dir);
}
