/// Value completion category for a client or server configuration option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigValueKind {
    /// Free-form string, hostname, port, duration, or expression.
    FreeText,
    /// OpenSSH boolean (`yes` / `no`).
    Bool,
    /// Fixed set of canonical enum values.
    Enum(&'static [&'static str]),
    /// Filesystem path.
    File,
    /// Filesystem path or `none`.
    FileOrNone,
    /// Directory path or `none`.
    DirOrNone,
    /// SSH host alias or hostname.
    Host,
    /// SSH host alias/hostname or `none`.
    HostOrNone,
    /// Fixed keyword values or a filesystem path (e.g. `ForwardAgent`, `IdentityAgent`).
    ValuesOrFile(&'static [&'static str]),
    /// SSH cipher algorithm list.
    Ciphers,
    /// SSH MAC algorithm list.
    Macs,
    /// SSH KEX algorithm list.
    KexAlgorithms,
    /// SSH host key / public key signature algorithm list.
    KeyAlgorithms,
}

/// Declarative specification for a single supported `ssh_config` / `-o` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigOptionSpec {
    /// Canonical PascalCase option name (case-insensitive in OpenSSH / OxSSH).
    pub name: &'static str,
    /// Value completion category.
    pub value_kind: ConfigValueKind,
    /// Short human-readable description for shell completions.
    pub description: &'static str,
    /// True for OpenSSH compatibility directives stored in `compat_options`.
    pub is_compat: bool,
}

/// Authoritative single-source-of-truth table of every client `ssh_config` / `-o` option
/// recognized by OxSSH (used by both the config parser and shell completion generators).
#[rustfmt::skip]
pub const CLIENT_CONFIG_OPTIONS: &[ConfigOptionSpec] = &[
    // ---- Primary OpenSSH client directives ----
    ConfigOptionSpec { name: "AddKeysToAgent", value_kind: ConfigValueKind::Enum(&["no", "yes", "ask", "confirm"]), description: "Automatically add keys to SSH agent", is_compat: false },
    ConfigOptionSpec { name: "AddressFamily", value_kind: ConfigValueKind::Enum(&["any", "inet", "inet6"]), description: "Address family to use (any, inet, inet6)", is_compat: false },
    ConfigOptionSpec { name: "BatchMode", value_kind: ConfigValueKind::Bool, description: "Disable interactive passphrase/password prompts", is_compat: false },
    ConfigOptionSpec { name: "BindAddress", value_kind: ConfigValueKind::FreeText, description: "Local address to bind outgoing connections", is_compat: false },
    ConfigOptionSpec { name: "BindInterface", value_kind: ConfigValueKind::FreeText, description: "Local network interface for outgoing connections", is_compat: false },
    ConfigOptionSpec { name: "CanonicalDomains", value_kind: ConfigValueKind::FreeText, description: "Domains to search when canonicalizing hostnames", is_compat: false },
    ConfigOptionSpec { name: "CanonicalizeFallbackLocal", value_kind: ConfigValueKind::Bool, description: "Fall back to system resolver if canonicalization fails", is_compat: false },
    ConfigOptionSpec { name: "CanonicalizeHostname", value_kind: ConfigValueKind::Enum(&["no", "yes", "always"]), description: "Hostname canonicalization mode", is_compat: false },
    ConfigOptionSpec { name: "CanonicalizeMaxDots", value_kind: ConfigValueKind::FreeText, description: "Max dots in hostname before skipping canonicalization", is_compat: false },
    ConfigOptionSpec { name: "CertificateFile", value_kind: ConfigValueKind::FileOrNone, description: "User certificate file for authentication", is_compat: false },
    ConfigOptionSpec { name: "ChallengeResponseAuthentication", value_kind: ConfigValueKind::Bool, description: "Alias for KbdInteractiveAuthentication", is_compat: false },
    ConfigOptionSpec { name: "ClearAllForwardings", value_kind: ConfigValueKind::Bool, description: "Clear all configured port/socket forwardings", is_compat: false },
    ConfigOptionSpec { name: "Compression", value_kind: ConfigValueKind::Bool, description: "Enable connection compression", is_compat: false },
    ConfigOptionSpec { name: "ConnectTimeout", value_kind: ConfigValueKind::FreeText, description: "Connection timeout in seconds", is_compat: false },
    ConfigOptionSpec { name: "ConnectionAttempts", value_kind: ConfigValueKind::FreeText, description: "Number of connection attempts before failing", is_compat: false },
    ConfigOptionSpec { name: "ControlMaster", value_kind: ConfigValueKind::Enum(&["no", "yes", "ask", "auto", "autoask"]), description: "Enable connection sharing over a single transport", is_compat: false },
    ConfigOptionSpec { name: "ControlPath", value_kind: ConfigValueKind::FileOrNone, description: "Control socket path for connection sharing", is_compat: false },
    ConfigOptionSpec { name: "ControlPersist", value_kind: ConfigValueKind::Enum(&["no", "yes"]), description: "Keep ControlMaster running in background", is_compat: false },
    ConfigOptionSpec { name: "DynamicForward", value_kind: ConfigValueKind::FreeText, description: "Local SOCKS5 dynamic port forwarding", is_compat: false },
    ConfigOptionSpec { name: "EscapeChar", value_kind: ConfigValueKind::Enum(&["~", "none"]), description: "Session escape character", is_compat: false },
    ConfigOptionSpec { name: "ExitOnForwardFailure", value_kind: ConfigValueKind::Bool, description: "Terminate connection if any forwarding fails", is_compat: false },
    ConfigOptionSpec { name: "ForkAfterAuthentication", value_kind: ConfigValueKind::Bool, description: "Go to background after authentication", is_compat: false },
    ConfigOptionSpec { name: "ForwardAgent", value_kind: ConfigValueKind::ValuesOrFile(&["yes", "no"]), description: "Forward local authentication agent connection", is_compat: false },
    ConfigOptionSpec { name: "ForwardX11", value_kind: ConfigValueKind::Bool, description: "Redirect X11 connections over the secure channel", is_compat: false },
    ConfigOptionSpec { name: "ForwardX11Timeout", value_kind: ConfigValueKind::FreeText, description: "Timeout for untrusted X11 forwarding", is_compat: false },
    ConfigOptionSpec { name: "ForwardX11Trusted", value_kind: ConfigValueKind::Bool, description: "Grant remote X11 clients full display access", is_compat: false },
    ConfigOptionSpec { name: "GatewayPorts", value_kind: ConfigValueKind::Bool, description: "Allow remote hosts to connect to forwarded ports", is_compat: false },
    ConfigOptionSpec { name: "GlobalKnownHostsFile", value_kind: ConfigValueKind::FileOrNone, description: "Global known_hosts database file(s)", is_compat: false },
    ConfigOptionSpec { name: "HashKnownHosts", value_kind: ConfigValueKind::Bool, description: "Hash hostnames when adding to known_hosts", is_compat: false },
    ConfigOptionSpec { name: "HostKeyAlias", value_kind: ConfigValueKind::FreeText, description: "Alias used instead of hostname in known_hosts", is_compat: false },
    ConfigOptionSpec { name: "HostName", value_kind: ConfigValueKind::Host, description: "Real remote hostname or IP address to connect to", is_compat: false },
    ConfigOptionSpec { name: "IdentitiesOnly", value_kind: ConfigValueKind::Bool, description: "Use only explicitly configured identity files", is_compat: false },
    ConfigOptionSpec { name: "IdentityAgent", value_kind: ConfigValueKind::ValuesOrFile(&["none", "SSH_AUTH_SOCK"]), description: "Unix socket path for SSH authentication agent", is_compat: false },
    ConfigOptionSpec { name: "IdentityFile", value_kind: ConfigValueKind::FileOrNone, description: "Private key identity file", is_compat: false },
    ConfigOptionSpec { name: "IgnoreUnknown", value_kind: ConfigValueKind::FreeText, description: "Pattern list of unknown options to ignore", is_compat: false },
    ConfigOptionSpec { name: "KbdInteractiveAuthentication", value_kind: ConfigValueKind::Bool, description: "Allow keyboard-interactive authentication", is_compat: false },
    ConfigOptionSpec { name: "LocalCommand", value_kind: ConfigValueKind::FreeText, description: "Command to run locally after connecting", is_compat: false },
    ConfigOptionSpec { name: "LocalForward", value_kind: ConfigValueKind::FreeText, description: "Forward local TCP/Unix port to remote target", is_compat: false },
    ConfigOptionSpec { name: "LogLevel", value_kind: ConfigValueKind::Enum(&["QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"]), description: "Client logging verbosity level", is_compat: false },
    ConfigOptionSpec { name: "ObscureKeystrokeTiming", value_kind: ConfigValueKind::Enum(&["yes", "no"]), description: "Obfuscate interactive keystroke timing with chaff", is_compat: false },
    ConfigOptionSpec { name: "PasswordAuthentication", value_kind: ConfigValueKind::Bool, description: "Allow password authentication", is_compat: false },
    ConfigOptionSpec { name: "PermitLocalCommand", value_kind: ConfigValueKind::Bool, description: "Allow executing LocalCommand", is_compat: false },
    ConfigOptionSpec { name: "Port", value_kind: ConfigValueKind::FreeText, description: "Remote TCP/SSH port number", is_compat: false },
    ConfigOptionSpec { name: "ProxyCommand", value_kind: ConfigValueKind::FreeText, description: "Stdio proxy command used to reach the server", is_compat: false },
    ConfigOptionSpec { name: "ProxyJump", value_kind: ConfigValueKind::HostOrNone, description: "Comma-separated jump host(s) to tunnel through", is_compat: false },
    ConfigOptionSpec { name: "PubkeyAuthentication", value_kind: ConfigValueKind::Enum(&["yes", "no", "unbound", "host-bound"]), description: "Public key authentication mode", is_compat: false },
    ConfigOptionSpec { name: "RefuseConnection", value_kind: ConfigValueKind::Bool, description: "Refuse connections matching this host block", is_compat: false },
    ConfigOptionSpec { name: "RemoteCommand", value_kind: ConfigValueKind::FreeText, description: "Command to execute on the remote host", is_compat: false },
    ConfigOptionSpec { name: "RemoteForward", value_kind: ConfigValueKind::FreeText, description: "Forward remote TCP/Unix port to local target", is_compat: false },
    ConfigOptionSpec { name: "RequestTTY", value_kind: ConfigValueKind::Enum(&["auto", "yes", "no", "force"]), description: "Pseudo-terminal allocation policy", is_compat: false },
    ConfigOptionSpec { name: "SendEnv", value_kind: ConfigValueKind::FreeText, description: "Local environment variable patterns to send", is_compat: false },
    ConfigOptionSpec { name: "ServerAliveCountMax", value_kind: ConfigValueKind::FreeText, description: "Max missed keepalives before disconnecting", is_compat: false },
    ConfigOptionSpec { name: "ServerAliveInterval", value_kind: ConfigValueKind::FreeText, description: "Keepalive probe interval in seconds", is_compat: false },
    ConfigOptionSpec { name: "SessionType", value_kind: ConfigValueKind::Enum(&["default", "none", "subsystem"]), description: "Remote session type", is_compat: false },
    ConfigOptionSpec { name: "SetEnv", value_kind: ConfigValueKind::FreeText, description: "Explicit NAME=VALUE environment variables to send", is_compat: false },
    ConfigOptionSpec { name: "StdinNull", value_kind: ConfigValueKind::Bool, description: "Redirect standard input from /dev/null", is_compat: false },
    ConfigOptionSpec { name: "StreamLocalBindMask", value_kind: ConfigValueKind::FreeText, description: "Octal umask for forwarded Unix domain sockets", is_compat: false },
    ConfigOptionSpec { name: "StreamLocalBindUnlink", value_kind: ConfigValueKind::Bool, description: "Unlink existing Unix socket before forwarding", is_compat: false },
    ConfigOptionSpec { name: "StrictHostKeyChecking", value_kind: ConfigValueKind::Enum(&["ask", "accept-new", "yes", "no", "off"]), description: "Host key verification policy", is_compat: false },
    ConfigOptionSpec { name: "Tag", value_kind: ConfigValueKind::FreeText, description: "Tag name for Match tagged configuration blocks", is_compat: false },
    ConfigOptionSpec { name: "Tunnel", value_kind: ConfigValueKind::Enum(&["no", "yes", "point-to-point", "ethernet"]), description: "TUN/TAP VPN device forwarding mode", is_compat: false },
    ConfigOptionSpec { name: "TunnelDevice", value_kind: ConfigValueKind::FreeText, description: "Local and remote tunnel device numbers", is_compat: false },
    ConfigOptionSpec { name: "User", value_kind: ConfigValueKind::FreeText, description: "Remote login username", is_compat: false },
    ConfigOptionSpec { name: "UserKnownHostsFile", value_kind: ConfigValueKind::FileOrNone, description: "User known_hosts database file(s)", is_compat: false },
    ConfigOptionSpec { name: "XAuthLocation", value_kind: ConfigValueKind::File, description: "Full path to the xauth program", is_compat: false },

    // ---- OxSSH extension directives ----
    ConfigOptionSpec { name: "AltHostName", value_kind: ConfigValueKind::Host, description: "Additional target endpoint dialed in parallel", is_compat: false },
    ConfigOptionSpec { name: "SftpBulk", value_kind: ConfigValueKind::Enum(&["auto", "yes", "no"]), description: "Use negotiated SFTP range transfers over QUIC", is_compat: false },
    ConfigOptionSpec { name: "BulkRamMb", value_kind: ConfigValueKind::FreeText, description: "Per-transfer bulk receive RAM budget in MiB", is_compat: false },
    ConfigOptionSpec { name: "HostNames", value_kind: ConfigValueKind::Host, description: "Additional comma-separated target endpoints", is_compat: false },
    ConfigOptionSpec { name: "Multipath", value_kind: ConfigValueKind::Enum(&["auto", "no", "fastest", "split"]), description: "Multi-path QUIC bonding policy", is_compat: false },
    ConfigOptionSpec { name: "NestedTerminalPassthrough", value_kind: ConfigValueKind::Bool, description: "Allow nested terminal protocol passthrough", is_compat: false },
    ConfigOptionSpec { name: "PersistSession", value_kind: ConfigValueKind::Bool, description: "Keep remote session alive across disconnects", is_compat: false },
    ConfigOptionSpec { name: "PredictThresholdMs", value_kind: ConfigValueKind::FreeText, description: "RTT threshold in ms for PredictiveEcho auto", is_compat: false },
    ConfigOptionSpec { name: "PredictUnderline", value_kind: ConfigValueKind::Bool, description: "Underline unconfirmed predicted keystrokes", is_compat: false },
    ConfigOptionSpec { name: "PredictiveEcho", value_kind: ConfigValueKind::Enum(&["no", "auto", "yes"]), description: "Speculative local echo prediction mode", is_compat: false },
    ConfigOptionSpec { name: "QuicPort", value_kind: ConfigValueKind::FreeText, description: "UDP/QUIC destination port (defaults to Port)", is_compat: false },
    ConfigOptionSpec { name: "RedundancyMode", value_kind: ConfigValueKind::Enum(&["auto", "0", "1", "2", "3"]), description: "Adaptive packet duplication redundancy", is_compat: false },
    ConfigOptionSpec { name: "RequirePostQuantum", value_kind: ConfigValueKind::Bool, description: "Require post-quantum hybrid key exchange", is_compat: false },
    ConfigOptionSpec { name: "RestoreSession", value_kind: ConfigValueKind::Enum(&["auto", "none"]), description: "Persistent session ID or name to reattach", is_compat: false },
    ConfigOptionSpec { name: "RichTransportFd", value_kind: ConfigValueKind::FreeText, description: "Inherited Unix socket fd (>= 3) for OxAppTransport v1", is_compat: false },
    ConfigOptionSpec { name: "ScreenDiff", value_kind: ConfigValueKind::Enum(&["no", "auto", "yes"]), description: "Virtual terminal screen-diff sync mode", is_compat: false },
    ConfigOptionSpec { name: "ShellAssist", value_kind: ConfigValueKind::Bool, description: "Enable local shell readline/completion assist", is_compat: false },
    ConfigOptionSpec { name: "ShellAssistMaxHistory", value_kind: ConfigValueKind::FreeText, description: "Maximum shell history entries synced", is_compat: false },
    ConfigOptionSpec { name: "TcpCompanion", value_kind: ConfigValueKind::Enum(&["auto", "yes", "no"]), description: "TCP QMUX companion and UDP-blocked failover mode", is_compat: false },
    ConfigOptionSpec { name: "TransportMode", value_kind: ConfigValueKind::Enum(&["auto", "quic", "ssh3", "ssh2", "udpmux"]), description: "Transport protocol selection", is_compat: false },
    ConfigOptionSpec { name: "TrustedProxyJump", value_kind: ConfigValueKind::FreeText, description: "Opt-in trusted ProxyJump host pattern for hop-by-hop bulk custody relay", is_compat: false },
    ConfigOptionSpec { name: "UdpLocalForward", value_kind: ConfigValueKind::FreeText, description: "Forward local UDP port to remote target", is_compat: false },
    ConfigOptionSpec { name: "UdpMuxLinks", value_kind: ConfigValueKind::FreeText, description: "Number of parallel UDP mux links", is_compat: false },
    ConfigOptionSpec { name: "UdpRemoteForward", value_kind: ConfigValueKind::FreeText, description: "Forward remote UDP port to local target", is_compat: false },
    ConfigOptionSpec { name: "UrlPath", value_kind: ConfigValueKind::FreeText, description: "SSH3 HTTP/3 endpoint URL path", is_compat: false },
    ConfigOptionSpec { name: "ZeroRtt", value_kind: ConfigValueKind::Bool, description: "Enable 0-RTT fast reconnect", is_compat: false },

    // ---- OpenSSH compatibility directives ----
    ConfigOptionSpec { name: "CASignatureAlgorithms", value_kind: ConfigValueKind::KeyAlgorithms, description: "Allowed CA signature algorithms", is_compat: true },
    ConfigOptionSpec { name: "CanonicalizePermittedCNAMEs", value_kind: ConfigValueKind::FreeText, description: "Permitted CNAME canonicalization rules", is_compat: true },
    ConfigOptionSpec { name: "ChannelTimeout", value_kind: ConfigValueKind::FreeText, description: "Idle timeout for open channels", is_compat: true },
    ConfigOptionSpec { name: "CheckHostIP", value_kind: ConfigValueKind::Bool, description: "Check host IP address in known_hosts", is_compat: true },
    ConfigOptionSpec { name: "Ciphers", value_kind: ConfigValueKind::Ciphers, description: "Allowed symmetric cipher algorithms", is_compat: true },
    ConfigOptionSpec { name: "EnableEscapeCommandline", value_kind: ConfigValueKind::Bool, description: "Enable OpenSSH's escape command line", is_compat: true },
    ConfigOptionSpec { name: "LogVerbose", value_kind: ConfigValueKind::FreeText, description: "Verbose log source patterns", is_compat: true },
    ConfigOptionSpec { name: "KbdInteractiveDevices", value_kind: ConfigValueKind::FreeText, description: "Keyboard interactive devices", is_compat: true },
    ConfigOptionSpec { name: "HostbasedKeyTypes", value_kind: ConfigValueKind::KeyAlgorithms, description: "Alias for HostbasedAcceptedAlgorithms", is_compat: true },
    ConfigOptionSpec { name: "EnableSSHKeysign", value_kind: ConfigValueKind::Bool, description: "Enable ssh-keysign helper for hostbased auth", is_compat: true },
    ConfigOptionSpec { name: "FingerprintHash", value_kind: ConfigValueKind::Enum(&["sha256", "md5"]), description: "Hash algorithm for key fingerprints", is_compat: true },
    ConfigOptionSpec { name: "GSSAPIAuthentication", value_kind: ConfigValueKind::Bool, description: "Allow GSSAPI authentication", is_compat: true },
    ConfigOptionSpec { name: "GSSAPIDelegateCredentials", value_kind: ConfigValueKind::Bool, description: "Forward GSSAPI credentials to server", is_compat: true },
    ConfigOptionSpec { name: "GSSAPIKeyExchange", value_kind: ConfigValueKind::Bool, description: "Allow GSSAPI key exchange", is_compat: true },
    ConfigOptionSpec { name: "GSSAPIRenewalForcesRekey", value_kind: ConfigValueKind::Bool, description: "Force rekey on GSSAPI credential renewal", is_compat: true },
    ConfigOptionSpec { name: "GSSAPITrustDns", value_kind: ConfigValueKind::Bool, description: "Trust DNS canonicalization for GSSAPI", is_compat: true },
    ConfigOptionSpec { name: "HostKeyAlgorithms", value_kind: ConfigValueKind::KeyAlgorithms, description: "Allowed server host key algorithms", is_compat: true },
    ConfigOptionSpec { name: "HostbasedAcceptedAlgorithms", value_kind: ConfigValueKind::KeyAlgorithms, description: "Accepted algorithms for hostbased auth", is_compat: true },
    ConfigOptionSpec { name: "HostbasedAuthentication", value_kind: ConfigValueKind::Bool, description: "Allow host-based authentication", is_compat: true },
    ConfigOptionSpec { name: "IPQoS", value_kind: ConfigValueKind::Enum(&["af11", "af12", "af13", "af21", "af22", "af23", "af31", "af32", "af33", "af41", "af42", "af43", "cs0", "cs1", "cs2", "cs3", "cs4", "cs5", "cs6", "cs7", "ef", "le", "lowdelay", "throughput", "reliability", "none"]), description: "IPv4 TOS / DSCP class for traffic", is_compat: true },
    ConfigOptionSpec { name: "KexAlgorithms", value_kind: ConfigValueKind::KexAlgorithms, description: "Allowed key exchange algorithms", is_compat: true },
    ConfigOptionSpec { name: "KnownHostsCommand", value_kind: ConfigValueKind::FreeText, description: "Command to obtain host keys", is_compat: true },
    ConfigOptionSpec { name: "MACs", value_kind: ConfigValueKind::Macs, description: "Allowed message authentication code algorithms", is_compat: true },
    ConfigOptionSpec { name: "NoHostAuthenticationForLocalhost", value_kind: ConfigValueKind::Bool, description: "Disable host key check for localhost", is_compat: true },
    ConfigOptionSpec { name: "NumberOfPasswordPrompts", value_kind: ConfigValueKind::FreeText, description: "Number of password authentication prompts", is_compat: true },
    ConfigOptionSpec { name: "PKCS11Provider", value_kind: ConfigValueKind::File, description: "PKCS#11 shared library path", is_compat: true },
    ConfigOptionSpec { name: "PermitRemoteOpen", value_kind: ConfigValueKind::FreeText, description: "Allowed remote forwarding destinations", is_compat: true },
    ConfigOptionSpec { name: "PreferredAuthentications", value_kind: ConfigValueKind::FreeText, description: "Preferred authentication method order", is_compat: true },
    ConfigOptionSpec { name: "Protocol", value_kind: ConfigValueKind::Enum(&["2"]), description: "SSH protocol version (2)", is_compat: true },
    ConfigOptionSpec { name: "ProxyUseFdpass", value_kind: ConfigValueKind::Bool, description: "Pass connected socket FD from ProxyCommand", is_compat: true },
    ConfigOptionSpec { name: "PubkeyAcceptedAlgorithms", value_kind: ConfigValueKind::KeyAlgorithms, description: "Accepted public key signature algorithms", is_compat: true },
    ConfigOptionSpec { name: "PubkeyAcceptedKeyTypes", value_kind: ConfigValueKind::KeyAlgorithms, description: "Alias for PubkeyAcceptedAlgorithms", is_compat: true },
    ConfigOptionSpec { name: "RekeyLimit", value_kind: ConfigValueKind::FreeText, description: "Maximum data/time before session rekey", is_compat: true },
    ConfigOptionSpec { name: "RequiredRSASize", value_kind: ConfigValueKind::FreeText, description: "Minimum RSA key size in bits", is_compat: true },
    ConfigOptionSpec { name: "RevokedHostKeys", value_kind: ConfigValueKind::File, description: "Revoked host keys file", is_compat: true },
    ConfigOptionSpec { name: "SecurityKeyProvider", value_kind: ConfigValueKind::File, description: "FIDO/U2F security key provider library", is_compat: true },
    ConfigOptionSpec { name: "SyslogFacility", value_kind: ConfigValueKind::Enum(&["DAEMON", "USER", "AUTH", "LOCAL0", "LOCAL1", "LOCAL2", "LOCAL3", "LOCAL4", "LOCAL5", "LOCAL6", "LOCAL7"]), description: "Syslog facility code for logging", is_compat: true },
    ConfigOptionSpec { name: "TCPKeepAlive", value_kind: ConfigValueKind::Bool, description: "Send OS-level TCP keepalive probes", is_compat: true },
    ConfigOptionSpec { name: "UpdateHostKeys", value_kind: ConfigValueKind::Enum(&["yes", "no", "ask"]), description: "Learn additional server host keys automatically", is_compat: true },
    ConfigOptionSpec { name: "UseKeychain", value_kind: ConfigValueKind::Bool, description: "Use macOS Keychain for key passphrases", is_compat: true },
    ConfigOptionSpec { name: "UseRoaming", value_kind: ConfigValueKind::Bool, description: "Legacy OpenSSH roaming option (no-op)", is_compat: true },
    ConfigOptionSpec { name: "VerifyHostKeyDNS", value_kind: ConfigValueKind::Enum(&["yes", "no", "ask"]), description: "Verify host key using DNS SSHFP records", is_compat: true },
    ConfigOptionSpec { name: "VisualHostKey", value_kind: ConfigValueKind::Bool, description: "Display ASCII art of remote host key", is_compat: true },
    ConfigOptionSpec { name: "WarnWeakCrypto", value_kind: ConfigValueKind::Bool, description: "Warn when negotiating weak algorithms", is_compat: true },
];
