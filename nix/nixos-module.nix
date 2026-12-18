{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.oxsshd;
  cliCfg = config.programs.oxssh;
  tomlFormat = pkgs.formats.toml { };

  effectiveListenAddrs =
    if cfg.listenAddresses != null then
      cfg.listenAddresses
    else
      map (p: "[::]:${toString p}") cfg.ports;

  baseSettings = {
    listen_addrs = effectiveListenAddrs;
    udp_enabled = cfg.udpEnabled;
    tcp_enabled = cfg.tcpEnabled;
    ssh3_enabled = cfg.ssh3Enabled;
    require_post_quantum = cfg.requirePostQuantum;
    host_keys = cfg.hostKeys;
    authorized_keys_files = cfg.authorizedKeysFiles;
    permit_root_login = cfg.permitRootLogin;
    password_authentication = cfg.passwordAuthentication;
    kbd_interactive_authentication = cfg.kbdInteractiveAuthentication;
    pubkey_authentication = cfg.pubkeyAuthentication;
    allow_tcp_forwarding = cfg.allowTcpForwarding;
    allow_udp_forwarding = cfg.allowUdpForwarding;
    allow_agent_forwarding = cfg.allowAgentForwarding;
    allow_stream_local_forwarding = cfg.allowStreamLocalForwarding;
    x11_forwarding = cfg.x11Forwarding;
    session_timeout_secs = cfg.sessionTimeoutSecs;
    zero_rtt_sibling_window_ms = cfg.zeroRttSiblingWindowMs;
    zero_rtt_challenge_pool_size = cfg.zeroRttChallengePoolSize;
    permit_bulk_relay = cfg.permitBulkRelay;
    relay_custody_ram_mb = cfg.relayCustodyRamMb;
    permit_rich_transport = cfg.permitRichTransport;
    privsep_user = cfg.privsepUser;
  }
  // lib.optionalAttrs (cfg.allowUsers != [ ]) { allow_users = cfg.allowUsers; }
  // lib.optionalAttrs (cfg.denyUsers != [ ]) { deny_users = cfg.denyUsers; };

  configFile = tomlFormat.generate "oxsshd.toml" (lib.recursiveUpdate baseSettings cfg.extraSettings);

  dropinPackage = pkgs.callPackage ./dropin.nix {
    oxssh = cliCfg.package;
    openssh = pkgs.openssh;
  };
in
{
  options = {
    programs.oxssh = {
      enable = lib.mkEnableOption "OxSSH client";

      package = lib.mkOption {
        type = lib.types.package;
        default = pkgs.oxssh;
        defaultText = lib.literalExpression "pkgs.oxssh";
        description = "The OxSSH package providing oxssh and oxsshd.";
      };

      enableNixRichTransport = lib.mkEnableOption ''
        Nix 2.35 with OxAppTransport support for SSH stores. Nix probes the
        selected ssh executable and falls back to ordinary SSH when unavailable.
        Enable replaceOpenSsh to use OxSSH for both CLI and daemon operations
      '';

      replaceOpenSsh = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Expose `oxssh` as `ssh` on PATH (at higher priority than OpenSSH) and expose
          standard OpenSSH `ssh` as `ssh2`. Other OpenSSH utilities (`scp`, `sftp`,
          `ssh-keygen`, `ssh-agent`, `sshd`) remain available from `pkgs.openssh`.
        '';
      };
    };

    services.oxsshd = {
      enable = lib.mkEnableOption "OxSSH post-quantum QUIC + SSHv2 server daemon";

      package = lib.mkOption {
        type = lib.types.package;
        default = pkgs.oxssh;
        defaultText = lib.literalExpression "pkgs.oxssh";
        description = "The OxSSH package providing `oxsshd`.";
      };

      ports = lib.mkOption {
        type = lib.types.listOf lib.types.port;
        default = [ 22 ];
        description = "TCP and UDP ports `oxsshd` listens on (and opens in the firewall when `openFirewall` is true).";
      };

      listenAddresses = lib.mkOption {
        type = lib.types.nullOr (lib.types.listOf lib.types.str);
        default = null;
        example = [ "[::]:22" ];
        description = "Explicit socket addresses (`host:port`) to bind. When null, derived from `ports` as `[::]:<port>`.";
      };

      udpEnabled = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable native OxSSH QUIC (`oxssh/1`) over UDP.";
      };

      tcpEnabled = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable standard SSHv2 and QMUX over TCP on the same port.";
      };

      ssh3Enabled = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable SSH3 over HTTP/3 (`h3` ALPN) listener on the server (disabled by default).";
      };

      requirePostQuantum = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Require post-quantum hybrid key exchange (ML-KEM / sntrup761) on both QUIC TLS 1.3 and SSHv2.";
      };

      permitRootLogin = lib.mkOption {
        type = lib.types.enum [
          "no"
          "prohibit-password"
          "forced-commands-only"
          "yes"
        ];
        default = "no";
        description = "Whether root login is permitted.";
      };

      passwordAuthentication = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow password authentication (disabled by default; pubkey-only).";
      };

      kbdInteractiveAuthentication = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow keyboard-interactive authentication (disabled by default; pubkey-only).";
      };

      pubkeyAuthentication = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Allow public-key authentication.";
      };

      hostKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ "/etc/ssh/ssh_host_ed25519_key" ];
        description = "Host private key paths. Reusing `/etc/ssh/ssh_host_ed25519_key` preserves existing `known_hosts` entries.";
      };

      authorizedKeysFiles = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [
          "/etc/ssh/authorized_keys.d/%u"
          "%h/.ssh/authorized_keys"
        ];
        description = "Authorized keys lookup locations (supports `%u` and `%h`).";
      };

      allowUsers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Optional allowlist of user patterns.";
      };

      denyUsers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Optional denylist of user patterns.";
      };

      allowTcpForwarding = lib.mkOption {
        type = lib.types.enum [
          "yes"
          "no"
          "local"
          "remote"
        ];
        default = "yes";
        description = "TCP port forwarding policy.";
      };

      allowUdpForwarding = lib.mkOption {
        type = lib.types.enum [
          "yes"
          "no"
          "local"
          "remote"
        ];
        default = "yes";
        description = "UDP port forwarding policy.";
      };

      allowAgentForwarding = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Allow SSH agent forwarding.";
      };

      allowStreamLocalForwarding = lib.mkOption {
        type = lib.types.enum [
          "yes"
          "no"
          "local"
          "remote"
        ];
        default = "yes";
        description = "Unix domain socket forwarding policy.";
      };

      x11Forwarding = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow X11 forwarding.";
      };

      sessionTimeoutSecs = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 0;
        description = "Idle timeout in seconds for detached persistent sessions (`0` disables expiry).";
      };

      zeroRttSiblingWindowMs = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 2000;
        description = "Window in milliseconds for multi-path 0-RTT sibling handshakes sharing one challenge.";
      };

      zeroRttChallengePoolSize = lib.mkOption {
        type = lib.types.ints.positive;
        default = 16;
        description = "Per-client forward-secret 0-RTT challenge pool size.";
      };

      permitBulkRelay = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow authenticated clients to use this host as an opt-in TrustedProxyJump custody bulk relay (disabled by default).";
      };

      relayCustodyRamMb = lib.mkOption {
        type = lib.types.ints.positive;
        default = 16;
        description = "Maximum per-transfer custody RAM budget in MiB when `permitBulkRelay` is enabled.";
      };

      permitRichTransport = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Allow authenticated clients to negotiate `OxAppTransport v1` rich bulk transport (`SPLICE` / `Deliver`).";
      };

      privsepUser = lib.mkOption {
        type = lib.types.str;
        default = "_oxssh";
        description = "Unprivileged system user for privilege separation.";
      };

      openFirewall = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Open configured TCP and UDP ports in `networking.firewall`.";
      };

      extraSettings = lib.mkOption {
        type = tomlFormat.type;
        default = { };
        description = "Additional TOML settings merged into `/etc/oxssh/oxsshd.toml`.";
      };
    };
  };

  config = lib.mkMerge [
    (lib.mkIf cliCfg.enable {
      environment.systemPackages =
        if cliCfg.replaceOpenSsh then [ dropinPackage ] else [ cliCfg.package ];

      # Ensure `nix-daemon` invokes OxSSH `ssh` ahead of OpenSSH `ssh` so
      # daemon-side `nix copy` / remote builds use OxSSH rich transport too.
      systemd.services.nix-daemon.path = lib.mkIf cliCfg.replaceOpenSsh (lib.mkBefore [ dropinPackage ]);
    })

    (lib.mkIf (cliCfg.enable && cliCfg.enableNixRichTransport) {
      nix.package = (pkgs.extend (import ./nix-oxssh-overlay.nix)).nix-oxssh;
    })

    (lib.mkIf cfg.enable {
      users.groups.${cfg.privsepUser} = { };
      users.users.${cfg.privsepUser} = {
        isSystemUser = true;
        group = cfg.privsepUser;
        description = "OxSSH privilege separation user";
        home = "/var/empty";
      };

      environment.etc."oxssh/oxsshd.toml".source = configFile;

      networking.firewall = lib.mkIf cfg.openFirewall {
        allowedTCPPorts = lib.optionals cfg.tcpEnabled cfg.ports;
        allowedUDPPorts = lib.optionals cfg.udpEnabled cfg.ports;
      };

      systemd.services.oxsshd = {
        description = "OxSSH post-quantum QUIC + SSHv2 daemon";
        wantedBy = [ "multi-user.target" ];
        after = [
          "network.target"
          "sshd-keygen.service"
        ];
        wants = [ "sshd-keygen.service" ];

        preStart = ''
          mkdir -p /etc/ssh
          umask 077
          for dir in /var/lib/oxssh /run/oxssh /run/oxssh/sessions; do
            if [ -L "$dir" ] || { [ -e "$dir" ] && [ ! -O "$dir" ]; }; then
              echo "Refusing symlink or foreign owner at $dir" >&2
              exit 1
            fi
            mkdir -p "$dir"
            chmod 0700 "$dir"
          done
          ${lib.optionalString (builtins.elem "/etc/ssh/ssh_host_ed25519_key" cfg.hostKeys) ''
            if [ ! -f /etc/ssh/ssh_host_ed25519_key ]; then
              ${pkgs.openssh}/bin/ssh-keygen -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key
            fi
          ''}
        '';

        serviceConfig = {
          Type = "exec";
          NotifyAccess = "main";
          ExecStart = "${cfg.package}/bin/oxsshd -D -e -f /etc/oxssh/oxsshd.toml --data-dir /var/lib/oxssh --sessions-dir /run/oxssh/sessions";
          ExecReload = "${pkgs.coreutils}/bin/kill -HUP $MAINPID";
          Restart = "on-failure";
          RestartSec = "2s";
          # Only signal the listener daemon on stop/restart so detached --session-holder
          # user processes stay alive across daemon restarts and NixOS switches.
          KillMode = "process";
          LimitNOFILE = 65536;
          Environment = [
            "PATH=/run/wrappers/bin:/run/current-system/sw/bin:/usr/bin:/bin"
            "RUST_LOG=info"
          ];
        };
      };
    })
  ];
}
