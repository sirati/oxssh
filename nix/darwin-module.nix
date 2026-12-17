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
    allow_tcp_forwarding = "yes";
    allow_udp_forwarding = "yes";
    allow_agent_forwarding = true;
    allow_stream_local_forwarding = "yes";
    session_timeout_secs = cfg.sessionTimeoutSecs;
    zero_rtt_sibling_window_ms = cfg.zeroRttSiblingWindowMs;
    zero_rtt_challenge_pool_size = cfg.zeroRttChallengePoolSize;
    permit_bulk_relay = cfg.permitBulkRelay;
    relay_custody_ram_mb = cfg.relayCustodyRamMb;
    permit_rich_transport = cfg.permitRichTransport;
  }
  // lib.optionalAttrs (cfg.allowUsers != [ ]) { allow_users = cfg.allowUsers; };

  configFile = tomlFormat.generate "oxsshd.toml" (lib.recursiveUpdate baseSettings cfg.extraSettings);

  dropinPackage = pkgs.callPackage ./dropin.nix {
    oxssh = cliCfg.package;
    openssh = null;
    opensshBin = "/usr/bin/ssh";
  };
in
{
  options = {
    programs.oxssh = {
      enable = lib.mkEnableOption "OxSSH client on macOS";

      package = lib.mkOption {
        type = lib.types.package;
        default = pkgs.oxssh;
        defaultText = lib.literalExpression "pkgs.oxssh";
        description = "The OxSSH package providing oxssh and oxsshd.";
      };

      replaceOpenSsh = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Expose `oxssh` as `ssh` on PATH and Apple OpenSSH `/usr/bin/ssh` as `ssh2`.";
      };
    };

    services.oxsshd = {
      enable = lib.mkEnableOption "OxSSH daemon on macOS via launchd";

      package = lib.mkOption {
        type = lib.types.package;
        default = pkgs.oxssh;
        defaultText = lib.literalExpression "pkgs.oxssh";
        description = "The OxSSH package providing `oxsshd`.";
      };

      user = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "When set, runs `oxsshd --single-user --no-privsep` as this user; when null, runs as root.";
      };

      ports = lib.mkOption {
        type = lib.types.listOf lib.types.port;
        default = [ 2323 ];
        description = "TCP and UDP ports `oxsshd` listens on.";
      };

      listenAddresses = lib.mkOption {
        type = lib.types.nullOr (lib.types.listOf lib.types.str);
        default = null;
        description = "Explicit socket addresses (`host:port`) to bind.";
      };

      udpEnabled = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable native OxSSH QUIC (`oxssh/1`) over UDP.";
      };

      tcpEnabled = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable standard SSHv2 and QMUX over TCP.";
      };

      ssh3Enabled = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Enable SSH3 over HTTP/3 listener (disabled by default).";
      };

      requirePostQuantum = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Require post-quantum hybrid key exchange.";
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
        description = "Allow password authentication.";
      };

      kbdInteractiveAuthentication = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow keyboard-interactive authentication.";
      };

      pubkeyAuthentication = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Allow public-key authentication.";
      };

      hostKeys = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ "/var/lib/oxssh/ssh_host_ed25519_key" ];
        description = "Host private key paths.";
      };

      authorizedKeysFiles = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ "%h/.ssh/authorized_keys" ];
        description = "Authorized keys lookup locations.";
      };

      allowUsers = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Optional allowlist of user patterns.";
      };

      dataDir = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/oxssh";
        description = "Persistent state directory for host key / stateless reset key.";
      };

      sessionsDir = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/oxssh/sessions";
        description = "Detached session-holder IPC socket directory.";
      };

      sessionTimeoutSecs = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 0;
        description = "Idle timeout in seconds for detached persistent sessions (`0` disables expiry).";
      };

      zeroRttSiblingWindowMs = lib.mkOption {
        type = lib.types.ints.unsigned;
        default = 2000;
        description = "Window in milliseconds for multi-path 0-RTT sibling handshakes.";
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

      extraSettings = lib.mkOption {
        type = tomlFormat.type;
        default = { };
        description = "Additional TOML settings merged into `oxsshd.toml`.";
      };
    };
  };

  config = lib.mkMerge [
    (lib.mkIf cliCfg.enable {
      environment.systemPackages =
        if cliCfg.replaceOpenSsh then [ dropinPackage ] else [ cliCfg.package ];
      environment.pathsToLink = [
        "/share/bash-completion"
        "/share/fish"
      ];
    })

    (lib.mkIf cfg.enable {
      environment.etc."oxssh/oxsshd.toml".source = configFile;

      launchd.daemons.oxsshd = {
        serviceConfig = {
          Label = "org.oxssh.oxsshd";
          ProgramArguments =
            [
              "${cfg.package}/bin/oxsshd"
              "-D"
              "-e"
              "-f"
              "/etc/oxssh/oxsshd.toml"
              "--data-dir"
              cfg.dataDir
              "--sessions-dir"
              cfg.sessionsDir
            ]
            ++ lib.optionals (cfg.user != null) [
              "--single-user"
              "--no-privsep"
            ];
          RunAtLoad = true;
          KeepAlive = true;
          # Keep detached `--session-holder` child processes alive across launchd
          # restarts and nix-darwin activations (equivalent to systemd KillMode=process).
          AbandonProcessGroup = true;
          StandardOutPath =
            if cfg.user != null then
              "/Users/${cfg.user}/Library/Logs/oxsshd.log"
            else
              "/var/log/oxsshd.log";
          StandardErrorPath =
            if cfg.user != null then
              "/Users/${cfg.user}/Library/Logs/oxsshd.err.log"
            else
              "/var/log/oxsshd.err.log";
          EnvironmentVariables = {
            # Homebrew directories may be writable by an interactive user.
            PATH =
              "/run/current-system/sw/bin:/nix/var/nix/profiles/default/bin"
              + lib.optionalString (cfg.user != null) ":/opt/homebrew/bin:/usr/local/bin"
              + ":/usr/bin:/bin:/usr/sbin:/sbin";
            RUST_LOG = "info";
          };
        }
        // lib.optionalAttrs (cfg.user != null) { UserName = cfg.user; };
      };
    })
  ];
}
