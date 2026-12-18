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
    use_pam = cfg.usePAM;
    authentication_methods = cfg.authenticationMethods;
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
  options = import ./nixos-options.nix { inherit lib pkgs tomlFormat; };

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

      # Reuse an existing sshd stack. Never relax OpenSSH's PAM policy.
      security.pam.services.sshd = lib.mkIf (cfg.usePAM && !config.services.openssh.enable) {
        startSession = lib.mkDefault true;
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
