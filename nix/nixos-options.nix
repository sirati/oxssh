{ lib, pkgs, tomlFormat }:
{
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

    usePAM = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Apply the system sshd PAM stack to authentication, accounts and sessions.
        Public keys still require account approval. Enabling this does not
        enable password or keyboard-interactive logins.
      '';
    };

    authenticationMethods = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ "any" ];
      example = [ "publickey,keyboard-interactive:pam" ];
      description = "Alternative ordered SSH authentication sequences. Multi-factor chains require SSH2.";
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
}
