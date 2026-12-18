# nix build --impure --no-link --file nix/tests/services.nix
let
  project = builtins.getFlake "git+file://${toString ../..}";
  system = builtins.currentSystem;
  pkgs = import project.inputs.nixpkgs { inherit system; };
  inherit (pkgs) lib;
  linux = project.inputs.nixpkgs.lib.nixosSystem {
    inherit system;
    modules = [
      project.nixosModules.default
      { services.oxsshd.enable = true; }
    ];
  };
  withPam = linux.extendModules {
    modules = [
      {
        services.oxsshd = {
          usePAM = true;
          kbdInteractiveAuthentication = true;
          authenticationMethods = [ "publickey,keyboard-interactive:pam" ];
        };
      }
    ];
  };
  darwinPath =
    user:
    let
      evaluated = lib.evalModules {
        specialArgs = { inherit pkgs; };
        modules = [
          project.darwinModules.default
          {
            options.environment = lib.mkOption { type = lib.types.attrs; };
            options.launchd = lib.mkOption { type = lib.types.attrs; };
            config.services.oxsshd = {
              enable = true;
              inherit user;
            };
          }
        ];
      };
    in
    evaluated.config.launchd.daemons.oxsshd.serviceConfig.EnvironmentVariables.PATH;

  # Exercise only the directory setup in a private build directory.
  preStart = linux.config.systemd.services.oxsshd.preStart;
  setup = builtins.replaceStrings
    [ "/etc/ssh" "/var/lib/oxssh" "/run/oxssh" ]
    [ "./etc" "./state" "./runtime" ]
    preStart;
in
assert !(lib.hasInfix "/opt/homebrew" (darwinPath null));
assert !(lib.hasInfix "/usr/local/bin" (darwinPath null));
assert lib.hasInfix "/opt/homebrew" (darwinPath "alice");
assert linux.config.services.oxsshd.permitRootLogin == "no";
assert !linux.config.services.oxsshd.passwordAuthentication;
assert !linux.config.services.oxsshd.usePAM;
assert withPam.config.security.pam.services.sshd.startSession;
assert !withPam.config.services.oxsshd.passwordAuthentication;
pkgs.runCommand "oxssh-services-test" { } ''
  mkdir etc
  touch etc/ssh_host_ed25519_key
  bash -e ${pkgs.writeText "oxssh-setup" setup}
  for dir in state runtime runtime/sessions; do
    test "$(stat -c %a "$dir")" = 700
  done
  mv runtime/sessions original
  chmod 755 original
  ln -s ../original runtime/sessions
  if bash -e ${pkgs.writeText "oxssh-setup" setup}; then
    exit 1
  fi
  test "$(stat -c %a original)" = 755
  touch "$out"
''
