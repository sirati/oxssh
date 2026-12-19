{
  description = "OxSSH - post-quantum QUIC + SSHv2 drop-in client and server";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forSystems = nixpkgs.lib.genAttrs systems;
    in
    {
      overlays.default = final: _prev: {
        oxssh = final.callPackage ./nix/package.nix { };
        oxssh-dropin = final.callPackage ./nix/dropin.nix {
          oxssh = final.oxssh;
          openssh = if final.stdenv.hostPlatform.isLinux then final.openssh else null;
        };
      };

      overlays.nix-oxssh = import ./nix/nix-oxssh-overlay.nix;

      packages = forSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
          oxssh = pkgs.callPackage ./nix/package.nix { };
          oxssh-dropin = pkgs.callPackage ./nix/dropin.nix {
            inherit oxssh;
            openssh = if pkgs.stdenv.hostPlatform.isLinux then pkgs.openssh else null;
          };
        in
        {
          inherit oxssh oxssh-dropin;
          nix-oxssh = (pkgs.extend self.overlays.nix-oxssh).nix-oxssh;
          default = oxssh;
        }
      );

      apps = forSystems (system: {
        default = {
          type = "app";
          program = "${self.packages.${system}.oxssh}/bin/oxssh";
        };
        oxssh = {
          type = "app";
          program = "${self.packages.${system}.oxssh}/bin/oxssh";
        };
        oxsshd = {
          type = "app";
          program = "${self.packages.${system}.oxssh}/bin/oxsshd";
        };
      });

      devShells = forSystems (
        system:
        let
          pkgs = import nixpkgs { inherit system; };
        in
        {
          default = pkgs.mkShell {
            OXSSH_TEST_BASH = "${pkgs.bashInteractive}/bin/bash";
            OXSSH_LIBPAM_PATH = pkgs.lib.optionalString pkgs.stdenv.hostPlatform.isLinux "${pkgs.lib.getLib pkgs.pam}/lib/libpam.so.0";
            packages = with pkgs; [
              cargo
              cargo-audit
              crate2nix
              rustc
              rustfmt
              clippy
              rust-analyzer
              gcc
              cmake
              pkg-config
              perl
              openssh
              python3
            ] ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [ pkgs.bubblewrap pkgs.udev ];
          };
        }
      );

      nixosModules = {
        oxssh =
          { pkgs, lib, ... }:
          {
            imports = [ ./nix/nixos-module.nix ];
            programs.oxssh.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.oxssh;
            services.oxsshd.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.oxssh;
          };
        default = self.nixosModules.oxssh;
      };

      darwinModules = {
        oxssh =
          { pkgs, lib, ... }:
          {
            imports = [ ./nix/darwin-module.nix ];
            programs.oxssh.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.oxssh;
            services.oxsshd.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.oxssh;
          };
        default = self.darwinModules.oxssh;
      };
    };
}
