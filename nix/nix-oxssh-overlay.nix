# Nixpkgs overlay applying the OxAppTransport v1 rich bulk transport patch
# (Mode 1 SPLICE + Mode 2 WorkerProto::featureBulkSideband) to Nix 2.35.6.
#
# Usage in a NixOS configuration:
#   nixpkgs.overlays = [ (import /path/to/oxssh/nix/nix-oxssh-overlay.nix) ];
#   nix.package = pkgs.nix-oxssh;
#   programs.oxssh = { enable = true; replaceOpenSsh = true; };
final: prev:
let
  oxsshRichTransportPatch = ./patches/nix-2.35.6-oxssh-rich-transport.patch;

  baseComponents =
    prev.nixVersions.nixComponents_2_35
      or (throw "nix-oxssh-overlay.nix requires pkgs.nixVersions.nixComponents_2_35 (Nix 2.35.x)");

  nixComponents-oxssh = baseComponents.appendPatches [
    oxsshRichTransportPatch
  ];

  nix-oxssh = nixComponents-oxssh.nix-everything;
in
{
  inherit nixComponents-oxssh nix-oxssh;

  nixVersions = prev.nixVersions.extend (
    _nixFinal: _nixPrev: {
      nixComponents_2_35_oxssh = nixComponents-oxssh;
      nix_2_35_oxssh = nix-oxssh;
    }
  );
}
