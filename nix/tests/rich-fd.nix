# nix build --impure --no-link --file nix/tests/rich-fd.nix
let
  project = builtins.getFlake "git+file://${toString ../..}";
  pkgs = import project.inputs.nixpkgs {
    system = builtins.currentSystem;
    overlays = [ project.overlays.nix-oxssh ];
  };
in
pkgs.runCommandCC "oxssh-rich-fd-test"
  {
    nativeBuildInputs = [ pkgs.pkg-config ];
    buildInputs = [ pkgs.nixComponents-oxssh.nix-store ];
  }
  ''
    $CXX -UNDEBUG ${./rich-fd.cc} -o test $(pkg-config --cflags --libs nix-store)
    ./test
    touch "$out"
  ''
