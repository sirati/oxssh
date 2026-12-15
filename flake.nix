{
  description = "Development environment for OxSSH (lock-free async Rust SSH + QUIC suite)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { nixpkgs, rust-overlay, ... }:
    import ./devel.nix { inherit nixpkgs rust-overlay; };
}
