{
  lib,
  stdenv,
  rustPlatform,
  installShellFiles,
  cmake,
  pkg-config,
  perl,
  zstd,
}:
let
  workspaceToml = lib.importTOML ../Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = "oxssh";
  version = workspaceToml.workspace.package.version;

  src = lib.cleanSourceWith {
    src = ../.;
    filter =
      path: _type:
      let
        base = baseNameOf path;
      in
      !(builtins.elem base [
        "target"
        "target-release"
        "target-darwin"
        "target-windows"
        "dist"
        ".git"
        ".kache-store"
        "result"
      ])
      && !(lib.hasPrefix "result-" base);
  };

  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [
    installShellFiles
    cmake
    pkg-config
    perl
  ];

  buildInputs = [
    zstd
  ];

  # Build the vendored aws-lc-sys matching Cargo.lock instead of probing for system AWS-LC.
  preBuild = ''
    unset AWS_LC_SYS_USE_SYSTEM
  '';

  cargoBuildFlags = [
    "-p"
    "oxssh"
    "-p"
    "oxsshd"
  ];

  # Sandboxed Nix builds lack PTYs, loopback/UDP integration sockets, and real UIDs.
  doCheck = false;

  postInstall = lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
    installShellCompletion --cmd oxssh \
      --bash <("$out/bin/oxssh" --completions bash) \
      --zsh <("$out/bin/oxssh" --completions zsh) \
      --fish <("$out/bin/oxssh" --completions fish)
    installShellCompletion --cmd oxsshd \
      --bash <("$out/bin/oxsshd" --completions bash) \
      --zsh <("$out/bin/oxsshd" --completions zsh) \
      --fish <("$out/bin/oxsshd" --completions fish)
  '';

  meta = {
    description = "Post-quantum QUIC + SSHv2 drop-in client and server with flaky-link resilience";
    homepage = "https://github.com/sirati/oxssh";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "oxssh";
    platforms = lib.platforms.unix;
  };
}
