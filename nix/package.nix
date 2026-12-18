{
  lib,
  stdenv,
  rustPlatform,
  installShellFiles,
  cmake,
  pkg-config,
  perl,
  zstd,
  pam ? null,
  udev ? null,
}:
let
  workspaceToml = lib.importTOML ../Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = "oxssh";
  version = workspaceToml.workspace.package.version;

  # Only ship workspace inputs to builders. Local keys, logs and build
  # artifacts in a checkout must stay out of the world-readable Nix store.
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../README.md
      ../vendor/russh/Cargo.toml
      ../vendor/russh/src
      (lib.fileset.fileFilter (file: file.name == "Cargo.toml" || file.hasExt "rs" || file.hasExt "tmpl") ../crates)
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;

  # Pin the dynamically loaded Linux-PAM runtime to the system closure.
  env = lib.optionalAttrs stdenv.hostPlatform.isLinux {
    OXSSH_LIBPAM_PATH = "${lib.getLib pam}/lib/libpam.so.0";
  };

  nativeBuildInputs = [
    installShellFiles
    cmake
    pkg-config
    perl
  ];

  buildInputs = [
    zstd
  ] ++ lib.optionals stdenv.hostPlatform.isLinux [ udev ];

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
