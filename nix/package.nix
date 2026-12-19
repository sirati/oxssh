{
  lib,
  pkgs,
  stdenv,
  stdenvNoCC,
  installShellFiles,
  cmake,
  perl,
  pam ? null,
  defaultCrateOverrides,
  buildRustCrateForPkgs ? pkgs: pkgs.buildRustCrate,
  extraCrateOverrides ? { },
  completionsHostBin ? null,
}:
let
  workspaceToml = lib.importTOML ../Cargo.toml;
  version = workspaceToml.workspace.package.version;

  crateOverrides =
    defaultCrateOverrides
    // {
      # Parallelize the large final binaries, keeping dependency outputs reusable.
      oxssh = _: { codegenUnits = 16; };
      oxsshd = _: { codegenUnits = 16; };

      # Build the vendored aws-lc-sys matching Cargo.lock instead of probing for system AWS-LC.
      aws-lc-sys = _attrs: {
        nativeBuildInputs = [
          cmake
          perl
        ];
        dontUseCmakeConfigure = true;
        env.AWS_LC_SYS_CMAKE_BUILDER = 1;
      };

      # Pin the dynamically loaded Linux-PAM runtime to the system closure.
      oxssh-platform =
        _attrs:
        lib.optionalAttrs stdenv.hostPlatform.isLinux {
          OXSSH_LIBPAM_PATH = "${lib.getLib pam}/lib/libpam.so.0";
        };
    }
    // extraCrateOverrides;

  cargoNix = import ../Cargo.nix {
    inherit
      pkgs
      stdenv
      lib
      buildRustCrateForPkgs
      ;
    defaultCrateOverrides = crateOverrides;
    # x86_64 rustc enables sse2 by default; declare it so cfg(target_feature = "sse2") deps (ml-kem -> cpufeatures) resolve.
    targetFeatures = lib.optionals stdenv.hostPlatform.isx86_64 [ "sse2" ];
  };

  oxsshBin = cargoNix.workspaceMembers.oxssh.build;
  oxsshdBin = cargoNix.workspaceMembers.oxsshd.build;
in
stdenvNoCC.mkDerivation {
  pname = "oxssh";
  inherit version;

  dontUnpack = true;
  dontConfigure = true;
  dontBuild = true;

  nativeBuildInputs = [ installShellFiles ];

  installPhase = ''
    runHook preInstall
    mkdir -p "$out/bin"
    cp "${oxsshBin}/bin/oxssh" "$out/bin/oxssh"
    cp "${oxsshdBin}/bin/oxsshd" "$out/bin/oxsshd"
    runHook postInstall
  '';

  postInstall =
    let
      completionBinDir =
        if completionsHostBin != null then
          "${completionsHostBin}/bin"
        else if stdenv.buildPlatform.canExecute stdenv.hostPlatform then
          "$out/bin"
        else
          null;
    in
    lib.optionalString (completionBinDir != null) ''
      installShellCompletion --cmd oxssh \
        --bash <("${completionBinDir}/oxssh" --completions bash) \
        --zsh <("${completionBinDir}/oxssh" --completions zsh) \
        --fish <("${completionBinDir}/oxssh" --completions fish)
      installShellCompletion --cmd oxsshd \
        --bash <("${completionBinDir}/oxsshd" --completions bash) \
        --zsh <("${completionBinDir}/oxsshd" --completions zsh) \
        --fish <("${completionBinDir}/oxsshd" --completions fish)
    '';

  passthru = {
    inherit cargoNix oxsshBin oxsshdBin;
  };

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
