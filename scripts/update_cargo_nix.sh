#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

if command -v crate2nix >/dev/null 2>&1; then
  crate2nix generate
else
  nix run --inputs-from "$repo_root" nixpkgs#crate2nix -- generate
fi

# Work around crate2nix 0.15.0 bug: `dep:<name>` must enable the optional dependency
# without activating an explicit feature of the same name (e.g. quinn's `rustls = ["rustls-ring"]`).
python3 - "$repo_root/Cargo.nix" <<'PY'
import pathlib, sys

path = pathlib.Path(sys.argv[1])
text = path.read_text()
old = """              let
                enabled = builtins.any (doesFeatureEnableDependency dependency) features;
              in
              if (dependency.optional or false) && enabled then
                [ (dependency.rename or dependency.name) ]
              else
                [ ]"""
new = """              let
                depName = dependency.rename or dependency.name;
                enabled = builtins.any (f: f != "dep:" + depName && doesFeatureEnableDependency dependency f) features;
              in
              if (dependency.optional or false) && enabled then
                [ depName ]
              else
                [ ]"""
if new not in text:
    if old not in text:
        sys.exit("update_cargo_nix.sh: expected enableFeatures block not found in Cargo.nix")
    path.write_text(text.replace(old, new, 1))
# Keep local keys, logs and other unrelated files out of crate sources.
marker = "      !(\n        # Filter out git"
guard = """      (type == "directory" || (type == "regular" && (
        builtins.elem baseName [ "Cargo.toml" "LICENSE-APACHE" "README.md" ]
        || baseName == "OXSSH.md" || lib.hasSuffix ".rs" baseName || lib.hasSuffix ".tmpl" baseName
      ))) &&
"""
text = path.read_text()
if text.count(marker) != 1:
    sys.exit("update_cargo_nix.sh: expected source filter not found in Cargo.nix")
path.write_text(text.replace(marker, guard + marker).rstrip() + "\n")
PY
