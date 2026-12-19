#!/usr/bin/env bash
# Root-UID Podman integration test suite for oxsshd (privilege drop & StreamLocal DAC).
# Runs oxsshd as UID 0 inside a rootless Podman busybox container with /nix/store mounted
# read-only, requiring no sudo and no network access.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
IMAGE="${OXSSH_PODMAN_IMAGE:-docker.io/library/busybox:latest}"
if [[ $(id -u) == 0 ]]; then
  echo "Run the Podman harness as an unprivileged user" >&2
  exit 1
fi

if ! command -v podman >/dev/null 2>&1; then
  echo "error: podman is required to run $0" >&2
  exit 1
fi

if ! podman image exists "$IMAGE"; then
  echo "error: Podman image '$IMAGE' is not present locally (pull it or set OXSSH_PODMAN_IMAGE)" >&2
  exit 1
fi

resolve_binaries() {
  if [[ -n "${OXSSH_BIN:-}" && -n "${OXSSHD_BIN:-}" ]]; then
    OXSSH_BIN="$(realpath "$OXSSH_BIN")"
    OXSSHD_BIN="$(realpath "$OXSSHD_BIN")"
    return
  fi

  if command -v nix >/dev/null 2>&1; then
    local out
    out="$(nix build --no-link --print-out-paths "$REPO_ROOT#oxssh")"
    OXSSH_BIN="$(realpath "$out/bin/oxssh")"
    OXSSHD_BIN="$(realpath "$out/bin/oxsshd")"
    return
  fi

  echo "Building oxssh and oxsshd with cargo..." >&2
  (cd "$REPO_ROOT" && cargo build --bin oxssh --bin oxsshd)
  OXSSH_BIN="$(realpath "$REPO_ROOT/target/debug/oxssh")"
  OXSSHD_BIN="$(realpath "$REPO_ROOT/target/debug/oxsshd")"
}

resolve_nix_python3() {
  if [[ -n "${OXSSH_PODMAN_PYTHON3:-}" ]]; then
    realpath "$OXSSH_PODMAN_PYTHON3"
    return
  fi
  if command -v python3 >/dev/null 2>&1; then
    local py
    py="$(realpath "$(command -v python3)")"
    if [[ "$py" == /nix/store/* ]]; then
      echo "$py"
      return
    fi
  fi
  local candidate
  for candidate in /nix/store/*-python3-3.*/bin/python3; do
    if [[ -x "$candidate" ]]; then
      realpath "$candidate"
      return
    fi
  done
  echo "error: could not locate a /nix/store python3 binary for the container" >&2
  exit 1
}

resolve_nix_ssh_keygen() {
  if ! command -v ssh-keygen >/dev/null 2>&1; then
    echo "error: ssh-keygen is required on PATH" >&2
    exit 1
  fi
  local kg
  kg="$(realpath "$(command -v ssh-keygen)")"
  if [[ "$kg" != /nix/store/* ]]; then
    echo "error: ssh-keygen ($kg) is not under /nix/store" >&2
    exit 1
  fi
  echo "$kg"
}

resolve_binaries
PYTHON3_BIN="$(resolve_nix_python3)"
SSH_KEYGEN_BIN="$(resolve_nix_ssh_keygen)"

if [[ ! -x "$OXSSH_BIN" || ! -x "$OXSSHD_BIN" ]]; then
  echo "error: resolved binaries are not executable: OXSSH_BIN=$OXSSH_BIN OXSSHD_BIN=$OXSSHD_BIN" >&2
  exit 1
fi

CONTAINER_NAME="oxssh-root-test-$$-$(date +%s)"

cleanup() {
  podman rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

echo "Running root-UID Podman integration tests..."
echo "  image:  $IMAGE"
echo "  oxssh:  $OXSSH_BIN"
echo "  oxsshd: $OXSSHD_BIN"

podman run --rm --pull=never --user 0:0 \
  --name "$CONTAINER_NAME" \
  --network=none \
  -v /nix/store:/nix/store:ro \
  -v "$OXSSH_BIN:/opt/oxssh/bin/oxssh:ro" \
  -v "$OXSSHD_BIN:/opt/oxssh/bin/oxsshd:ro" \
  -v "$SCRIPT_DIR/root_podman_fixture.py:/opt/oxssh/root_podman_fixture.py:ro" \
  -v "$SCRIPT_DIR/root_podman_forwarding.py:/opt/oxssh/root_podman_forwarding.py:ro" \
  -v "$SCRIPT_DIR/check_root_podman.py:/opt/oxssh/check_root_podman.py:ro" \
  -e OXSSH_BIN=/opt/oxssh/bin/oxssh \
  -e OXSSHD_BIN=/opt/oxssh/bin/oxsshd \
  -e SSH_KEYGEN_BIN="$SSH_KEYGEN_BIN" \
  "$IMAGE" \
  "$PYTHON3_BIN" -B /opt/oxssh/check_root_podman.py
