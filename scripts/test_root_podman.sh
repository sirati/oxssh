#!/usr/bin/env bash
# Root-UID Podman integration test suite for oxsshd (privilege drop & StreamLocal DAC).
# Use disposable accounts and loopback inside rootless Podman. Mount only test inputs.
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

BASH_BIN=$(realpath "${OXSSH_TEST_BASH:-$(command -v bash)}")
SSH_BIN_DIR=$(dirname "$SSH_KEYGEN_BIN")
# Mount the tool closures and linked libraries, never the checkout, home,
# agent sockets, or unrelated Nix store contents.
roots=$({
  printf '%s\n' "$PYTHON3_BIN" "$SSH_KEYGEN_BIN" "$BASH_BIN"
  ldd "$OXSSH_BIN" "$OXSSHD_BIN"
} | grep -oE '/nix/store/[a-z0-9]{32}-[^/[:space:]]+' | sort -u)
mapfile -t store_paths <<< "$roots"
closure=$(nix-store --query --requisites "${store_paths[@]}")
mounts=()
while IFS= read -r path; do
  mounts+=(-v "$path:$path:ro")
done <<< "$closure"
for script in root_podman_fixture root_podman_forwarding check_root_podman \
              check_nested_history check_interactive_ssh2 check_forward_resume check_forward_inventory ssh_key_fixtures; do
  mounts+=(-v "$SCRIPT_DIR/$script.py:/opt/oxssh/$script.py:ro")
done

CONTAINER_NAME="oxssh-root-test-$$-$(date +%s)"

cleanup() {
  podman rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

echo "Running isolated PTY and root-UID forwarding tests..."
echo "  image:  $IMAGE"

podman run --rm --pull=never --user 0:0 \
  --name "$CONTAINER_NAME" \
  --network=none --no-hosts --http-proxy=false --hostname fixture.test \
  --env "PATH=$SSH_BIN_DIR:$(dirname "$BASH_BIN"):/bin:/usr/bin" \
  --env "BASH_BIN=$BASH_BIN" \
  "${mounts[@]}" \
  -v "$OXSSH_BIN:/opt/oxssh/bin/oxssh:ro" \
  -v "$OXSSHD_BIN:/opt/oxssh/bin/oxsshd:ro" \
  -e OXSSH_BIN=/opt/oxssh/bin/oxssh \
  -e OXSSHD_BIN=/opt/oxssh/bin/oxsshd \
  -e SSH_KEYGEN_BIN="$SSH_KEYGEN_BIN" \
  "$IMAGE" \
  "$PYTHON3_BIN" -B /opt/oxssh/check_root_podman.py
