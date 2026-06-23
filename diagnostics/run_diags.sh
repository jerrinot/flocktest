#!/usr/bin/env bash
#
# run_diags.sh - run the full discriminating matrix for docker/for-mac#7004
#
# USAGE:
#   ./diagnostics/run_diags.sh /Users/<you>/shared
#
# The argument is a host directory that is bind-mounted into the container as
# /var/shared over the *current* Docker Desktop file-sharing backend.
#
# IMPORTANT: set the backend in Docker Desktop BEFORE running, then run twice:
#   1. Settings -> General -> "Choose file sharing implementation" = VirtioFS   (expected: BUG)
#   2. Settings -> General -> "Choose file sharing implementation" = gRPC FUSE  (expected: OK)
#   (Apply & restart between the two runs.)
#
# Results are written to ./diagnostics/results-<backend>-<timestamp>.txt
set -euo pipefail

HOST_DIR="${1:?usage: run_diags.sh <host-shared-dir>}"
mkdir -p "$HOST_DIR"

IMG=flockdiag
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TS="$(date +%Y%m%d-%H%M%S)"
OUT="$REPO_ROOT/diagnostics/results-${TS}.txt"

echo "Building diagnostic image..."
docker build -t "$IMG" -f "$REPO_ROOT/diagnostics/Dockerfile" "$REPO_ROOT" >/dev/null
echo "Image built."

run() {            # run <label> -- <flock_diag args...>
  local label="$1"; shift; [ "$1" = "--" ] && shift
  {
    echo "############################################################"
    echo "# $label"
    echo "#   args: $*"
    echo "############################################################"
    # fresh host file each run so the 'fresh'/create path is genuinely exercised
    rm -f "$HOST_DIR/file" 2>/dev/null || true
    docker run --rm -v "$HOST_DIR:/var/shared" "$IMG" "$@" || true
    echo
  } | tee -a "$OUT"
}

run_overlay() {    # same but WITHOUT a bind mount: container overlay2 fs (control)
  local label="$1"; shift; [ "$1" = "--" ] && shift
  {
    echo "############################################################"
    echo "# $label  (overlay2 control, no bind mount)"
    echo "#   args: $*"
    echo "############################################################"
    docker run --rm "$IMG" "$@" || true
    echo
  } | tee -a "$OUT"
}

{
  echo "flock_diag matrix @ $TS"
  echo "host dir: $HOST_DIR"
  echo "docker context: $(docker context show 2>/dev/null || echo unknown)"
  echo "NOTE: record which file-sharing backend is active (VirtioFS / gRPC FUSE)."
  echo
} | tee "$OUT"

# --- Controls on overlay2 (must all be CORRECT regardless of backend) ---
run_overlay "C1 overlay2 threaded fresh flock"            -- --mode threaded   --state fresh

# --- The original bug, instrumented (VirtioFS expected: two res=0; gRPC: one) ---
run "A1 bind threaded fresh flock"                         -- --mode threaded   --state fresh   --iters 5

# --- Inode aliasing check: compare dev/ino across the two grants above ---
#     (same dev/ino + both res=0 => host lock mis-arbitration, NOT aliasing)

# --- Remove the thread race: single thread, two opens, freshly created ---
run "A2 bind sequential fresh flock"                       -- --mode sequential --state fresh   --iters 5

# --- Is it really the create path? Pre-create, then lock the existing node ---
run "A3 bind threaded precreate flock"                     -- --mode threaded   --state precreate --iters 5

# --- Pre-existing node (run A1 first so file exists), then lock ---
run "A4 bind threaded existing flock"                      -- --mode threaded   --state existing --iters 5

# --- Is the bug flock-specific or also POSIX (fcntl) locks? ---
run "B1 bind threaded fresh POSIX"                         -- --mode threaded   --state fresh   --lock posix --iters 5

# --- Blocking: does a real conflict deadlock (=>exclusion works) or both proceed? ---
run "D1 bind threaded fresh flock BLOCKING"               -- --mode threaded   --state fresh   --blocking

echo
echo "Done. Results: $OUT"
echo "Also capture, inside a container on the bind mount:  mount | grep /var/shared"
echo "  -> confirms the mount type is 'virtiofs' (vs 'fuse.grpcfuse')."
