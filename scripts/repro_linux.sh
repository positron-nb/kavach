#!/usr/bin/env bash
# Clean-clone reproduction on Linux with Docker (the submission gate in docs/PLAN.md):
#   1. a fresh clone builds and passes Bronze from source with one command (make bronze);
#   2. the judging image builds, starts within the contract's 120 s and needs only the four SENTINEL_* variables;
#   3. the same Bronze check passes against the container, with the catalogue mounted read-only and a host directory
#      mounted at /var/log/kavach for the signed audit log, followed by the judges' audit self-test.
#
#   scripts/repro_linux.sh [SOURCE] [WORKDIR]
#     SOURCE   path or git URL to clone (default: this checkout)
#     WORKDIR  where to clone (default: a new temporary directory)
#
# Needs: git, uv, make, python3 and a Docker daemon the current user can reach. Downloads what a fresh machine needs:
# Python packages (uv), the base images and the pinned classifier (docker build).
set -euo pipefail

SRC="${1:-$(git -C "$(dirname "$0")/.." rev-parse --show-toplevel)}"
WORK="${2:-$(mktemp -d -t kavach-repro-XXXXXX)}"
IMAGE="kavach:repro"
for tool in git uv make python3 docker; do
  command -v "$tool" >/dev/null || { echo "missing: $tool" >&2; exit 2; }
done

echo "== clone $SRC -> $WORK/kavach"
git clone --quiet "$SRC" "$WORK/kavach"
cd "$WORK/kavach"
echo "   commit $(git rev-parse --short HEAD)"

echo "== 1. Bronze from source (make bronze)"
make bronze

echo "== 2. judging image"
started=$(date +%s)
docker build --quiet -t "$IMAGE" . >/dev/null
echo "   built in $(( $(date +%s) - started )) s; size $(docker image inspect "$IMAGE" --format '{{.Size}}' | awk '{printf "%.0f MB", $1/1e6}')"

echo "== 3. Bronze against the container"
python3 scripts/dev.py check --suite bronze --container "$IMAGE"

echo "== done: $WORK/kavach (artefacts in runs/kavach/)"
