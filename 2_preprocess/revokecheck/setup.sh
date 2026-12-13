#!/usr/bin/env bash
#
# Stage 2: prepare the environment the analysis runs in. Idempotent.
#   - Python packages for RevokeCheck and for the SDK generator -> 2_preprocess/revokecheck/pylib
#   - matter.js (pinned @matter/* in harness/node/package-lock.json) -> harness/node/node_modules
# Ledger collection (python3 -m revokecheck snapshot) is also a stage-2 step; run.sh calls it
# only in "ledger" mode because it uses the network.

set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HERE="$REPO_ROOT/2_preprocess/revokecheck"

command -v python3 >/dev/null || { echo "python3 is required (3.10+)"; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || { echo "python3 >= 3.10 is required"; exit 1; }

# Build in the checkout, not /tmp: shared tmpfs quotas are small on lab machines.
export TMPDIR="$HERE/.tmp"
mkdir -p "$TMPDIR"
trap 'rm -rf "$TMPDIR"' EXIT

echo "==> Python packages -> 2_preprocess/revokecheck/pylib"
python3 -m pip install --quiet --disable-pip-version-check --upgrade \
    --target "$HERE/pylib" -r "$HERE/requirements.txt"

if command -v npm >/dev/null; then
    echo "==> matter.js -> harness/node/node_modules"
    (cd "$REPO_ROOT/harness/node" && npm ci --silent --no-audit --no-fund)
else
    echo "==> npm not found: the matter.js adapter will be skipped (Node 20+ enables it)"
fi
echo "==> Environment ready"
