#!/usr/bin/env bash
#
# RevokeCheck, end to end, from a clean checkout.
#
#   ./pipeline_harness/revokecheck/run.sh            differential harness, offline (default)
#   ./pipeline_harness/revokecheck/run.sh ledger     snapshot the live DCL + every CRL (network,
#                                                    read-only), audit it, replay it through the SDK
#   ./pipeline_harness/revokecheck/run.sh replay DIR replay an existing snapshot, offline
#   ./pipeline_harness/revokecheck/run.sh monitor DIR
#                                                    add a timestamped snapshot to DIR, audit it,
#                                                    and report history across all of DIR (cron)
#
# Stage 1 fetches the pinned implementations, stage 2 installs dependencies, stage 3 runs the
# analysis, and results land in 4_analysis_output/revokecheck/last_run/ (gitignored).

set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="$REPO_ROOT/4_analysis_output/revokecheck/last_run"
MODE="${1:-harness}"
cd "$REPO_ROOT"

echo "==> Stage 1: analysis objects"
./1_analysis_object/revokecheck/fetch.sh
echo "==> Stage 2: environment"
./2_preprocess/revokecheck/setup.sh
export PYTHONPATH="$REPO_ROOT:$REPO_ROOT/2_preprocess/revokecheck/pylib"
export PYTHONWARNINGS=ignore
mkdir -p "$OUT"

IMPLS=(--impl chip-generator)
if [ -d harness/node/node_modules/@matter/protocol ] && command -v node >/dev/null; then
    IMPLS+=(--impl matterjs)
fi

case "$MODE" in
  harness)
    echo "==> Stage 3: self-tests"
    python3 -m unittest -q tests.test_checks tests.test_harness tests.test_history tests.test_audit 2>&1 | tail -3
    echo "==> Stage 3: differential harness (${IMPLS[*]})"
    python3 -m harness.run "${IMPLS[@]}" --out "4_analysis_output/revokecheck/last_run/harness" \
        | tee "$OUT/harness.log"
    echo "==> Verdict matrix: 4_analysis_output/revokecheck/last_run/harness/matrix.md"
    ;;
  ledger)
    SNAP="$OUT/snapshot-$(date -u +%Y-%m-%d)"
    echo "==> Stage 2: snapshot the live ledger into $SNAP (read-only, about 4 minutes)"
    python3 -m revokecheck snapshot "$SNAP"
    echo "==> Stage 3: audit"
    python3 -m revokecheck audit "$SNAP" | tee "$OUT/audit.log"
    echo "==> Stage 3: replay through the SDK generator"
    python3 -m harness.replay "$SNAP" --out "4_analysis_output/revokecheck/last_run/replay" | tee "$OUT/replay.log"
    echo "==> Findings: $SNAP/findings.json and $SNAP/summary.md"
    ;;
  replay)
    SNAP="${2:?usage: run.sh replay <snapshot dir>}"
    python3 -m harness.replay "$SNAP" --out "4_analysis_output/revokecheck/last_run/replay" | tee "$OUT/replay.log"
    ;;
  monitor)
    DIR="${2:?usage: run.sh monitor <directory of snapshots>}"
    mkdir -p "$DIR"
    SNAP="$DIR/snap-$(date -u +%Y%m%dT%H%MZ)"
    echo "==> Stage 2: snapshot into $SNAP (read-only)"
    # REVOKECHECK_DCL overrides the observer URL (used to test this mode against the mock).
    python3 -m revokecheck snapshot "$SNAP" ${REVOKECHECK_DCL:+--dcl "$REVOKECHECK_DCL"} > "$SNAP.log"
    echo "==> Stage 3: audit + history across $(ls -d "$DIR"/snap-*/ | wc -l) snapshot(s)"
    python3 -m revokecheck audit "$SNAP" > /dev/null
    python3 -m revokecheck history "$DIR"/snap-*/ --out "$DIR" | tee "$OUT/history.md"
    ;;
  *)
    echo "unknown mode: $MODE (harness | ledger | replay DIR | monitor DIR)"; exit 2 ;;
esac
