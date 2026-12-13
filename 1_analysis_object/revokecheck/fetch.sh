#!/usr/bin/env bash
#
# Stage 1: fetch the implementations under test at their pinned commits, sparsely.
# Writes 1_analysis_object/revokecheck/objects/ (gitignored). Idempotent.
#
#   objects/connectedhomeip   credentials/ (the revocation-set generator) and
#                             src/credentials/attestation_verifier/ (the chip-tool consumer
#                             whose IsEntityRevoked the harness ports)
#   objects/rs-matter         rs-matter-onboard/ (the commissioner the structural check reads)
#
# The live ledger is the other analysis object; it is collected in stage 2 (snapshot).

set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=pins.env
source "$HERE/pins.env"
OBJ="$HERE/objects"
mkdir -p "$OBJ"

fetch() {  # fetch <dir> <repo> <commit> <sparse paths...>
    local dir="$1" repo="$2" commit="$3"; shift 3
    if [ -d "$dir/.git" ] && [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" = "$commit" ]; then
        echo "    $(basename "$dir") already at ${commit:0:12}"; return
    fi
    rm -rf "$dir"; mkdir -p "$dir"
    git -C "$dir" init -q
    git -C "$dir" remote add origin "$repo"
    git -C "$dir" sparse-checkout set --no-cone "$@"
    git -C "$dir" fetch -q --depth 1 --filter=blob:none origin "$commit"
    git -C "$dir" checkout -q FETCH_HEAD
    echo "    $(basename "$dir") at $(git -C "$dir" log -1 --format='%h %cs')"
}

echo "==> Fetching implementations under test"
fetch "$OBJ/connectedhomeip" "$CHIP_REPO" "$CHIP_COMMIT" \
    /credentials/ /src/credentials/attestation_verifier/
fetch "$OBJ/rs-matter" "$RSMATTER_REPO" "$RSMATTER_COMMIT" \
    /rs-matter-onboard/ /Cargo.toml
echo "==> Done: $OBJ"
