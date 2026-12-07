#!/usr/bin/env bash
# Run the regression for the missing sidecar action-sequence invariant.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
KNOWN_FAILING="${KNOWN_FAILING:-$REPO_ROOT/scripts/ci/known-failing.sh}"

"$KNOWN_FAILING" run xpr-import-gate:a06-corrupt-counter-refused -- \
    cargo test --locked -p pulsevm_database --lib -- \
    xpr_import::tests::refuses_sidecar_recv_sequences_that_exceed_global_action_sequence \
    --exact --ignored
