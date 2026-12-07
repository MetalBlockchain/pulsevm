#!/usr/bin/env bash
# This regression uses a small in-memory SHiP state and does not depend on the
# chain that produced the checkpoint.
set -euo pipefail

if [[ "${HANDOVER_FIXTURE:-}" != xpr || "${HANDOVER_SIDECAR:-0}" != 1 ]]; then
    echo "xpr-import-gate: skipped (requires HANDOVER_FIXTURE=xpr and HANDOVER_SIDECAR=1)"
    exit 0
fi

[[ -s "${CHECKPOINT:-}" ]] || { echo "xpr-import-gate: missing checkpoint" >&2; exit 1; }
[[ -s "${SIDECAR_JSON:-}" ]] || { echo "xpr-import-gate: missing deferred sidecar" >&2; exit 1; }

"${REPO_ROOT:?}/scripts/ci/xpr-import-gate.sh"
