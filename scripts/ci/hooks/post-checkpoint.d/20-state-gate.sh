#!/usr/bin/env bash
# Compare all checkpoint rows against the Leap full-state record and sidecar.
set -euo pipefail

[[ "${HANDOVER_FIXTURE:-}" == xpr ]] || exit 0
if [[ "${HANDOVER_SIDECAR:-0}" != 1 ]]; then
    echo "xpr-state-gate: SKIP (the full 19-table comparison requires HANDOVER_SIDECAR=1)"
    exit 0
fi

repo="${REPO_ROOT:?run-handover must pass REPO_ROOT}"
work="${HANDOVER_WORK_DIR:?run-handover must pass HANDOVER_WORK_DIR}"
compare="${XPR_TABLE_COMPARE_BIN:-$repo/target/release/examples/xpr_19_table_compare}"
judge="$repo/scripts/ci/lib/state_gate.py"
report="$work/hooks/xpr-table-compare.json"
log="$work/hooks/xpr-table-compare.log"

[[ -x "$compare" ]] || { echo "xpr-state-gate: comparator missing: $compare" >&2; exit 1; }
[[ -s "${STATE_HISTORY_LOG:-}" ]] || { echo "xpr-state-gate: missing SHiP state-history log" >&2; exit 1; }
[[ -s "${CHECKPOINT:-}" ]] || { echo "xpr-state-gate: missing checkpoint" >&2; exit 1; }
[[ -s "${SIDECAR_JSON:-}" ]] || { echo "xpr-state-gate: missing deferred sidecar" >&2; exit 1; }

source_chain_id_file="$work/source-chain-id.txt"
[[ -s "$source_chain_id_file" ]] || { echo "xpr-state-gate: missing captured source chain id: $source_chain_id_file" >&2; exit 1; }
chain_id="$(tr -d '\r\n' <"$source_chain_id_file")"
[[ "$chain_id" =~ ^[[:xdigit:]]{64}$ ]] || { echo "xpr-state-gate: malformed captured source chain id" >&2; exit 1; }
chain_id="${chain_id,,}"
mkdir -p "$work/hooks/xpr-compare-arena"
if ! "$compare" "$STATE_HISTORY_LOG" "$CHECKPOINT" "$work/hooks/xpr-compare-arena" \
    "$chain_id" "$SIDECAR_JSON" "$report" >"$log" 2>&1; then
    cat "$log" >&2
    exit 1
fi
python3 -I "$judge" table-report "$report" "$log"
