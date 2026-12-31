#!/usr/bin/env bash
# Imported-state gate after LIVE (A01/A02/A15/A17): the checkpoint restores
# to one fingerprint from two independent arena restores and is byte-equal
# to the second conversion, and the exact-H Leap snapshot reads back
# byte-exactly with nodeos's account count.
set -euo pipefail

[[ "${HANDOVER_FIXTURE:-}" == xpr ]] || exit 0
if [[ "${HANDOVER_SIDECAR:-0}" != 1 ]]; then
    echo "xpr-post-live-state-gate: SKIP (requires HANDOVER_SIDECAR=1, like the 19-table gate)"
    exit 0
fi

repo="${REPO_ROOT:?run-handover must pass REPO_ROOT}"
work="${HANDOVER_WORK_DIR:?run-handover must pass HANDOVER_WORK_DIR}"
evidence="${HOOK_EVIDENCE_PREFIX:?run-handover must pass HOOK_EVIDENCE_PREFIX}"
fingerprint="${XPR_STATE_FINGERPRINT_BIN:-$repo/target/release/examples/xpr_state_fingerprint}"
snapshot_dump="${PULSEVM_SNAPSHOT_DUMP_BIN:-$repo/target/release/examples/dump}"
judge="$repo/scripts/ci/lib/state_gate.py"

[[ -x "$fingerprint" ]] || { echo "xpr-post-live-state-gate: fingerprint tool missing: $fingerprint" >&2; exit 1; }
[[ -x "$snapshot_dump" ]] || { echo "xpr-post-live-state-gate: snapshot dump tool missing: $snapshot_dump" >&2; exit 1; }
[[ -s "${CHECKPOINT:-}" ]] || { echo "xpr-post-live-state-gate: missing checkpoint" >&2; exit 1; }
[[ -s "${LEAP_SNAPSHOT:-}" ]] || { echo "xpr-post-live-state-gate: missing Leap snapshot" >&2; exit 1; }
recorded="$work/local-checkpoint.sha256"
[[ -s "$recorded" ]] || { echo "xpr-post-live-state-gate: missing second-conversion hash $recorded" >&2; exit 1; }

# Two restores into separate arena directories: the fingerprint (revision,
# state root, per-table bytes+sha256) must not depend on the restore path.
first_arena="$work/hooks/state-gate-arena-a"
second_arena="$work/hooks/state-gate-arena-b"
"$fingerprint" "$CHECKPOINT" "$first_arena" >"$evidence.fingerprint-a.txt"
"$fingerprint" "$CHECKPOINT" "$second_arena" >"$evidence.fingerprint-b.txt"
checkpoint_sha="$(sha256sum "$CHECKPOINT" | cut -d' ' -f1)"
recorded_sha="$(tr -d '[:space:]' <"$recorded")"
python3 -I "$judge" fingerprints "$evidence.fingerprint-a.txt" \
    "$evidence.fingerprint-b.txt" "$checkpoint_sha" "$recorded_sha" \
    >"$evidence.fingerprints.json"

# create_snapshot at H, read with pulsevm_snapshot: the dump iterates the
# typed sections, and the reader refuses any section with trailing bytes,
# so a zero exit is the byte-exact half of the check; the judge holds the
# iterated account count against the section's declared rows.
"$snapshot_dump" "$LEAP_SNAPSHOT" >"$evidence.snapshot-dump.txt"
python3 -I "$judge" snapshot "$evidence.snapshot-dump.txt" >"$evidence.snapshot.json"
echo "xpr-post-live-state-gate: fingerprints identical and snapshot byte-exact"
