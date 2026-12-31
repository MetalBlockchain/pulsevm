#!/usr/bin/env bash
# Regenerate the /v1 conformance baseline on a live fixture chain (C28).
#
# The corpus itself (crates/pulsevm/tests/fixtures/conformance/corpus.jsonl)
# is chain-agnostic: every chain-specific value is a {{PLACEHOLDER}} filled
# from the reference node at run time. What "regenerated on the PKG-1
# fixture" means is therefore a fresh expected_differences.json measured
# against two nodes holding the XPR-shaped fixture state: a frozen Leap
# 5.0.3 validator at the cut (A, reference) and PulseVM booted from that
# state (B). The nightly api-conformance leg with HANDOVER_FIXTURE=xpr plus
# scripts/ci/api-conformance-rig.sh stands exactly those two nodes up.
#
# One command, run while that rig is up (API_A_URL/API_A_HOST_HEADER/API_B_URL
# are what api-conformance-rig.sh exports):
#
#   API_A_URL=... API_A_HOST_HEADER=0.0.0.0:8888 API_B_URL=... \
#     scripts/ci/regen-conformance-corpus.sh            # writes .proposed.json
#   scripts/ci/regen-conformance-corpus.sh --install    # same, then installs it
#
# Installing replaces expected_differences.json; the script prints the new
# rig failing-class count, which must replace COMMITTED_RIG_UNEXPECTED in
# scripts/ci/api-conformance.py in the same commit (self-test cross-checks
# the two). Never hand-edit the fixtures: this script is the only writer.
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
fixtures="$repo/crates/pulsevm/tests/fixtures/conformance"
proposed="$fixtures/expected_differences.proposed.json"
install=0
[[ "${1:-}" == --install ]] && install=1

: "${API_A_URL:?set API_A_URL to the frozen Leap (reference) base URL; see header}"
: "${API_B_URL:?set API_B_URL to the PulseVM native /v1 base URL; see header}"

args=(run --a "$API_A_URL" --b "$API_B_URL" --write-baseline "$proposed")
if [[ -n "${API_A_HOST_HEADER:-}" ]]; then
    args+=(--a-host-header "$API_A_HOST_HEADER")
fi

# A regen run measures the current state; its ratchet verdict against the
# old baseline is information, not the gate for writing the proposal.
python3 -I "$repo/scripts/ci/api-conformance.py" "${args[@]}" || \
    echo "regen: the differential run reported regressions against the old baseline (expected on a regen); proposal still written" >&2
[[ -s "$proposed" ]] || { echo "regen: no proposed baseline was written" >&2; exit 1; }

count="$(python3 -I -c 'import json,sys
doc = json.load(open(sys.argv[1]))
failing = {"error-shape-diff", "DIFF", "transport-error"}
print(sum(1 for e in doc["requests"].values() if e.get("scope") == "rig" and e["class"] in failing))' "$proposed")"
echo "regen: rig failing-class count in the proposed baseline: $count"
echo "regen: set COMMITTED_RIG_UNEXPECTED = $count in scripts/ci/api-conformance.py when you commit it"

if [[ "$install" == 1 ]]; then
    mv "$proposed" "$fixtures/expected_differences.json"
    echo "regen: installed $fixtures/expected_differences.json"
    echo "regen: now run: python3 -I scripts/ci/api-conformance.py self-test"
else
    echo "regen: proposal at $proposed (rerun with --install to replace the committed baseline)"
fi
