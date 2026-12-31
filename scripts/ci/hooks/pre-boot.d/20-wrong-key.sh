#!/usr/bin/env bash
# B02 wrong-key (PKG-2): boot the successor with a producer key that does NOT
# match the registered producer key, reproducing Paul's silent stall (#107).
# Active only when LIVENESS_CASE=wrong-key. The fresh key is generated per
# run, handed to the boot through $HOOK_ENV_OUT (the harness imports
# PULSEVM_* lines for the phases after pre-boot), and only its public half
# is written to the evidence. The verdict is judged after the run from the
# node logs: scripts/ci/lib/post_cut_judge.py wrong-key-log.
set -euo pipefail

if [[ "${LIVENESS_CASE:-}" != "wrong-key" ]]; then
    echo "wrong-key pre-boot: SKIP (LIVENESS_CASE is not wrong-key)"
    exit 0
fi

probe="${PROBE_BIN:?pre-boot hook is missing PROBE_BIN}"
env_out="${HOOK_ENV_OUT:?pre-boot hook is missing HOOK_ENV_OUT}"
evidence="${HOOK_EVIDENCE_PREFIX:?pre-boot hook is missing HOOK_EVIDENCE_PREFIX}"
[[ -x "$probe" ]] || { echo "wrong-key pre-boot: probe binary is not executable: $probe" >&2; exit 1; }

read -r wrong_wif wrong_pub <<<"$("$probe" newkey)"
[[ -n "$wrong_wif" && -n "$wrong_pub" ]] || {
    echo "wrong-key pre-boot: make_probe_tx newkey returned no key pair" >&2; exit 1;
}
# The value rides the hook env file into run-local.sh as the node-local
# producer_key. It deliberately differs from the key the imported schedule
# registers for the producer, so every build must be refused loudly.
printf 'PULSEVM_PRODUCER_KEY=%s\n' "$wrong_wif" >>"$env_out"
printf '{"case": "wrong-key", "wrong_producer_pubkey_hex": "%s"}\n' "$wrong_pub" \
    >"$evidence.wrong-key.json"
echo "wrong-key pre-boot: successor will boot with an unregistered producer key (pubkey $wrong_pub)"
