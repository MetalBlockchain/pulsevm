#!/usr/bin/env bash
# Consume SHiP from the imported-chain begin height through the current head.
# The port is taken from this node's runtime log because co-located validators
# use the default port once and an ephemeral fallback for the rest.
set -euo pipefail

netdir="${PULSEVM_NETDIR:?post-live hook is missing PULSEVM_NETDIR}"
chain="${PULSEVM_CHAIN_ID:?post-live hook is missing PULSEVM_CHAIN_ID}"
evidence="${HOOK_EVIDENCE_PREFIX:?post-live hook is missing HOOK_EVIDENCE_PREFIX}"
log_dir="$netdir/node1/logs"
[[ -d "$log_dir" ]] || { echo "SHiP follower: node1 log directory is missing" >&2; exit 1; }

port="$(python3 -I - "$log_dir" <<'PYEOF'
import pathlib, re, sys
directory = pathlib.Path(sys.argv[1])
pattern = re.compile(r"\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:\.\d+)?\].*WebSocket listening on \S+:(\d+)")
matches = []
for path in directory.rglob("*.log"):
    try:
        for line in path.read_text(errors="replace").splitlines():
            match = pattern.search(line)
            if match:
                # Restart logs are copied into different files. Path ordering
                # is unrelated to startup time, so select the most recent
                # listener by its log timestamp rather than the last match.
                matches.append((match.group(1), match.group(2)))
    except OSError:
        pass
if not matches:
    raise SystemExit("SHiP follower: no WebSocket listening port found in node1 logs")
print(max(matches)[1])
PYEOF
)"
[[ "$port" =~ ^[0-9]+$ && "$port" -gt 0 ]] || {
    echo "SHiP follower: invalid WebSocket port from node1 logs" >&2; exit 1;
}

required_deltas="${SHIP_REQUIRE_DELTAS:-}"
if [[ "${HANDOVER_FIXTURE:-}" == "xpr" ]]; then
    # These are the fixture rows that prove float64/long-double index state and
    # the deferred transaction made it through import and SHiP delivery.
    required_deltas="${required_deltas:-contract_index_double,contract_index_long_double,generated_transaction}"
fi

# SHIP_FORCE_RECONNECT=1: exercise one forced reconnect live (C36/C37); the
# follower must resume at last+1 with no gap or duplicate. Set by the nightly
# api-conformance leg; off by default so PR rehearsals keep the plain follow.
resume_args=()
if [[ "${SHIP_FORCE_RECONNECT:-0}" == 1 ]]; then
    resume_args+=(--resume --force-reconnect-after 1)
fi

PULSEVM_CHAIN_ID="$chain" SHIP_REQUIRE_DELTAS="$required_deltas" node scripts/ci/clients/ship-follower.mjs \
    --url "ws://127.0.0.1:$port" \
    --timeout "${SHIP_TIMEOUT_MS:-120000}" \
    ${resume_args[@]+"${resume_args[@]}"} \
    --out "$evidence.json"
