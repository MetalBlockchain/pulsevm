#!/usr/bin/env bash
# Real clients against PulseVM's native /v1: eosjs and @proton/js (pinned in
# scripts/ci/clients/package-lock.json) and Leap 5.0.3 cleos from the same image
# the handover rehearsal runs nodeos from.
#
# Needs a passed handover rehearsal and api-conformance-rig.sh's API_B_URL. Every
# transaction is signed by t1, whose active key is the per-run traffic key the
# rehearsal generated ($HANDOVER_WORK_DIR/traffic-key); no key is stored anywhere
# in the repository. Run after the differential test: these transactions change
# PulseVM's state.
#
# cleos: read commands must exit 0 and parse. `cleos -j create account` must exit 0
# with a transaction id and no processed.except. Without -j, cleos 5.0.3 prints
# "failed transaction: <id>  <unknown> bytes  <unknown> us" for a push PulseVM
# admitted, and still exits 0; docs/http-api-compatibility.md documents why
# (receipt is null at admission). That exact behavior is asserted, so a change in
# either direction (a real receipt line, or a non-zero exit) fails here and the doc
# has to be updated with it. Every push is then confirmed with get_transaction_status.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly HERE
readonly B_URL="${API_B_URL:?run scripts/ci/api-conformance-rig.sh first}"
readonly WORK_DIR="${HANDOVER_WORK_DIR:-/tmp/pulsevm-handover}"
readonly IMAGE="${XPR_NODEOS_IMAGE:-pulsevm-leap:5.0.3-amd64}"
readonly ACCOUNT="${SMOKE_ACCOUNT:-t1}"
readonly STATUS_TIMEOUT="${SMOKE_STATUS_TIMEOUT:-120}"
readonly CONTAINER="api-smoke-cleos-$$"
fails=0

fail() { echo "FAIL [cleos] $*"; fails=$((fails + 1)); }
ok() { echo "ok   [cleos] $*"; }
post() { curl --silent --max-time 15 -X POST "$B_URL$1" -H 'Content-Type: application/json' -d "$2"; }
jget() { python3 -I -c 'import json,sys
try: v=json.loads(sys.stdin.read())
except ValueError: sys.exit(3)
for k in sys.argv[1].split("."):
    v = v[int(k)] if isinstance(v, list) else (v.get(k) if isinstance(v, dict) else None)
print("" if v is None else (json.dumps(v) if isinstance(v,(dict,list)) else v))' "$1"; }
fresh_name() { printf 'sc%s%s' "$1" "$(LC_ALL=C tr -dc 'a-z1-5' </dev/urandom | head -c 9)"; }

[[ -s "$WORK_DIR/traffic-key" ]] || { echo "no $WORK_DIR/traffic-key: the rehearsal did not run here" >&2; exit 2; }
SMOKE_WIF="$(cut -d' ' -f1 "$WORK_DIR/traffic-key")"
[[ "${GITHUB_ACTIONS:-}" == "true" ]] && echo "::add-mask::$SMOKE_WIF"
export SMOKE_WIF

# ---- JavaScript libraries ------------------------------------------------------------------
for lib in eosjs proton; do
    node "$HERE/clients/api-client-smoke.mjs" --lib "$lib" --url "$B_URL" --account "$ACCOUNT" --timeout "$STATUS_TIMEOUT" \
        || fails=$((fails + 1))
done

# ---- cleos -------------------------------------------------------------------------------------
wait_included() { # $1=label $2=txid
    local stop=$((SECONDS + STATUS_TIMEOUT)) st=""
    while ((SECONDS < stop)); do
        st="$(post /v1/chain/get_transaction_status "{\"id\":\"$2\"}" | jget status || true)"
        [[ "$st" == "included" ]] && { ok "$1: get_transaction_status included"; return 0; }
        [[ "$st" == "execution_failed" || "$st" == "expired" ]] && break
        sleep 1
    done
    fail "$1: get_transaction_status is '$st' (want included)"
}

# keosd, which cleos starts for the wallet, writes under $HOME; the image's default
# home may not be writable for the container user, so give it one that is.
docker run -d --rm --name "$CONTAINER" --network host -e HOME=/tmp/cleos-home --entrypoint sleep "$IMAGE" 900 >/dev/null
docker exec "$CONTAINER" mkdir -p /tmp/cleos-home
# The image is a bare ubuntu:22.04 with the Leap binaries; cleos needs libcurl at run time.
docker exec -u root "$CONTAINER" sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq libcurl4 >/dev/null' \
    || { echo "FAIL [cleos] could not install libcurl4 into the container"; exit 1; }
trap 'docker rm -f "$CONTAINER" >/dev/null 2>&1 || true' EXIT
cleos() { docker exec "$CONTAINER" cleos "$@"; }
if ! wallet_out="$(cleos wallet create -n smoke --to-console 2>&1)"; then
    # Say why: this output used to be thrown away, which hid the cause.
    fail "wallet create: $(sed -E 's/PW5[A-Za-z0-9]{40,}/<password>/g' <<<"$wallet_out" | tail -5)"
    exit 1
fi
# The key goes in on stdin: on the command line it would show in the process list.
printf '%s\n' "$SMOKE_WIF" | docker exec -i "$CONTAINER" cleos wallet import -n smoke >/dev/null 2>&1 \
    || { fail "wallet import"; exit 1; }

b_info="$(post /v1/chain/get_info '{}')"
chain="$(jget chain_id <<<"$b_info")"
head="$(jget head_block_num <<<"$b_info")"
key="$(post /v1/chain/get_account "{\"account_name\":\"$ACCOUNT\"}" \
    | python3 -I -c 'import json,sys; print([p for p in json.load(sys.stdin)["permissions"] if p["perm_name"]=="active"][0]["required_auth"]["keys"][0]["key"])')"
cleos version client 2>&1 | head -1 | sed 's/^/     cleos /'

if out="$(cleos -u "$B_URL" get info 2>&1)" && [[ "$(jget chain_id <<<"$out")" == "$chain" ]]; then ok "get info"; else fail "get info: $out"; fi
if out="$(cleos -u "$B_URL" get account "$ACCOUNT" -j 2>&1)" && [[ "$(jget account_name <<<"$out")" == "$ACCOUNT" ]]; then
    ok "get account -j"; else fail "get account -j: ${out:0:300}"; fi
if out="$(cleos -u "$B_URL" get account "$ACCOUNT" 2>&1)" && grep -q 'permissions:' <<<"$out"; then
    ok "get account (text)"; else fail "get account (text): ${out:0:300}"; fi
blk=$((head - 1))
if out="$(cleos -u "$B_URL" get block "$blk" 2>&1)" && [[ "$(jget block_num <<<"$out")" == "$blk" ]]; then
    ok "get block $blk"; else fail "get block $blk: ${out:0:300}"; fi

# Push with -j: the JSON response, exit code from processed.except.
n1="$(fresh_name j)"
set +e
out="$(cleos -u "$B_URL" create account -j "$ACCOUNT" "$n1" "$key" "$key" 2>/dev/null)"; rc=$?
set -e
tx1="$(jget transaction_id <<<"$out" 2>/dev/null || true)"
except="$(jget processed.except <<<"$out" 2>/dev/null || true)"
if [[ $rc -eq 0 && "$tx1" =~ ^[0-9a-f]{64}$ && -z "$except" ]]; then
    ok "create account -j $n1: exit 0, transaction $tx1"
    wait_included "create account -j" "$tx1"
else
    fail "create account -j $n1: exit $rc, transaction '$tx1', except '${except:0:200}', output ${out:0:300}"
fi

# Push without -j: the documented "failed transaction" line, exit 0.
n2="$(fresh_name p)"
set +e
out="$(cleos -u "$B_URL" create account "$ACCOUNT" "$n2" "$key" "$key" 2>&1)"; rc=$?
set -e
documented='^failed transaction: ([0-9a-f]{64})  <unknown> bytes  <unknown> us$'
line="$(grep -E "$documented" <<<"$out" | head -1 || true)"
if [[ $rc -eq 0 && -n "$line" ]] && ! grep -q 'executed transaction' <<<"$out"; then
    tx2="$(sed -E "s/$documented/\\1/" <<<"$line")"
    ok "create account $n2 (no -j): exit 0 and the documented 'failed transaction' line for an admitted push"
    wait_included "create account (no -j)" "$tx2"
elif grep -q 'executed transaction' <<<"$out"; then
    fail "create account (no -j) now prints a receipt; docs/http-api-compatibility.md says it cannot. Update the doc and this check together: ${out:0:300}"
else
    fail "create account (no -j): exit $rc, output does not match the documented behavior: ${out:0:400}"
fi

echo "client smoke: $([[ $fails -eq 0 ]] && echo PASS || echo "FAIL ($fails)")"
exit $((fails > 0))
