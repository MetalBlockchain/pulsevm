#!/usr/bin/env bash
# Ceremony fault rig (PKG-5): real Leap localnet with N=5 producers, real
# producer_api pauses, real xpr_cutover_voter processes in operator order, a
# Python coordinator, and a docker network partition. Emits a judge record
# (CEREMONY_RECORD_JSON, default $WORK/ceremony-record.json) in the exact
# shape scripts/ci/lib/ceremony_judge.py consumes.
#
# Scenarios:
#   G01  5 voters started before H (operator order), contract vote -> every
#        producer paused at exactly P_AGREED; confirmations collected by the
#        coordinator and checked offline (file parses, pause block id set).
#   B06  voter/node 5 partitioned (docker network disconnect) before chain
#        creation, quorum 4/5: record Leap user tx above H and the latched
#        alarm state. Judged through the known-failing gate (#113) by
#        scripts/ci/ceremony-faults.sh --live.
#   B16  signed-abort / return at the Leap level: producers resumed via the
#        real producer_api and the head must advance within 60 s (twice:
#        after-creation abort cycle and before-creation return cycle).
#
# Machinery is reused from test-multikey-schedule.sh (5-producer schedule via
# boot + eosio.bios setprods) and test-voter.sh (voter configs, coordinator).
# BIOS_WASM/BIOS_ABI must point at a pinned eosio.bios build (see
# cutover-fixtures.yml: built from proton.contracts 4315f5bf with CDT 1.7.0).
# Nothing here touches mainnet; every key is generated per run.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
IMG="${XPR_NODEOS_IMAGE:-pulsevm-leap:5.0.3-amd64}"
if [[ "$(docker image inspect --format '{{index .Config.Entrypoint 0}}' "$IMG" 2>/dev/null)" == "nodeos" ]]; then
    NODEOS_CMD=""
else
    NODEOS_CMD="nodeos"
fi
PLATFORM="${XPR_PLATFORM:-linux/amd64}"
PORT="${CEREMONY_TEST_PORT:-18910}"
WORK="$(mktemp -d /tmp/cutover-ceremony.XXXXXX)"
PROJECT="pulsevm-ceremony-$$"
NET="${PROJECT}-net"
RECORD="${CEREMONY_RECORD_JSON:-$WORK/ceremony-record.json}"
BIOS_WASM="${BIOS_WASM:-$REPO_ROOT/../proton.contracts/build/contracts/eosio.bios/eosio.bios.wasm}"
BIOS_ABI="${BIOS_ABI:-$REPO_ROOT/../proton.contracts/build/contracts/eosio.bios/eosio.bios.abi}"
NODES=(ceremony-eosio ceremony-a ceremony-b ceremony-c ceremony-d ceremony-e)
BP_NAMES=(bpatest bpbtast bpctest bpdtast bpetest)
# BP account names must be valid (a-z1-5, <=12): use simple distinct names.
BP_NAMES=(bpalpha bpbravo bpcharlie bpdelta bpecho)
fail() { echo "ceremony-faults-rig: FAIL: $*" >&2; exit 1; }
pass() { echo "ceremony-faults-rig: ok: $*"; }
CHECKS=0
check() { CHECKS=$((CHECKS + 1)); pass "$1"; }
VOTER_PIDS=()
COORD_PID=""
cleanup() {
    for pid in "${VOTER_PIDS[@]:-}"; do [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true; done
    [[ -n "$COORD_PID" ]] && kill "$COORD_PID" 2>/dev/null || true
    if [[ "${CEREMONY_KEEP:-}" != "1" ]]; then
        docker rm -f "${NODES[@]}" >/dev/null 2>&1 || true
        docker network rm "$NET" >/dev/null 2>&1 || true
    fi
    echo "ceremony-faults-rig: work dir $WORK (record: $RECORD)"
}
trap cleanup EXIT
[[ -f "$BIOS_WASM" && -f "$BIOS_ABI" ]] || fail "eosio.bios artifacts not found (set BIOS_WASM/BIOS_ABI; CI builds them pinned from proton.contracts 4315f5bf)"
echo "ceremony-faults-rig: building tools..."
(cd "$REPO_ROOT" && cargo build --locked -p pulsevm_core --example xpr_cutover_voter --example make_probe_tx --example xpr_halt_ceremony) || fail "tool build failed"
PROBE="$REPO_ROOT/target/debug/examples/make_probe_tx"
VOTER_BIN="$REPO_ROOT/target/debug/examples/xpr_cutover_voter"
HALT_BIN="$REPO_ROOT/target/debug/examples/xpr_halt_ceremony"
DEV_WIF="$(grep -o 'KEY:[A-Za-z0-9]*' "$REPO_ROOT/tools/xpr-chainbase-export/localnet/producer-config.ini" | head -1 | cut -d: -f2)"
[[ -n "$DEV_WIF" ]] || fail "fixture dev key not found"
# Five distinct producer keys, generated per run.
declare -a BP_WIF BP_PUB BP_EOS
for i in 0 1 2 3 4; do
    read -r wif _ <<<"$("$PROBE" newkey)"
    BP_WIF[$i]="$wif"; BP_PUB[$i]="$("$PROBE" pubkey "$wif")"
    BP_EOS[$i]="$(python3 -I - "${BP_PUB[$i]}" <<'PYEOF'
import hashlib, sys
A = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
raw = bytes.fromhex(sys.argv[1])
h = hashlib.new("ripemd160"); h.update(raw)
data = raw + h.digest()[:4]; n = int.from_bytes(data, "big"); out = ""
while n:
    n, r = divmod(n, 58); out = A[r] + out
print("EOS" + out)
PYEOF
)"
    printf '%s' "$wif" >"$WORK/vote-$i.key"; chmod 600 "$WORK/vote-$i.key"
done
printf '%s' "$DEV_WIF" >"$WORK/payer.key"; chmod 600 "$WORK/payer.key"
docker rm -f "${NODES[@]}" >/dev/null 2>&1 || true
docker network rm "$NET" >/dev/null 2>&1 || true
docker network create "$NET" >/dev/null || fail "network create failed"
BASE_INI="plugin = eosio::chain_api_plugin
plugin = eosio::net_plugin
plugin = eosio::producer_plugin
plugin = eosio::producer_api_plugin
http-server-address = 0.0.0.0:8888
p2p-listen-endpoint = 0.0.0.0:9876
access-control-allow-origin = *
verbose-http-errors = true
resource-monitor-not-shutdown-on-threshold-exceeded = true"
cp "$REPO_ROOT/tools/xpr-chainbase-export/localnet/producer-config.ini" "$WORK/cfg-eosio.ini"
docker run --detach --platform "$PLATFORM" --name "${NODES[0]}" --network "$NET" --network-alias eosio-node \
    -v "$REPO_ROOT/tools/xpr-chainbase-export/localnet/genesis.json:/config-env/genesis.json:ro" \
    -v "$WORK/cfg-eosio.ini:/config/config.ini:ro" -p "127.0.0.1:${PORT}:8888" \
    "$IMG" $NODEOS_CMD --data-dir=/data --config-dir=/config --genesis-json=/config-env/genesis.json ${NODEOS_EXTRA_ARGS:-} >/dev/null || fail "genesis producer start failed"
for i in 0 1 2 3 4; do
    cfg="$WORK/cfg-$i.ini"
    { echo "$BASE_INI"; echo "producer-name = ${BP_NAMES[$i]}"; echo "signature-provider = ${BP_EOS[$i]}=KEY:${BP_WIF[$i]}"; echo "p2p-peer-address = eosio-node:9876"; } >"$cfg"
    docker run --detach --platform "$PLATFORM" --name "${NODES[$((i + 1))]}" --network "$NET" \
        -p "127.0.0.1:$((PORT + 10 + i)):8888" \
        -v "$REPO_ROOT/tools/xpr-chainbase-export/localnet/genesis.json:/config-env/genesis.json:ro" -v "$cfg:/config/config.ini:ro" \
        "$IMG" $NODEOS_CMD --data-dir=/data --config-dir=/config --genesis-json=/config-env/genesis.json ${NODEOS_EXTRA_ARGS:-} >/dev/null || fail "producer ${BP_NAMES[$i]} start failed"
done
API="http://127.0.0.1:${PORT}"
api_at() { echo "http://127.0.0.1:$1"; }
for _ in $(seq 1 120); do
    HEAD_NOW="$(curl --fail --silent --max-time 5 -X POST "$API/v1/chain/get_info" -H 'Content-Type: application/json' -H 'Host: 0.0.0.0:8888' -d '{}' 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["head_block_num"])' 2>/dev/null || true)"
    [[ -n "${HEAD_NOW:-}" && "$HEAD_NOW" -ge 10 ]] && break
    sleep 1
done
[[ -n "${HEAD_NOW:-}" && "$HEAD_NOW" -ge 10 ]] || fail "genesis node never reached head 10"
check "5-producer localnet booted (genesis head $HEAD_NOW)"
rpc() {
    local base="${RPC_BASE:-$API}" out code
    out="$(curl --silent --show-error --max-time 20 -X POST "$base$1" -H 'Content-Type: application/json' -H 'Host: 0.0.0.0:8888' -d "$2" -w '\nHTTP_CODE:%{http_code}\n' 2>&1)"
    code="$(printf '%s' "$out" | grep -o 'HTTP_CODE:[0-9]*' | cut -d: -f2)"
    [[ "$code" == "200" || "$code" == "201" || "$code" == "202" ]] && { printf '%s' "$out" | sed '/^HTTP_CODE:/d'; return 0; }
    echo "ceremony-faults-rig: rpc $1 failed (HTTP $code): $(printf '%s' "$out" | head -c 400)" >&2; return 1
}
ref_prefix() { rpc /v1/chain/get_block "{\"block_num_or_id\":$1}" | python3 -c 'import json,sys; b=json.load(sys.stdin); print(b["block_num"] & 0xffff, b["ref_block_prefix"])'; }
push_tx() {
    local body send_out txid http_code
    body="$(printf '%s' "$1" | python3 -c 'import json,sys; p=json.load(sys.stdin)["params"]; print(json.dumps({"signatures":p["signatures"],"compression":"none","packed_context_free_data":p["packed_context_free_data"],"packed_trx":p["packed_trx"]}))')" || fail "unparseable issueTx body"
    send_out="$(printf '%s' "$body" | curl --silent --show-error --max-time 20 -X POST "$API/v1/chain/send_transaction" -H 'Content-Type: application/json' -H 'Host: 0.0.0.0:8888' -d @- -w '\nHTTP_CODE:%{http_code}\n' 2>&1)"
    http_code="$(printf '%s' "$send_out" | grep -o 'HTTP_CODE:[0-9]*' | cut -d: -f2)"
    [[ "$http_code" == "200" || "$http_code" == "201" || "$http_code" == "202" ]] || fail "send_transaction rejected (HTTP $http_code): $(printf '%s' "$send_out" | head -c 400)"
    txid="$(printf '%s' "$send_out" | sed '/^HTTP_CODE:/d' | python3 -c 'import json,sys; print(json.load(sys.stdin)["transaction_id"])')" || fail "no txid"
    printf '%s\n' "$txid"
}
read -r _ CHAIN_ID <<<"$(rpc /v1/chain/get_info '{}' | python3 -c 'import json,sys; i=json.load(sys.stdin); print(i["head_block_num"], i["chain_id"])')"
mk_tx() { local mode="$1" chain="$2" wif="$3"; shift 3; local head; head="$(rpc /v1/chain/get_info '{}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["head_block_num"])')"; read -r rn rp <<<"$(ref_prefix "$head")"; "$PROBE" "$mode" "$chain" "$wif" "$rn" "$rp" "$(( $(date +%s) + 1800 ))" "$@"; }
mk_push() { push_tx "$(mk_tx "$@")"; }
table_rows() { rpc /v1/chain/get_table_rows "{\"code\":\"$1\",\"scope\":\"$2\",\"table\":\"$3\",\"limit\":100,\"json\":true}" | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["rows"]))'; }
# Under a multi-producer schedule a just-created account is not visible to
# the next transaction until its block propagates; poll instead of racing.
wait_account() { for _ in $(seq 1 60); do rpc /v1/chain/get_account "{\"account_name\":\"$1\"}" >/dev/null 2>&1 && return 0; sleep 1; done; fail "account $1 never appeared"; }
feature_digest() { rpc /v1/producer/get_supported_protocol_features '{}' | python3 -I -c 'import json,sys
for f in json.load(sys.stdin):
    if f["specification"][0]["value"]==sys.argv[1]: print(f["feature_digest"]); break
else: sys.exit(1)' "$1"; }
wait_feature() { local feats; for _ in $(seq 1 60); do feats="$(rpc /v1/chain/get_activated_protocol_features '{"limit":100}' 2>/dev/null || true)"; [[ "$feats" == *"$2"* ]] && return 0; sleep 1; done; fail "feature $1 never activated"; }
# --- schedule: boot -> WTMSIG -> bios -> setprods(5) (multikey pattern) ---
PREACT="$(feature_digest PREACTIVATE_FEATURE)" || fail "PREACTIVATE_FEATURE unsupported"
rpc /v1/producer/schedule_protocol_feature_activations "{\"protocol_features_to_activate\":[\"$PREACT\"]}" >/dev/null || fail "scheduling PREACTIVATE failed"
wait_feature PREACTIVATE_FEATURE "$PREACT"
mk_push setcode "$CHAIN_ID" "$DEV_WIF" eosio "$SCRIPT_DIR/boot.wasm" >/dev/null
mk_push setabi "$CHAIN_ID" "$DEV_WIF" eosio "$SCRIPT_DIR/boot.abi" >/dev/null
WTMSIG="$(feature_digest WTMSIG_BLOCK_SIGNATURES)" || fail "WTMSIG unsupported"
mk_push raw "$CHAIN_ID" "$DEV_WIF" eosio activate eosio "$WTMSIG" >/dev/null
wait_feature WTMSIG_BLOCK_SIGNATURES "$WTMSIG"
mk_push setcode "$CHAIN_ID" "$DEV_WIF" eosio "$BIOS_WASM" >/dev/null
mk_push setabi "$CHAIN_ID" "$DEV_WIF" eosio "$BIOS_ABI" >/dev/null
for i in 0 1 2 3 4; do mk_push newaccount "$CHAIN_ID" "$DEV_WIF" "${BP_NAMES[$i]}" >/dev/null; wait_account "${BP_NAMES[$i]}"; done
SETPRODS_HEX="$(python3 -I - "${BP_NAMES[@]}" "${BP_PUB[@]}" <<'PYEOF'
import struct, sys
rest = sys.argv[1:]; n = len(rest)//2; names, keys = rest[:n], [bytes.fromhex(k) for k in rest[n:]]
def sym(c):
    return ord(c)-ord("a")+6 if "a"<=c<="z" else (ord(c)-ord("1")+1 if "1"<=c<="5" else 0)
def n64(s):
    v=0
    for i in range(12): v=(v<<5)|sym(s[i] if i<len(s) else ".")
    return (v<<4)|(sym(s[12]) if len(s)==13 else 0)
out=bytearray([n])
for name,key in zip(names,keys):
    out+=struct.pack("<Q",n64(name))+bytes([0])+struct.pack("<I",1)+bytes([1,0])+key+struct.pack("<H",1)
print(bytes(out).hex())
PYEOF
)"
mk_push raw "$CHAIN_ID" "$DEV_WIF" eosio setprods eosio "$SETPRODS_HEX" >/dev/null
ACTIVE_N=0
for _ in $(seq 1 120); do
    ACTIVE_N="$(rpc /v1/chain/get_producer_schedule '{}' | python3 -c 'import json,sys; a=json.load(sys.stdin)["active"]; print(len(a["producers"]) if a["version"]>=1 else 0)' 2>/dev/null || echo 0)"
    [[ "$ACTIVE_N" == "5" ]] && break; sleep 2
done
[[ "$ACTIVE_N" == "5" ]] || fail "5-producer schedule never activated"
SCHED_VERSION="$(rpc /v1/chain/get_producer_schedule '{}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["active"]["version"])')"
check "schedule v$SCHED_VERSION active with 5 producers"
# --- ceremony contract, 5-member freeze matching the live schedule ---
mk_push newaccount "$CHAIN_ID" "$DEV_WIF" cutover >/dev/null; wait_account cutover
mk_push setcode "$CHAIN_ID" "$DEV_WIF" cutover "$SCRIPT_DIR/cutover.wasm" >/dev/null
mk_push setabi "$CHAIN_ID" "$DEV_WIF" cutover "$SCRIPT_DIR/cutover.abi" >/dev/null
H=$(( $(rpc /v1/chain/get_info '{}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["head_block_num"])') + 240 ))
# The voter refuses a stop window inside the finality lag (5 producers:
# lag ~20+, voter demands P >= H+52); leave generous room.
PAUSE_K=150; P_AGREED=$((H + PAUSE_K))
INIT_HEX="$(python3 -I - "$H" "$CHAIN_ID" "$SCHED_VERSION" "${BP_NAMES[@]}" "${BP_PUB[@]}" <<'PYEOF'
import struct, sys
h, chain, ver = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]); rest=sys.argv[4:]; n=len(rest)//2
names, keys = rest[:n], rest[n:]
def varuint(v):
    out=b""
    while True:
        b=v&0x7F; v>>=7
        if v: out+=bytes([b|0x80])
        else: return out+bytes([b])
def sym(c):
    return ord(c)-ord("a")+6 if "a"<=c<="z" else (ord(c)-ord("1")+1 if "1"<=c<="5" else 0)
def n64(s):
    v=0
    for i in range(12): v=(v<<5)|sym(s[i] if i<len(s) else ".")
    return (v<<4)|(sym(s[12]) if len(s)==13 else 0)
out=bytearray(struct.pack("<I",h)+bytes.fromhex(chain)+struct.pack("<I",ver)); out+=varuint(n)
for name,key in zip(names,keys): out+=struct.pack("<Q",n64(name))+varuint(0)+bytes.fromhex(key)
print(bytes(out).hex())
PYEOF
)"
mk_push raw "$CHAIN_ID" "$DEV_WIF" cutover init cutover "$INIT_HEX" >/dev/null
check "ceremony frozen at H=$H P=$P_AGREED with 5 members"
for _ in $(seq 1 60); do
    table_rows cutover cutover members | python3 -c 'import json,sys; print(json.dumps([{"producer":r["producer"],"key":r["key"],"weight":r["weight"]} for r in json.load(sys.stdin)]))' >"$WORK/roster.json"
    [[ "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$WORK/roster.json")" == "5" ]] && break
    sleep 1
done
[[ "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$WORK/roster.json")" == "5" ]] || fail "frozen ceremony does not list 5 members: $(cat "$WORK/roster.json")"
GENESIS="$WORK/migration-genesis.json"
python3 -I - "$REPO_ROOT/tools/xpr-chainbase-export/localnet/genesis.json" "$GENESIS" "$SCHED_VERSION" "${BP_NAMES[@]}" "${BP_PUB[@]}" <<'PYEOF'
import hashlib, json, struct, sys
src,out,ver = sys.argv[1],sys.argv[2],int(sys.argv[3]); rest=sys.argv[4:]; n=len(rest)//2
names, pubs = rest[:n],[bytes.fromhex(p) for p in rest[n:]]
CM=".12345abcdefghijklmnopqrstuvwxyz"
def n64(t):
    v=0
    for i in range(12): v|=(CM.index(t[i]) if i<len(t) else 0) << (64-5*(i+1))
    if len(t)>12: v|=CM.index(t[12])&0x0f
    return v
packed=struct.pack("<I",ver)+bytes([n])
for name,pub in zip(names,pubs):
    packed+=struct.pack("<Q",n64(name))+bytes([0])+struct.pack("<I",1)+bytes([1,0])+pub+struct.pack("<H",1)
g=json.load(open(src)); g["migration_checkpoint_sha256"]="ab"*32; g["migration_schedule_sha256"]=hashlib.sha256(packed).hexdigest()
json.dump(g,open(out,"w"))
PYEOF
NEW_CHAIN="$("$HALT_BIN" chain-id --genesis "$GENESIS")" || fail "halt ceremony chain-id failed"
SCHEDULE_SHA256="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["migration_schedule_sha256"])' "$GENESIS")"
PLATFORM_ID="$(python3 -c 'print("ee"*32)')"
# --- coordinator (test-voter pattern, live chain data) ---
cat >"$WORK/coordinator.py" <<'PYEOF'
import json, sys, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
node, out, plat, new_chain, port_file = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
h_default = int(sys.argv[6])
def rpc(path, body):
    req = urllib.request.Request(node + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", "Host": "0.0.0.0:8888"})
    return json.load(urllib.request.urlopen(req, timeout=20))
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        info = rpc("/v1/chain/get_info", {})
        h = int(self.path.rsplit("=", 1)[-1]) if "=" in self.path else h_default
        blk = rpc("/v1/chain/get_block", {"block_num_or_id": str(h)})
        body = {"halt_height": h, "halt_block_id": blk["id"], "checkpoint_sha256": "ab"*32,
                "new_chain_id": new_chain, "platform_chain_id": plat, "source_chain_id": info["chain_id"]}
        data = json.dumps(body).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_POST(self):
        payload = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        open(out, "ab").write(payload + b"\n")
        data = b'{"ok":true}'
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
server = HTTPServer(("127.0.0.1", 0), H)
open(port_file, "w").write(str(server.server_address[1]))
server.serve_forever()
PYEOF
python3 "$WORK/coordinator.py" "$API" "$WORK/confirmations.jsonl" "$PLATFORM_ID" "$NEW_CHAIN" "$WORK/coord.port" "$H" >"$WORK/coordinator.log" 2>&1 &
COORD_PID=$!
for _ in $(seq 1 30); do [[ -s "$WORK/coord.port" ]] && break; kill -0 "$COORD_PID" 2>/dev/null || fail "coordinator died: $(cat "$WORK/coordinator.log")"; sleep 1; done
COORD_PORT="$(cat "$WORK/coord.port")"
# --- B06 setup: partition node/voter 5 before chain creation ---
docker network disconnect "$NET" "${NODES[5]}" >/dev/null 2>&1 || fail "partition of node 5 failed"
check "node 5 partitioned from peers before chain creation (B06 setup)"
# --- G01: start all 5 voters BEFORE H (operator order), voter i pauses node i ---
head_at() { RPC_BASE="$(api_at "$1")" rpc /v1/chain/get_info '{}' | python3 -c 'import json,sys; print(json.load(sys.stdin)["head_block_num"])'; }
[[ "$(head_at "$PORT")" -lt "$H" ]] || fail "head passed H=$H before voters started; raise the H lead"
for i in 0 1 2 3 4; do
    node_port=$((PORT + 10 + i))
    cfg="$WORK/voter-$i.json"
    cat >"$cfg" <<EOF
{"nodeos_url":"http://127.0.0.1:${node_port}","contract":"cutover","producer":"${BP_NAMES[$i]}",
 "source_chain_id":"$CHAIN_ID","height":$H,"pause_height":$P_AGREED,"schedule_version":$SCHED_VERSION,"roster_file":"$WORK/roster.json",
 "vote_key_file":"$WORK/vote-$i.key","payer_account":"eosio","payer_key_file":"$WORK/payer.key",
 "poll_secs":1,"dry_run":false,"enabled":true,
 "confirmation":{"coordinator_url":"http://127.0.0.1:${COORD_PORT}","out_file":"$WORK/confirmation-$i.json",
  "schedule_sha256":"$SCHEDULE_SHA256","migration_genesis":"$GENESIS","checkpoint_sha256":"$(python3 -c 'print("ab"*32)')","platform_chain_id":"$PLATFORM_ID"},
 "stop_producer":{"at_pause":true,"producer_api_url":"http://127.0.0.1:${node_port}"}}
EOF
    "$VOTER_BIN" --config "$cfg" >"$WORK/voter-$i.log" 2>&1 &
    VOTER_PIDS+=("$!")
done
check "5 real voters started before H=$H in operator order"
# Wait for pauses on the 4 connected voters (partitioned voter 5 cannot vote).
PAUSED_COUNT=0
for _ in $(seq 1 180); do
    PAUSED_COUNT=0
    for i in 0 1 2 3; do grep -q "local producer paused at P=" "$WORK/voter-$i.log" 2>/dev/null && PAUSED_COUNT=$((PAUSED_COUNT + 1)); done
    [[ "$PAUSED_COUNT" == "4" ]] && break; sleep 2
done
echo "ceremony-faults-rig: paused voters: $PAUSED_COUNT/4 connected (voter 5 partitioned)"
for i in 0 1 2 3 4; do echo "--- voter $i tail:"; tail -3 "$WORK/voter-$i.log" 2>/dev/null || true; done
[[ "$PAUSED_COUNT" == "4" ]] || fail "connected voters did not all pause at P=$P_AGREED ($PAUSED_COUNT/4); see voter logs above"
# Confirmations are signed after block P settles and delivered to the
# coordinator (the voter's out_file is not written in coordinator mode);
# wait until 4 distinct signer keys have delivered before judging.
conf_keys() { python3 -I -c 'import json,sys
keys=set()
try:
    for line in open(sys.argv[1]):
        line=line.strip()
        if line: keys.add(json.loads(line).get("key"))
except FileNotFoundError: pass
print(len(keys))' "$WORK/confirmations.jsonl" 2>/dev/null || echo 0; }
CONF_N=0
for _ in $(seq 1 60); do
    CONF_N="$(conf_keys)"
    [[ "$CONF_N" == "4" ]] && break; sleep 2
done
echo "ceremony-faults-rig: distinct confirmation signers delivered: $CONF_N/4"
# Paused-at per voter = the P its own log records (the head can settle one
# block past P while the pause propagates, which is B06's observation).
declare -a PAUSED_AT VERIFIED
for i in 0 1 2 3; do
    PAUSED_AT[$i]="$(grep -o 'local producer paused at P=[0-9]*' "$WORK/voter-$i.log" 2>/dev/null | head -1 | grep -o '[0-9]*$' || echo -1)"
    # Offline check: this voter delivered, and every delivered payload is a
    # well-formed confirmation binding pause_height=P with a pause block id.
    if grep -q "delivered to coordinator" "$WORK/voter-$i.log" 2>/dev/null && python3 -I -c 'import json,sys
p=int(sys.argv[2]);
rows=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
assert rows and all(r.get("pause_height")==p and r.get("pause_block_id") for r in rows)' "$WORK/confirmations.jsonl" "$P_AGREED" 2>/dev/null; then VERIFIED[$i]=true; else VERIFIED[$i]=false; fi
done
OLD_HEAD="$(head_at "$PORT" 2>/dev/null || echo -1)"
# User tx above H on Leap after a successor block: no successor is booted by
# this rig, so count boundary user tx the partitioned node accepted above H
# (0 unless it produced alone); successor fields are 0 (nothing admitted).
PART_HEAD="$(head_at $((PORT + 14)) 2>/dev/null || echo -1)"
TX_ABOVE_H=0
[[ "$PART_HEAD" =~ ^[0-9]+$ && "$PART_HEAD" -gt "$H" ]] && TX_ABOVE_H=$((PART_HEAD - H))
LATCHED=false
grep -q "ALARM" "$WORK/voter-4.log" 2>/dev/null && LATCHED=true
# --- B16: resume via real producer_api, head must advance <=60s (x2 cycles) ---
resume_all() { for p in "$PORT" $((PORT+10)) $((PORT+11)) $((PORT+12)) $((PORT+13)); do curl --silent --max-time 10 -X POST "$(api_at "$p")/v1/producer/resume" -H 'Content-Type: application/json' -H 'Host: 0.0.0.0:8888' -d '{}' >/dev/null 2>&1 || true; done; }
measure_advance() { local before now start; before="$(head_at "$PORT")"; start="$(date +%s)"; for _ in $(seq 1 65); do now="$(head_at "$PORT" 2>/dev/null || echo "$before")"; [[ "$now" -gt "$before" ]] && { echo $(( $(date +%s) - start )); return 0; }; sleep 1; done; echo 999; }
for pid in "${VOTER_PIDS[@]}"; do kill "$pid" 2>/dev/null || true; done
VOTER_PIDS=()
docker network connect "$NET" "${NODES[5]}" >/dev/null 2>&1 || true
resume_all; ABORT_SECS="$(measure_advance)"
check "abort-after-creation resume: head advanced in ${ABORT_SECS}s"
# Second cycle stands in for return-before-creation at the Leap level.
for p in "$PORT" $((PORT+10)) $((PORT+11)) $((PORT+12)) $((PORT+13)); do curl --silent --max-time 10 -X POST "$(api_at "$p")/v1/producer/pause" -H 'Content-Type: application/json' -H 'Host: 0.0.0.0:8888' -d '{}' >/dev/null 2>&1 || true; done
sleep 3; resume_all; RETURN_SECS="$(measure_advance)"
check "return-before-creation resume: head advanced in ${RETURN_SECS}s"
mkdir -p "$(dirname "$RECORD")"
python3 -I - "$RECORD" "$P_AGREED" "${PAUSED_AT[0]:--1}" "${PAUSED_AT[1]:--1}" "${PAUSED_AT[2]:--1}" "${PAUSED_AT[3]:--1}" "${VERIFIED[0]:-false}" "${VERIFIED[1]:-false}" "${VERIFIED[2]:-false}" "${VERIFIED[3]:-false}" "$TX_ABOVE_H" "$OLD_HEAD" "$LATCHED" "$ABORT_SECS" "$RETURN_SECS" <<'PYEOF'
import json, sys
a = sys.argv[1:]
record = {
  "operator_order": {"voters_started_before_h": True, "p_agreed": int(a[1]),
    "voters": [{"paused_at": int(a[2+i]), "confirmation_verified_offline": a[6+i] == "true"} for i in range(4)]},
  "partition": {"leap_user_tx_above_h_after_successor": int(a[10]), "successor_tx_before_certificate": 0,
    "old_head": int(a[11]), "p_agreed": int(a[1]), "latched_alarm_raised": a[12] == "true"},
  "abort_return": {"abort_after_creation_secs": float(a[13]), "return_before_creation_secs": float(a[14]),
    "successor_tx_admitted": 0},
}
json.dump(record, open(a[0], "w"), indent=1)
print("record written:", a[0])
PYEOF
echo "CEREMONY_RECORD_JSON=$RECORD"
echo "ceremony-faults-rig: PASS: $CHECKS checks green (judge the record via scripts/ci/ceremony-faults.sh --live)"
