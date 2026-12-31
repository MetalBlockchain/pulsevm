#!/usr/bin/env bash
# Client, API and poller parity at LIVE (PKG-4): WharfKit reads, the
# client-matrix live reads, get_required_keys at LIVE (C22 first half), the
# push-side matrix captures judged by client-matrix --responses: every
# endpoint refuses each invalid push at submission with the exact #75 reason.
# Then the B01
# chain-id pair (signed with the source chain id refused, signed with the
# get_info id included), and the C19 exchange poller over fresh deposits.
# Push captures and the poller need the real eosio.token, so they run only
# under HANDOVER_FIXTURE=xpr (the same SKIP convention as 27-xpr-delta-writes);
# the reads, C22-LIVE and B01 run on every rehearsal. Restart legs are NOT
# done here: the hook environment exposes no supported node-restart path
# (PULSEVM_NETDIR is paths only), so C19's restart step-back runs on the
# compat cluster in the nightly client-idle workflow, and the SHiP resume
# leg (C36/C37) is the follower's forced reconnect in 30-ship-follower.sh.
set -euo pipefail

# Judging plumbing only: every judge this hook feeds must go red on its
# canned regressions before a live run is believed.
if [[ "${1:-}" == --self-test ]]; then
    here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    clients="$here/../../clients"
    node "$clients/client-matrix.mjs" --self-test
    node "$clients/exchange-poller.mjs" --self-test
    node "$clients/required-keys.mjs" --self-test
    node "$clients/idle-expiry.mjs" --self-test
    tmp="$(mktemp -d)"
    python3 -I -c 'import json,sys; msg="transaction error: apply error: eosio assert failed: overdrawn balance"; body={"code":500,"message":"Internal Service Error","error":{"code":3050003,"name":"eosio_assert_message_exception","what":"eosio_assert_message assertion failure","details":[{"message":msg}]}}; json.dump({"overdraft":{"nodes":{"node1":{"http_status":500,"body":body}}}}, open(sys.argv[1],"w"))' "$tmp/responses.json"
    node "$clients/client-matrix.mjs" --responses "$tmp/responses.json"
    rm -rf "$tmp"
    echo "post-live clients: self-test ok (judges go red on regressions; live legs need the network)"
    exit 0
fi

repo="${REPO_ROOT:?run-handover hook is missing REPO_ROOT}"
url="${PULSEVM_V1_URL:?post-live hook is missing PULSEVM_V1_URL}"
chain="${PULSEVM_CHAIN_ID:?post-live hook is missing PULSEVM_CHAIN_ID}"
probe="${PROBE_BIN:?post-live hook is missing PROBE_BIN}"
key_file="${LEAP_EOSIO_KEY_FILE:?post-live hook is missing LEAP_EOSIO_KEY_FILE}"
evidence="${HOOK_EVIDENCE_PREFIX:?post-live hook is missing HOOK_EVIDENCE_PREFIX}"
fixture_dir="${XPR_FIXTURE_DIR:-}"
clients_dir="$repo/scripts/ci/clients"

[[ -x "$probe" ]] || { echo "post-live clients: probe binary is not executable" >&2; exit 1; }
[[ -s "$key_file" ]] || { echo "post-live clients: EOSIO signing key is missing" >&2; exit 1; }
command -v node >/dev/null || { echo "post-live clients: node is required and was not found" >&2; exit 1; }

# The matrix/poller are dependency-free, but WharfKit and the required-keys
# capture load the pinned client libraries; install from the lockfiles when
# the workflow step has not already.
for dir in "$clients_dir" "$clients_dir/parity"; do
    if [[ ! -d "$dir/node_modules" ]]; then
        (cd "$dir" && npm ci --ignore-scripts --no-audit --no-fund) \
            || { echo "post-live clients: npm ci failed in $dir" >&2; exit 1; }
    fi
done

echo "post-live clients: WharfKit get_info/get_account"
PARITY_API_URL="$url" PARITY_CHAIN_ID="$chain" PARITY_ACCOUNT=eosio \
    node "$clients_dir/parity/wharfkit-smoke.mjs"

echo "post-live clients: client-matrix live reads"
matrix_args=()
if [[ "${HANDOVER_FIXTURE:-}" == xpr ]]; then
    # vtra is fixture voter 1 (populate.sh fixture_name "vtr" 1), staked by
    # its vote, so get_account must carry the voter fields.
    matrix_args+=(--xpr-fixture)
    matrix_args+=(--account vtra)
fi
PARITY_API_URL="$url" node "$clients_dir/client-matrix.mjs" ${matrix_args[@]+"${matrix_args[@]}"}

echo "post-live clients: C22 get_required_keys at LIVE (eosjs, @proton/js)"
traffic_wif="$(cut -d' ' -f1 "${TRAFFIC_KEY_FILE:?post-live hook is missing TRAFFIC_KEY_FILE}")"
[[ -n "$traffic_wif" ]] || { echo "post-live clients: traffic key file is empty" >&2; exit 1; }
[[ "${GITHUB_ACTIONS:-}" == "true" ]] && echo "::add-mask::$traffic_wif"
SMOKE_WIF="$traffic_wif" node "$clients_dir/required-keys.mjs" \
    --url "$url" --account t1 --out "$evidence.required-keys-live.json"
unset traffic_wif

# Push captures, the B01 chain-id pair and the C19 deposits. Writes
# <evidence>.responses.json (fixture only), <evidence>.b01.json and
# <evidence>.poller-input.json (fixture only). Fails the hook on any push
# whose outcome is not the one the matrix/B01 rules require.
python3 -I - "$url" "$chain" "$probe" "$key_file" "$evidence" \
    "${HANDOVER_FIXTURE:-}" "$fixture_dir" "${LEAP_V1_API:-}" "${LEAP_V2_API:-}" "${H:-0}" \
    "${PULSEVM_V1_URLS:-}" "$repo" <<'PYEOF'
import hashlib
import json
import os
import pathlib
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

(url, expected_chain, probe, key_path, evidence, fixture, fixture_dir,
 leap_v1, leap_v2, cut_h, v1_urls_raw) = sys.argv[1:12]

base = url.rstrip("/")
status_roots = [root.rstrip("/") for root in v1_urls_raw.split() if root.strip()]
if base not in status_roots:
    status_roots.insert(0, base)
eosio_key = pathlib.Path(key_path).read_text().split()[0]
if not eosio_key:
    raise SystemExit("post-live clients: EOSIO signing key file is empty")
CHARMAP = ".12345abcdefghijklmnopqrstuvwxyz"

def fail(message):
    print(f"post-live clients: {message}", file=sys.stderr)
    raise SystemExit(1)

def post(path, body, host=None, root=None, timeout=15):
    headers = {"Content-Type": "application/json"}
    if host:
        headers["Host"] = host
    request = urllib.request.Request((root or base).rstrip("/") + path,
        data=json.dumps(body).encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read())
        except (json.JSONDecodeError, UnicodeDecodeError):
            return error.code, {}
    except (urllib.error.URLError, TimeoutError) as error:
        return 0, {"transport_error": str(error)}

def info():
    status, body = post("/v1/chain/get_info", {})
    if status != 200:
        fail(f"get_info returned HTTP {status}")
    if body.get("chain_id", "").lower() != expected_chain.lower():
        fail("get_info chain id differs from the handover signing id")
    return body

def name(value):
    result = 0
    for index in range(12):
        char = value[index] if index < len(value) else "."
        result = (result << 5) | CHARMAP.index(char)
    code = CHARMAP.index(value[12]) if len(value) == 13 else 0
    return (result << 4) | code

def varuint(value):
    encoded = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        encoded.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(encoded)

def probe_tx(mode_args, chain_id):
    head_info = info()
    head = int(head_info["head_block_num"])
    prefix = int.from_bytes(bytes.fromhex(head_info["head_block_id"])[8:12], "little")
    expiration = int(time.time()) + 1800
    mode, rest = mode_args[0], mode_args[1:]
    issue = subprocess.run(
        [probe, mode, chain_id, eosio_key, str(head & 0xFFFF), str(prefix),
         str(expiration), *rest],
        check=True, capture_output=True, text=True)
    params = json.loads(issue.stdout)["params"]
    txid = hashlib.sha256(bytes.fromhex(params["packed_trx"])).hexdigest()
    return params, txid

def push_params(params):
    return post("/v1/chain/push_transaction", {
        "signatures": params["signatures"], "compression": "none",
        "packed_context_free_data": params["packed_context_free_data"],
        "packed_trx": params["packed_trx"]})

def raw_params(code, action, actor, data, chain_id=None):
    return probe_tx(
        ["raw", code, action, actor, data.hex()], (chain_id or expected_chain).lower())

def push_raw(code, action, actor, data, chain_id=None):
    params, txid = raw_params(code, action, actor, data, chain_id=chain_id)
    status, body = push_params(params)
    return status, body, txid

def push_params_at(root, params):
    return post("/v1/chain/push_transaction", {
        "signatures": params["signatures"], "compression": "none",
        "packed_context_free_data": params["packed_context_free_data"],
        "packed_trx": params["packed_trx"]}, root=root)

def push_error_detail(body):
    error = body.get("error") if isinstance(body, dict) else None
    if not isinstance(error, dict):
        return ""
    details = error.get("details")
    parts = []
    if isinstance(details, list):
        for item in details:
            if isinstance(item, dict) and isinstance(item.get("message"), str):
                parts.append(item["message"])
    return " ".join(parts) or str(error.get("what") or "")

def refuse_everywhere(params, label, required_error, expected_name="transaction_exception"):
    nodes = {}
    for root in status_roots:
        status, body = push_params_at(root, params)
        nodes[root] = {"http_status": status, "body": body}
        if status == 200:
            fail(f"{label}: push was admitted at {root} instead of refused")
        error = body.get("error") if isinstance(body, dict) else None
        if status != 500 or not isinstance(error, dict) or error.get("name") != expected_name:
            fail(f"{label}: push at {root} did not answer 500 {expected_name}: "
                 f"HTTP {status} {body}")
        detail = push_error_detail(body)
        if required_error not in detail:
            fail(f"{label}: push at {root} lacks the exact message {required_error!r}: "
                 f"{detail[:400]}")
    return {"nodes": nodes}

def wait_included(txid, label):
    deadline = time.monotonic() + 60
    block_num = None
    while time.monotonic() < deadline:
        status, body = post("/v1/chain/get_transaction_status", {"id": txid})
        state = body.get("status") if status == 200 else None
        if state == "included":
            raw_num = body.get("block_num")
            block_num = int(raw_num) if isinstance(raw_num, int) or (isinstance(raw_num, str) and raw_num.isdigit()) else None
            break
        if state == "expired":
            detail = body.get("last_error") or json.dumps(body, sort_keys=True)
            fail(f"{label}: transaction {txid} ended {state}: {detail}")
        time.sleep(1)
    else:
        fail(f"{label}: transaction {txid} never read included")
    if block_num is None:
        return
    # A peer queried immediately after `base` accepts `block_num` can still be
    # verifying or accepting that block, so wait for every node in
    # `status_roots` to reach `block_num` before asserting state-dependent
    # refusals against them.
    for root in status_roots:
        while time.monotonic() < deadline:
            r_status, r_info = post("/v1/chain/get_info", {}, root=root)
            head = r_info.get("head_block_num") if r_status == 200 else None
            if isinstance(head, int) and head >= block_num:
                break
            time.sleep(0.25)
        else:
            fail(f"{label}: peer {root} never reached included block {block_num}")

def write_evidence(suffix, doc):
    pathlib.Path(f"{evidence}.{suffix}").write_text(json.dumps(doc, indent=2) + "\n")

def source_chain_id():
    # The source (Leap) chain id, for the B01 refusal half. Discovery order:
    # explicit env, the fixture's record, then a still-serving Leap validator.
    env_id = os.environ.get("CLIENTS_SOURCE_CHAIN_ID", "")
    if env_id:
        return env_id.lower(), "CLIENTS_SOURCE_CHAIN_ID"
    work_dir = os.environ.get("HANDOVER_WORK_DIR", "")
    if work_dir:
        record = pathlib.Path(work_dir) / "source-chain-id.txt"
        if record.exists() and record.read_text().strip():
            return record.read_text().strip().lower(), "HANDOVER_WORK_DIR/source-chain-id.txt"
    if fixture_dir:
        record = pathlib.Path(fixture_dir) / "source-chain-id.txt"
        if record.exists() and record.read_text().strip():
            return record.read_text().strip().lower(), "xpr-fixture/source-chain-id.txt"
        fixture_json = pathlib.Path(fixture_dir) / "fixture.json"
        if fixture_json.exists():
            try:
                found = json.loads(fixture_json.read_text()).get("source_chain_id")
            except json.JSONDecodeError:
                found = None
            if found:
                return str(found).lower(), "xpr-fixture/fixture.json"
    for label, root in (("LEAP_V2_API", leap_v2), ("LEAP_V1_API", leap_v1)):
        if not root:
            continue
        status, body = post("/v1/chain/get_info", {}, host="0.0.0.0:8888", root=root)
        if status == 200 and body.get("chain_id"):
            return str(body["chain_id"]).lower(), label
    return "", ""

# ---- token shape (fixture only): symbol from the issuer's balance row ----
def token_symbol():
    status, body = post("/v1/chain/get_table_rows", {
        "code": "eosio.token", "scope": "eosio", "table": "accounts",
        "json": True, "limit": 10})
    if status != 200 or not body.get("rows"):
        fail("eosio.token holds no balance row for eosio; the fixture token "
             "was not created/issued (PKG-1 populate)")
    amount, _, code = str(body["rows"][0]["balance"]).partition(" ")
    precision = len(amount.partition(".")[2]) if "." in amount else 0
    units = int(round(float(amount) * (10 ** precision)))
    symbol = precision
    for index, char in enumerate(code):
        symbol |= ord(char) << (8 * (index + 1))
    return units, symbol

def transfer_data(frm, to, units, symbol, memo=b""):
    return (struct.pack("<QQqQ", name(frm), name(to), units, symbol)
            + varuint(len(memo)) + memo)

is_fixture = fixture == "xpr"
if is_fixture:
    balance_units, symbol = token_symbol()
    responses = {}

    params, _txid = raw_params("eosio.token", "transfer", "eosio",
        transfer_data("eosio", "vtra", balance_units + 1, symbol, b"overdraft"))
    responses["overdraft"] = refuse_everywhere(
        params, "overdraft", "overdrawn balance", "eosio_assert_message_exception")

    params, _txid = raw_params("eosio", "linkauth", "eosio",
        struct.pack("<QQQQ", name("eosio"), name("eosio.token"),
                    name("transfer"), name("nosuchperm")))
    responses["linkauth_missing_permission"] = refuse_everywhere(
        params, "linkauth missing permission", "failed to retrieve permission: nosuchperm")

    params, _txid = raw_params("eosio", "linkauth", "eosio",
        struct.pack("<QQQQ", name("eosio"), name("nosuchcode"),
                    name("transfer"), name("active")))
    responses["linkauth_missing_code"] = refuse_everywhere(
        params, "linkauth missing code", "failed to retrieve code for account: nosuchcode")

    # deleteauth of a linked permission: make eosio@spending, link it, then
    # capture the refusal; unlink + delete afterwards (best effort, logged).
    pub_hex = subprocess.run([probe, "pubkey", eosio_key],
                             check=True, capture_output=True, text=True).stdout.strip()
    params, txid = probe_tx(
        ["updateauth", "eosio", "spending", "active", pub_hex], expected_chain.lower())
    status, _b = push_params(params)
    if status != 200:
        fail(f"deleteauth setup: updateauth eosio@spending returned HTTP {status}")
    wait_included(txid, "deleteauth setup updateauth")
    status, _b, txid = push_raw("eosio", "linkauth", "eosio",
        struct.pack("<QQQQ", name("eosio"), name("eosio.token"),
                    name("transfer"), name("spending")))
    if status != 200:
        fail(f"deleteauth setup: linkauth eosio@spending returned HTTP {status}")
    wait_included(txid, "deleteauth setup linkauth")
    params, _txid = raw_params("eosio", "deleteauth", "eosio",
        struct.pack("<QQ", name("eosio"), name("spending")))
    responses["deleteauth_linked"] = refuse_everywhere(
        params, "deleteauth linked", "cannot delete a linked authority; unlink it first.")
    for action, data in (
        ("unlinkauth", struct.pack("<QQQ", name("eosio"), name("eosio.token"), name("transfer"))),
        ("deleteauth", struct.pack("<QQ", name("eosio"), name("spending"))),
    ):
        cstatus, _cb, _ct = push_raw("eosio", action, "eosio", data)
        if cstatus != 200:
            print(f"post-live clients: WARNING deleteauth cleanup {action} "
                  f"returned HTTP {cstatus}; eosio@spending may remain")
    write_evidence("responses.json", responses)
    print("post-live clients: captured overdraft/linkauth/deleteauth push refusals")
else:
    print("post-live clients: SKIP push captures (requires HANDOVER_FIXTURE=xpr)")

# ---- B01: the signing chain id is the get_info id, and only that id ----
b01 = {"get_info_chain_id": expected_chain.lower()}
if is_fixture:
    make = lambda cid: push_raw("eosio.token", "transfer", "eosio",
        transfer_data("eosio", "vtra", 1, symbol, b"b01"), chain_id=cid)
else:
    # No token contract to transfer with; a newaccount binds its signature to
    # the chain id in exactly the same way. The transfer shape runs under the
    # fixture leg above.
    def make(cid):
        # Antelope names allow digits 1-5, not 0; keep this fixture account
        # valid while varying it on every run.
        acct = "b" + "".join(str(secrets.randbelow(5) + 1) for _ in range(10))
        params, txid = probe_tx(["newaccount", acct], cid)
        status, body = push_params(params)
        return status, body, txid

source_id, source_from = source_chain_id()
b01["source_chain_id"] = source_id or None
b01["source_from"] = source_from or None
if not source_id:
    # Cross-package input, named like 20-liveness names its blocked cases:
    # PKG-1's populate knows the Leap chain id at pre-halt and must record it
    # at $XPR_FIXTURE_DIR/source-chain-id.txt (no live Leap validator answers
    # in post-live and no record was found).
    print("post-live clients: BLOCKED B01 source-id refusal: no source chain "
          "id from CLIENTS_SOURCE_CHAIN_ID, $XPR_FIXTURE_DIR records, or a "
          "serving Leap validator")
    b01["source_id_refused"] = "blocked"
    if fixture_dir and (pathlib.Path(fixture_dir) / "fixture.json").exists():
        fail("B01: fixture run without a recorded source chain id; "
             "populate must write $XPR_FIXTURE_DIR/source-chain-id.txt")
elif source_id == expected_chain.lower():
    fail("B01: the source chain id equals the signing (get_info) chain id")
else:
    status, body, _t = make(source_id)
    b01["source_id_status"] = status
    visible = json.dumps(body)
    if status == 200:
        fail("B01: a transaction signed with the source chain id was admitted")
    if not any(word in visible.lower() for word in ("author", "signature", "declaration")):
        fail(f"B01: source-id refusal is not an authorization error: {visible[:300]}")
    b01["source_id_refused"] = "authorization error"
    print("post-live clients: B01 source chain id refused with an authorization error")

status, body, txid = make(expected_chain.lower())
if status != 200:
    fail(f"B01: the same action signed with the get_info chain id returned HTTP {status}")
wait_included(txid, "B01 get_info-id transaction")
b01["getinfo_id_included"] = txid
write_evidence("b01.json", b01)
print("post-live clients: B01 get_info chain id transaction included")

# ---- C19 deposits (fixture only): fresh watched account, three transfers ----
if is_fixture:
    watched = "exch" + "".join(str(secrets.randbelow(5) + 1) for _ in range(8))
    # Token transfer creates an accounts row billed to the recipient. Buy RAM
    # in the same transaction so the freshly created exchange account can hold
    # that row under the real system contract.
    params, txid = probe_tx(["newaccount-ram", watched], expected_chain.lower())
    status, _b = push_params(params)
    if status != 200:
        fail(f"C19: creating the watched account returned HTTP {status}")
    wait_included(txid, "C19 watched account")
    txids = []
    for _ in range(3):
        status, _b, txid = push_raw("eosio.token", "transfer", "eosio",
            transfer_data("eosio", watched, 1, symbol, b"c19"))
        if status != 200:
            fail(f"C19: deposit transfer returned HTTP {status}")
        wait_included(txid, "C19 deposit")
        txids.append(txid)
    write_evidence("poller-input.json", {
        "account": watched, "txids": txids,
        "from_block": (int(cut_h) + 1) if str(cut_h).isdigit() and int(cut_h) > 0 else 1,
    })
    print(f"post-live clients: C19 sent 3 deposits to {watched}")
else:
    print("post-live clients: SKIP C19 exchange poller (requires HANDOVER_FIXTURE=xpr)")
PYEOF

if [[ "${HANDOVER_FIXTURE:-}" == xpr ]]; then
    echo "post-live clients: judging push refusals (exact #75 messages, overdrawn balance)"
    node "$clients_dir/client-matrix.mjs" --responses "$evidence.responses.json"

    echo "post-live clients: C19 exchange poller (no restart leg here; see header)"
    poller_account="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["account"])' "$evidence.poller-input.json")"
    poller_from="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["from_block"])' "$evidence.poller-input.json")"
    poller_expect="$(python3 -I -c 'import json,sys; print(",".join(json.load(open(sys.argv[1]))["txids"]))' "$evidence.poller-input.json")"
    node "$clients_dir/exchange-poller.mjs" --url "$url" --account "$poller_account" \
        --from "$poller_from" --expect "$poller_expect" --out "$evidence.poller.json"
fi

echo "post-live clients: PASS"
