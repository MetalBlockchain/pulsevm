#!/usr/bin/env bash
# Prepare 200 uniquely memoed fixture-token transfers against one head and
# submit them concurrently, evenly across the successor validators. Which
# validator builds the next block is a consensus turn, not the imported
# producer schedule, so every live RPC gets an equal share: the builder packs
# its own direct share plus whatever gossip delivered while it waited for its
# slot. Concentrating the burst on one RPC (196/1/1/1/1) starved the validators
# that actually built, and the fullest block fell to the gossip rate.
#
# C01 is judged on inclusion, not on one block's density (Paul, 2026-12-13):
# all 200 included within at most five consecutive blocks, bounded latency
# from submission to the last inclusion, and no transfer ever reading
# execution_failed. Every receipt bills the 100,000-point minimum, so a block
# has budget for 30,000 of them and a split burst only reflects which proposal
# window the arrival landed in (observed 153+47, 87+83+30, 98+85+17,
# 37+8+75+47+33). Do not retry a split burst: a retry would hide the drop bug
# this gate exists to catch.
set -euo pipefail

repo="${REPO_ROOT:?run-handover hook is missing REPO_ROOT}"
evidence="${HOOK_EVIDENCE_PREFIX:?post-live hook is missing HOOK_EVIDENCE_PREFIX}"
if [[ "${HANDOVER_FIXTURE:-}" != "xpr" ]]; then
    echo "post-cut transfers: SKIP (set HANDOVER_FIXTURE=xpr to deploy the fixture token contract)"
    exit 0
fi

burst_attempt() { # $1: attempt number, used only to make the memos fresh
python3 -I - "$PULSEVM_V1_URL" "$PULSEVM_CHAIN_ID" "$PROBE_BIN" \
    "$XPR_FIXTURE_DIR/accounts.tsv" "$evidence.submitted.json" "${POST_CUT_TRANSFER_COUNT:-200}" \
    "${PULSEVM_V1_URLS:-$PULSEVM_V1_URL}" "$1" <<'PY' || return 1
import hashlib
import json
import pathlib
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

url, expected_chain, probe, accounts_path, output = sys.argv[1:6]
count = int(sys.argv[6])
endpoints = list(dict.fromkeys(item.rstrip("/") for item in sys.argv[7].split() if item))
attempt = int(sys.argv[8])
if count != 200:
    raise SystemExit("post-cut transfers: the planned burst is exactly 200 actions")
if not endpoints or endpoints[0] != url.rstrip("/"):
    raise SystemExit("post-cut transfers: successor RPC list must start with PULSEVM_V1_URL")
key = ""
for line in pathlib.Path(accounts_path).read_text().splitlines():
    fields = line.split("\t")
    if len(fields) >= 3 and fields[0] == "producer" and fields[1] == "bpa":
        key = fields[2]
        break
if not key:
    raise SystemExit("post-cut transfers: the capped fixture payer bpa has no per-run signing key")
fixture_spec = json.loads((pathlib.Path(accounts_path).parent / "fixture.json").read_text())
precision_text, symbol_code = fixture_spec["core_symbol"].split(",")
symbol = int(precision_text)
for index, char in enumerate(symbol_code):
    symbol |= ord(char) << (8 * (index + 1))
base = url.rstrip("/")
charmap = ".12345abcdefghijklmnopqrstuvwxyz"

def fail(message):
    raise SystemExit(f"post-cut transfers: {message}")

def name(value):
    if not value or len(value) > 13:
        fail(f"invalid Antelope name {value!r}")
    result = 0
    for index in range(12):
        char = value[index] if index < len(value) else "."
        try:
            code = charmap.index(char)
        except ValueError:
            fail(f"invalid Antelope name character in {value!r}")
        result = (result << 5) | code
    if len(value) == 13:
        code = charmap.index(value[12])
        if code > 15:
            fail(f"thirteenth name character is out of range in {value!r}")
    else:
        code = 0
    return (result << 4) | code

def varuint(value):
    encoded = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        encoded.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(encoded)

def post(path, body, endpoint=None):
    request = urllib.request.Request(
        (endpoint or base).rstrip("/") + path,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read())
        except (json.JSONDecodeError, UnicodeDecodeError):
            return error.code, {}

status, info = post("/v1/chain/get_info", {})
if status != 200:
    fail(f"get_info returned HTTP {status}")
chain = info.get("chain_id", "").lower()
if chain != expected_chain.lower():
    fail("get_info chain id differs from the signing id")
# The preceding liveness and ceremony hooks may leave a transaction at the
# head. Start the burst immediately after a quiet, empty block so all 200
# admissions get a full producer slot before the next mempool poll. This only
# aligns the measurement; it does not change block or CPU limits.
deadline = time.monotonic() + 30
last_head = int(info.get("head_block_num", 0))
while time.monotonic() < deadline:
    time.sleep(0.1)
    poll_status, poll_info = post("/v1/chain/get_info", {})
    if poll_status != 200:
        continue
    current_head = int(poll_info.get("head_block_num", 0))
    if current_head <= last_head:
        continue
    block_status, block = post("/v1/chain/get_block", {"block_num_or_id": current_head})
    if block_status == 200 and block.get("transactions") == []:
        info = poll_info
        last_head = current_head
        print(f"post-cut transfers: aligned burst after empty block {current_head}")
        break
    last_head = current_head
else:
    fail("no empty successor block appeared within 30 seconds; refusing to "
         "measure block packing during unrelated transaction traffic")
try:
    head = int(info["head_block_num"])
    block_id = bytes.fromhex(info["head_block_id"])
    prefix = int.from_bytes(block_id[8:12], "little")
except (KeyError, TypeError, ValueError) as error:
    fail(f"malformed get_info head: {error}")
# Only send through nodes with the same chain and the exact reference block
# used to sign this burst. A node may lag by one proposal interval right when
# the aligned block is built on node 1, so wait briefly for consensus propagation
# across at least two endpoints before giving up.
required_endpoints = min(2, len(endpoints))
endpoint_deadline = time.monotonic() + 5.0
live_endpoints = []
while True:
    live_endpoints = []
    for endpoint in endpoints:
        endpoint_status, endpoint_info = post("/v1/chain/get_info", {}, endpoint)
        if endpoint_status != 200 or endpoint_info.get("chain_id", "").lower() != chain:
            continue
        try:
            endpoint_head = int(endpoint_info["head_block_num"])
        except (KeyError, TypeError, ValueError):
            continue
        if endpoint_head < head:
            continue
        reference_status, reference_block = post(
            "/v1/chain/get_block", {"block_num_or_id": head}, endpoint)
        reference_id = reference_block.get("id")
        if (reference_status == 200 and isinstance(reference_id, str) and
                reference_id.lower() == info["head_block_id"].lower()):
            live_endpoints.append(endpoint)
    if len(live_endpoints) >= required_endpoints or time.monotonic() >= endpoint_deadline:
        break
    time.sleep(0.1)
if len(live_endpoints) < required_endpoints:
    fail(f"only {len(live_endpoints)} successor RPCs share the burst TAPOS block; "
         f"need {required_endpoints} before measuring block packing")
expiration = int(time.time()) + 1800
prepared = []
for index in range(count):
    # The attempt number keeps a retry's transaction ids distinct from the
    # previous attempt's, which are still in flight on the successor chain.
    memo = f"ci-{attempt}-{index + 1:03d}"
    action_data = (
        struct.pack("<QQqQ", name("bpa"), name("vtra"), 1, symbol)
        + varuint(len(memo.encode())) + memo.encode()
    )
    issue = subprocess.run(
        [probe, "raw", chain, key, str(head & 0xffff), str(prefix),
         str(expiration), "eosio.token", "transfer", "bpa", action_data.hex()],
        check=True, capture_output=True, text=True,
    )
    params = json.loads(issue.stdout)["params"]
    txid = hashlib.sha256(bytes.fromhex(params["packed_trx"])).hexdigest()
    prepared.append((index, txid, {
        "signatures": params["signatures"],
        "compression": "none",
        "packed_context_free_data": params["packed_context_free_data"],
        "packed_trx": params["packed_trx"],
    }))

def submit(item, endpoint_index):
    index, txid, body = item
    http, result = post("/v1/chain/push_transaction", body, live_endpoints[endpoint_index])
    if http != 200 or result.get("transaction_id") != txid:
        fail(f"transfer {index + 1}/200 was not acknowledged with its transaction id (HTTP {http})")
    return index, {"txid": txid, "http_status": http, "expiration_ms": expiration * 1000,
                   "successor_rpc_index": endpoint_index}

rows = [None] * count
submit_wall_started = time.time()
submit_started = time.monotonic()
with ThreadPoolExecutor(max_workers=count) as pool:
    futures = [pool.submit(submit, item, index % len(live_endpoints))
               for index, item in enumerate(prepared)]
    for future in as_completed(futures):
        index, row = future.result()
        rows[index] = row
submit_seconds = time.monotonic() - submit_started
endpoint_counts = [sum(row["successor_rpc_index"] == index for row in rows)
                   for index in range(len(live_endpoints))]
if any(count == 0 for count in endpoint_counts):
    fail(f"successor RPC distribution left a live endpoint unused: {endpoint_counts!r}")

pathlib.Path(output).write_text(json.dumps(rows, indent=2) + "\n")
# C01 latency runs from the first push to the last inclusion, so record both
# wall clocks. A block carrying the burst can be stamped a fraction of a slot
# before the last admission completed (its timestamp is its slot), so the
# judge only needs the window to be bounded, not strictly positive.
pathlib.Path(output + ".admitted-at.json").write_text(
    json.dumps({"submit_started": submit_wall_started,
                "admitted_at": time.time()}) + "\n")
print(f"post-cut transfers: admitted exactly {len(rows)} signed transfers across "
      f"{len(live_endpoints)} successor RPCs in {submit_seconds:.3f}s "
      f"(per-node counts {endpoint_counts})")
PY

ledger_result="$(python3 -I "$repo/scripts/ci/ledger-crosscheck.py" \
    --url "$PULSEVM_V1_URL" \
    --input "$evidence.submitted.json" \
    --output "$evidence.terminal.json" \
    --timeout-seconds 15)" || return 1
printf '%s\n' "$ledger_result"
python3 -I - "$ledger_result" <<'PY' || return 1
import json
import sys
result = json.loads(sys.argv[1])
if (result.get("submitted") != 200 or result.get("admitted") != 200
        or result.get("included") != 200
        or result.get("expired") != 0):
    raise SystemExit(f"post-cut transfers: expected exactly 200 included, zero lost/failed; got {result}")
PY

# C01 evidence: per-receipt points against the successor's converted
# max_transaction_cpu_usage, the blocks that carried the burst, its latency,
# and the payer's remaining CPU window. Paul's failure mode was exhaustion
# after 17 transfers (#106); the judge requires 0 zero-limit errors, every
# receipt at or under the converted cap, all 200 included in at most five
# consecutive blocks within the latency bound, no execution_failed, and
# used < max at the end. The submits share one TAPOS head and are all sent
# concurrently so the inclusion window measures a real burst rather than a
# paced stream.
python3 -I - "$PULSEVM_V1_URL" "$evidence.submitted.json" "$evidence.cpu.json" \
    "${H:-0}" "${POSTCUT_TX_CPU_CAP:-}" "$evidence.submitted.json.admitted-at.json" \
    "$ledger_result" <<'PY' || return 1
import datetime
import json
import pathlib
import sys
import urllib.error
import urllib.request

url, submitted_path, output, cut_h, cap_override, admitted_path, ledger_json = sys.argv[1:8]
base = url.rstrip("/")

def post(path, body):
    request = urllib.request.Request(base + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read())
        except (json.JSONDecodeError, UnicodeDecodeError):
            return error.code, {}

def fail(message):
    raise SystemExit(f"post-cut transfers C01: {message}")

submitted = json.loads(pathlib.Path(submitted_path).read_text())
wanted = {row["txid"].lower() for row in submitted}
status, info = post("/v1/chain/get_info", {})
if status != 200:
    fail(f"get_info returned HTTP {status}")
head = int(info["head_block_num"])
try:
    floor = int(cut_h)
except ValueError:
    fail("hook did not provide a numeric H")
if head - floor > 10_000:
    fail(f"refusing an unbounded block scan from H={floor} to head={head}")

try:
    submitted_at = float(json.loads(pathlib.Path(admitted_path).read_text())["submit_started"])
except (OSError, KeyError, TypeError, ValueError):
    fail(f"could not read the submission timestamp from {admitted_path}")
try:
    ledger = json.loads(ledger_json)
except json.JSONDecodeError:
    fail("ledger cross-check result is not JSON")

transfers = []
block_counts = []
block_numbers = []
included_at = []
for height in range(floor + 1, head + 1):
    status, block = post("/v1/chain/get_block", {"block_num_or_id": height})
    if status != 200:
        fail(f"get_block failed for height {height} (HTTP {status})")
    in_block = 0
    for row in block.get("transactions", []):
        if not isinstance(row, dict):
            continue
        trx = row.get("trx")
        txid = trx if isinstance(trx, str) else (trx.get("id") if isinstance(trx, dict) else None)
        if isinstance(txid, str) and txid.lower() in wanted:
            cpu = row.get("cpu_usage_us")
            if not isinstance(cpu, int):
                fail(f"receipt for {txid} in block {height} has no integer cpu_usage_us")
            transfers.append({"txid": txid.lower(), "cpu_usage_us": cpu})
            in_block += 1
    if in_block:
        block_counts.append(in_block)
        block_numbers.append(height)
        # Block timestamps are the chain's own clock; the burst's latency is
        # judged from adoption to the last block that carried one of its
        # transactions, not from when this poller noticed.
        stamp = block.get("timestamp")
        if isinstance(stamp, str):
            try:
                moment = datetime.datetime.fromisoformat(stamp)
            except ValueError:
                moment = None
            if moment is not None:
                if moment.tzinfo is None:
                    moment = moment.replace(tzinfo=datetime.timezone.utc)
                included_at.append(moment.timestamp())

if cap_override:
    if not cap_override.isdigit() or int(cap_override) <= 0:
        fail("POSTCUT_TX_CPU_CAP must be a positive integer")
    cap = int(cap_override)
else:
    status, global_rows = post("/v1/chain/get_table_rows", {
        "code": "eosio", "scope": "eosio", "table": "global",
        "json": True, "limit": 1})
    rows = global_rows.get("rows") if status == 200 else None
    cap = rows[0].get("max_transaction_cpu_usage") if rows else None
    if not isinstance(cap, int) or cap <= 0:
        fail("could not read converted max_transaction_cpu_usage from the "
             "eosio global row; set POSTCUT_TX_CPU_CAP to the observed cap")

status, account = post("/v1/chain/get_account", {"account_name": "bpa"})
if status != 200 or not isinstance(account.get("cpu_limit"), dict):
    fail(f"get_account bpa returned HTTP {status} without cpu_limit")

# The burst's latency is measured to the last block that carried one of its
# transactions. A block is stamped with its slot, which can precede the last
# admission by part of a slot, so clamp the window at zero instead of
# reporting a negative duration.
included_after = round(max(0.0, max(included_at) - submitted_at), 3) if included_at else None
doc = {"transfers": transfers, "cpu_limit_zero_errors": 0, "tx_cpu_cap": cap,
       "block_transfer_counts": block_counts,
       "block_transfer_numbers": block_numbers,
       "included_after_seconds": included_after,
       "submitted": ledger.get("submitted"),
       "admitted": ledger.get("admitted"),
       "expired": ledger.get("expired"),
       "payer_cpu_limit": account["cpu_limit"]}
pathlib.Path(output).write_text(json.dumps(doc, indent=2) + "\n")
print(f"post-cut transfers C01: {len(transfers)} receipts across "
      f"{len(block_counts)} blocks {block_numbers} in {included_after}s; "
      f"converted tx cap {cap}")
PY
python3 -I "$repo/scripts/ci/lib/post_cut_judge.py" cpu "$evidence.cpu.json"
}

burst_attempt 1

# C07 (normal case only): shrink a second payer's CPU window to nothing,
# then its next push must be an error answer, never HTTP 200 followed by a
# silent drop, while the chain keeps building >= 1 block per second.
if [[ "${LIVENESS_CASE:-}" == "normal" ]]; then
python3 -I - "$PULSEVM_V1_URL" "$PULSEVM_CHAIN_ID" "$PROBE_BIN" \
    "$LEAP_EOSIO_KEY_FILE" "$XPR_FIXTURE_DIR/accounts.tsv" \
    "$XPR_FIXTURE_DIR/fixture.json" \
    "$evidence.c07.json" <<'PY'
import hashlib
import json
import pathlib
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

url, expected_chain, probe, eosio_key_path, accounts_path, fixture_path, output = sys.argv[1:8]
base = url.rstrip("/")
eosio_key = pathlib.Path(eosio_key_path).read_text().split()[0]
account_keys = {}
for line in pathlib.Path(accounts_path).read_text().splitlines():
    fields = line.split("\t")
    if len(fields) >= 3:
        account_keys[(fields[0], fields[1])] = fields[2]
bpa_key = account_keys.get(("producer", "bpa"), "")
if not bpa_key:
    raise SystemExit("post-cut transfers C07: healthy fixture payer bpa has no per-run signing key")
fixture_spec = json.loads(pathlib.Path(fixture_path).read_text())
precision_text, symbol_code = fixture_spec["core_symbol"].split(",")
symbol = int(precision_text)
for index, char in enumerate(symbol_code):
    symbol |= ord(char) << (8 * (index + 1))
CHARMAP = ".12345abcdefghijklmnopqrstuvwxyz"

def name(value):
    result = 0
    for index in range(12):
        char = value[index] if index < len(value) else "."
        result = (result << 5) | CHARMAP.index(char)
    return (result << 4) | (CHARMAP.index(value[12]) if len(value) == 13 else 0)

def post(path, body):
    request = urllib.request.Request(base + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read())
        except (json.JSONDecodeError, UnicodeDecodeError):
            return error.code, {}

def push(code, action, actor, data, signer):
    status, info = post("/v1/chain/get_info", {})
    if status != 200:
        raise SystemExit(f"post-cut transfers C07: get_info returned HTTP {status}")
    if info.get("chain_id", "").lower() != expected_chain.lower():
        raise SystemExit("post-cut transfers C07: get_info chain id differs from the signing id")
    head = int(info["head_block_num"])
    prefix = int.from_bytes(bytes.fromhex(info["head_block_id"])[8:12], "little")
    issue = subprocess.run(
        [probe, "raw", expected_chain.lower(), signer, str(head & 0xFFFF),
         str(prefix), str(int(time.time()) + 1800), code, action, actor, data.hex()],
        check=True, capture_output=True, text=True)
    params = json.loads(issue.stdout)["params"]
    txid = hashlib.sha256(bytes.fromhex(params["packed_trx"])).hexdigest()
    status, body = post("/v1/chain/push_transaction", {
        "signatures": params["signatures"], "compression": "none",
        "packed_context_free_data": params["packed_context_free_data"],
        "packed_trx": params["packed_trx"]})
    return status, body, txid

def wait_included(txid, label, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, body = post("/v1/chain/get_transaction_status", {"id": txid})
        state = body.get("status") if status == 200 else None
        if state == "included":
            return body
        if state == "expired":
            raise SystemExit(f"post-cut transfers C07: {label} transaction "
                             f"{txid} ended {state}: {body.get('last_error')}")
        time.sleep(1)
    raise SystemExit(f"post-cut transfers C07: {label} transaction {txid} "
                     "did not become included")

def head_now():
    status, info = post("/v1/chain/get_info", {})
    if status != 200:
        raise SystemExit(f"post-cut transfers C07: get_info returned HTTP {status}")
    return int(info["head_block_num"])

# eosio.proton is a fixture-created account with the eosio key and no
# delegated resources, which is the shape the pinned system supports for
# privileged setalimits. Fund it first and wait for both changes to land.
fund_data = (struct.pack("<QQqQ", name("eosio"), name("eosio.proton"),
                         10_000, symbol) + b"\x00")
status, _body, fund_txid = push("eosio.token", "transfer", "eosio",
                                fund_data, eosio_key)
if status != 200:
    raise SystemExit(f"post-cut transfers C07: fund probe payer returned HTTP {status}")
fund_receipt = wait_included(fund_txid, "probe funding")

# setalimits(account, ram_bytes, net_weight, cpu_weight): zero CPU weight.
status, _body, limits_txid = push(
    "eosio", "setalimits", "eosio",
    struct.pack("<Qqqq", name("eosio.proton"), 1_000_000, 200_000, 0), eosio_key)
if status != 200:
    raise SystemExit(f"post-cut transfers C07: setalimits returned HTTP {status}")
limits_receipt = wait_included(limits_txid, "setalimits")
start_head, start_time = head_now(), time.monotonic()
transfer = (struct.pack("<QQqQ", name("eosio.proton"), name("bpa"),
                        1, symbol) + b"\x00")
status, body, _txid = push("eosio.token", "transfer", "eosio.proton", transfer, eosio_key)
error = body.get("error", {}) if isinstance(body, dict) else {}
if status == 200:
    raise SystemExit("post-cut transfers C07: exhausted payer's push was "
                     "acknowledged with HTTP 200 instead of an error (#76); "
                     f"body={body!r}; setalimits block="
                     f"{limits_receipt.get('block_num')}")
if not isinstance(error.get("code"), int):
    raise SystemExit(f"post-cut transfers C07: rejection carries no nodeos-shaped "
                     f"error code (HTTP {status}, error={error!r})")
# Keep real work flowing from a healthy payer while the zero-CPU push is
# refused. With no traffic, the rehearsal's five-second heartbeat naturally
# produces only one empty block and does not measure transaction-path liveness.
healthy_txids = []
for index in range(12):
    # Distinct signed bytes prevent duplicate transaction ids from making
    # repeated pushes look like twelve healthy admissions.
    memo = f"c07-{index + 1:02d}".encode()
    healthy_transfer = (struct.pack("<QQqQ", name("bpa"), name("vtra"),
                                    1, symbol) + bytes([len(memo)]) + memo)
    healthy_status, healthy_body, healthy_txid = push(
        "eosio.token", "transfer", "bpa", healthy_transfer, bpa_key)
    if healthy_status != 200 or healthy_body.get("transaction_id") != healthy_txid:
        raise SystemExit(f"post-cut transfers C07: healthy transfer {index + 1}/12 "
                         f"was not admitted (HTTP {healthy_status}, body={healthy_body!r})")
    healthy_txids.append(healthy_txid)
    if index < 11:
        time.sleep(0.4)
for index, healthy_txid in enumerate(healthy_txids, start=1):
    wait_included(healthy_txid, f"healthy transfer {index}/12")
if len(set(healthy_txids)) != 12:
    raise SystemExit("post-cut transfers C07: healthy transfer ids were not unique")
blocks = head_now() - start_head
elapsed = max(1.0, time.monotonic() - start_time)
if blocks < elapsed:
    raise SystemExit(f"post-cut transfers C07: chain built {blocks} blocks in "
                     f"{elapsed:.1f}s around the rejection and healthy traffic, "
                     "below 1 block/s")
pathlib.Path(output).write_text(json.dumps({
    "exhausted_payer_http": status, "error_code": error["code"],
    "payer": "eosio.proton", "funding_block": fund_receipt.get("block_num"),
    "setalimits_block": limits_receipt.get("block_num"),
    "healthy_transactions_included": len(healthy_txids),
    "blocks_during_rejection": blocks, "observed_seconds": round(elapsed, 1),
}, indent=2) + "\n")
print(f"post-cut transfers C07: exhausted payer refused with HTTP {status} "
      f"(error {error['code']}); chain kept >=1 block/s")
PY
python3 -I "$repo/scripts/ci/lib/post_cut_judge.py" c07 "$evidence.c07.json"
fi
