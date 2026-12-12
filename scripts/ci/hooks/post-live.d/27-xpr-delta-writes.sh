#!/usr/bin/env bash
# Produce post-cut SHiP deltas for the fixture's float64, long-double and
# generated-transaction rows before the follower consumes H+1 through head.
set -euo pipefail

if [[ "${HANDOVER_FIXTURE:-}" != xpr ]]; then
    echo "xpr SHiP deltas: SKIP (requires HANDOVER_FIXTURE=xpr)"
    exit 0
fi

python3 -I - "$PULSEVM_V1_URL" "$PULSEVM_CHAIN_ID" "$PROBE_BIN" \
    "$LEAP_EOSIO_KEY_FILE" "$HOOK_EVIDENCE_PREFIX.deltas.json" <<'PYEOF'
import hashlib
import json
import pathlib
import secrets
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

url, expected_chain, probe, key_path, output = sys.argv[1:]
base = url.rstrip("/")
key = pathlib.Path(key_path).read_text().strip().split()[0]
if not key:
    raise SystemExit("xpr SHiP deltas: the per-run EOSIO key file is empty")

def fail(message):
    raise SystemExit(f"xpr SHiP deltas: {message}")

def post(path, body):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read())
        except (json.JSONDecodeError, UnicodeDecodeError):
            return error.code, {}

def name(value):
    alphabet = ".12345abcdefghijklmnopqrstuvwxyz"
    packed = 0
    for index in range(12):
        packed = (packed << 5) | alphabet.index(value[index] if index < len(value) else ".")
    packed <<= 4
    if len(value) == 13:
        symbol = alphabet.index(value[12])
        if symbol > 15:
            fail(f"invalid thirteenth character in name {value!r}")
        packed |= symbol
    return packed

def varuint(value):
    encoded = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        encoded.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(encoded)

def issue(mode, account, action, actor, data):
    status, info = post("/v1/chain/get_info", {})
    if status != 200:
        fail(f"get_info returned HTTP {status}")
    chain = info.get("chain_id", "").lower()
    if chain != expected_chain.lower():
        fail("get_info chain id differs from the handover signing id")
    try:
        head = int(info["head_block_num"])
        block_id = bytes.fromhex(info["head_block_id"])
        prefix = int.from_bytes(block_id[8:12], "little")
    except (KeyError, TypeError, ValueError) as error:
        fail(f"malformed get_info head: {error}")
    raw = subprocess.run(
        [probe, mode, chain, key, str(head & 0xffff), str(prefix),
         str(int(time.time()) + 1800), account, action, actor, data.hex()],
        check=True, capture_output=True, text=True,
    )
    params = json.loads(raw.stdout)["params"]
    txid = hashlib.sha256(bytes.fromhex(params["packed_trx"])).hexdigest()
    http, result = post("/v1/chain/push_transaction", {
        "signatures": params["signatures"],
        "compression": "none",
        "packed_context_free_data": params["packed_context_free_data"],
        "packed_trx": params["packed_trx"],
    })
    if http != 200 or result.get("transaction_id") != txid:
        fail(f"{account}::{action} was not admitted with its transaction id (HTTP {http})")
    return txid

def wait_included(txid, label):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        status, result = post("/v1/chain/get_transaction_status", {"id": txid})
        state = result.get("status") if status == 200 else None
        if state == "included":
            return
        if state in ("expired", "execution_failed"):
            fail(f"{label} ended {state}: {result.get('error') or 'no transaction error detail'}")
        time.sleep(1)
    fail(f"{label} never became included")

# The synthetic contract writes both secondary index rows from one primary
# row. These values intentionally differ from the pre-cut fixture values.
index_id = secrets.randbits(64)
double = struct.pack("<d", 2.5)
long_double = bytes.fromhex("00000000000000000000000000000040")  # binary128 2.0
index_data = struct.pack("<Q", index_id) + double + long_double
index_tx = issue("raw", "xprfixtest", "idxstore", "eosio", index_data)
wait_included(index_tx, "post-cut index transaction")

# Create a fresh delayed transaction after LIVE through the fixture contract's
# send_deferred wrapper so SHiP must report a real generated_transaction row
# in this follower window. It remains pending for 600 seconds; this check does
# not depend on eventual execution.
status, info = post("/v1/chain/get_info", {})
if status != 200:
    fail("get_info failed before constructing the delayed transaction")
chain = info.get("chain_id", "").lower()
head = int(info["head_block_num"])
block_id = bytes.fromhex(info["head_block_id"])
prefix = int.from_bytes(block_id[8:12], "little")
sender_id = secrets.randbits(64)
transaction = bytearray(struct.pack("<IHI", int(time.time()) + 1800, head & 0xffff, prefix))
transaction += b"\x00\x00" + varuint(600)  # net words, CPU ms, delay seconds
transaction += b"\x00" + varuint(1)       # context-free actions, actions
transaction += struct.pack("<QQ", name("xprfixtest"), name("mark"))
transaction += varuint(1) + struct.pack("<QQ", name("xprfixtest"), name("active"))
transaction += varuint(0)
transaction += varuint(0)  # transaction_extensions
deferred_data = struct.pack("<Q", sender_id) + varuint(len(transaction)) + transaction
deferred_tx = issue("raw", "xprfixtest", "defer", "eosio", deferred_data)
wait_included(deferred_tx, "post-cut delayed transaction")

pathlib.Path(output).write_text(json.dumps({
    "chain_id": expected_chain,
    "index_id": index_id,
    "sender_id": f"{sender_id:016x}",
    "index_transaction_id": index_tx,
    "deferred_transaction_id": deferred_tx,
}, indent=2) + "\n")
print("xpr SHiP deltas: wrote float64, long-double and generated-transaction rows")
PYEOF
