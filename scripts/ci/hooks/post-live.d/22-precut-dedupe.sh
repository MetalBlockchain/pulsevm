#!/usr/bin/env bash
# Replay the exact packed transfer included on Leap at/before H, signed for
# the successor chain id. The imported known-unexpired set must reject it
# before any state can change; the source-chain signature cannot authorize a
# transaction on a successor with a distinct signing id.
set -euo pipefail

if [[ "${HANDOVER_FIXTURE:-}" != xpr ]]; then
    echo "pre-cut replay: SKIP (requires HANDOVER_FIXTURE=xpr)"
    exit 0
fi
if [[ "${HANDOVER_SIDECAR:-0}" != 1 ]]; then
    # SHiP v0 omits the input-transaction dedupe table. The sidecar-enabled
    # XPR workflow below exercises this assertion against the imported rows.
    echo "pre-cut replay: SKIP (SHiP-only export omits input-transaction dedupe rows)"
    exit 0
fi

python3 -I - "$PULSEVM_V1_URL" "$PULSEVM_CHAIN_ID" "$XPR_FIXTURE_DIR" "$H" \
    "$HOOK_EVIDENCE_PREFIX.dedupe.json" "${PROBE_BIN:?hook is missing PROBE_BIN}" \
    "${PULSEVM_PRODUCER_KEY:?hook is missing the rehearsal signing key}" <<'PYEOF'
import json
import pathlib
import subprocess
import struct
import sys
import time
import urllib.error
import urllib.request

url, expected_chain, fixture_dir, cut_height, output, probe, signing_key = sys.argv[1:]
base = url.rstrip("/")
fixture = pathlib.Path(fixture_dir)
try:
    issue = json.loads((fixture / "precut-transfer.json").read_text())
    signing = json.loads((fixture / "precut-transfer-signing.json").read_text())
    expected_txid = (fixture / "precut-transfer.id").read_text().strip().lower()
    params = issue["params"]
    packed = bytes.fromhex(params["packed_trx"])
    expiration = struct.unpack_from("<I", packed)[0]
except (OSError, KeyError, TypeError, ValueError, json.JSONDecodeError, struct.error) as error:
    raise SystemExit(f"pre-cut replay: fixture transaction is malformed: {error}")
if len(expected_txid) != 64 or not all(c in "0123456789abcdef" for c in expected_txid):
    raise SystemExit("pre-cut replay: fixture transaction id is not 32-byte hex")
if int(time.time()) + 60 >= expiration:
    raise SystemExit("pre-cut replay: the fixture transaction has less than 60 seconds before expiry")

# Transaction IDs hash packed_trx, not signatures. Sign the identical bytes
# for the successor chain id so the request reaches duplicate detection.
try:
    resigned = json.loads(subprocess.check_output([
        probe, "raw", expected_chain, signing_key,
        str(signing["ref_block_num"]), str(signing["ref_block_prefix"]),
        str(signing["expiration"]), "eosio.token", "transfer", "eosio",
        signing["data"],
    ], text=True))
except (OSError, subprocess.CalledProcessError, KeyError, TypeError,
        ValueError, json.JSONDecodeError) as error:
    raise SystemExit(f"pre-cut replay: could not sign for successor chain: {error}")
if resigned.get("params", {}).get("packed_trx") != params["packed_trx"]:
    raise SystemExit("pre-cut replay: successor signing changed the packed transaction")
signatures = resigned["params"].get("signatures")
if not isinstance(signatures, list) or len(signatures) != 1:
    raise SystemExit("pre-cut replay: successor signer did not return one signature")

def fail(message):
    raise SystemExit(f"pre-cut replay: {message}")

def post(path, body):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as response:
            try:
                return response.status, json.load(response)
            except json.JSONDecodeError:
                return response.status, {}
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read())
        except (json.JSONDecodeError, UnicodeDecodeError):
            return error.code, {}

def table_rows(account):
    status, result = post("/v1/chain/get_table_rows", {
        "code": "eosio.token", "scope": account, "table": "accounts",
        "json": True, "limit": 10,
    })
    if status != 200 or not isinstance(result.get("rows"), list):
        fail(f"could not read token balance for {account} (HTTP {status})")
    return result["rows"]

status, info = post("/v1/chain/get_info", {})
if status != 200:
    fail(f"get_info returned HTTP {status}")
if info.get("chain_id", "").lower() != expected_chain.lower():
    fail("get_info chain id differs from the handover signing id")
before = {account: table_rows(account) for account in ("eosio", "vtra")}
status, rejected = post("/v1/chain/push_transaction", {
    "signatures": signatures,
    "compression": "none",
    "packed_context_free_data": params.get("packed_context_free_data", ""),
    "packed_trx": params["packed_trx"],
})
push_status = status
error = rejected.get("error", {})
if status != 409 or error.get("code") != 3_040_008 or error.get("name") != "tx_duplicate":
    fail(f"pre-cut transaction was not rejected as a duplicate (HTTP {status}, error={error})")
after = {account: table_rows(account) for account in ("eosio", "vtra")}
if before != after:
    fail("token balances changed after replaying the pre-cut transaction")

status, info = post("/v1/chain/get_info", {})
if status != 200:
    fail("get_info failed after duplicate rejection")
head = int(info["head_block_num"])
try:
    cut = int(cut_height)
except ValueError:
    fail("hook did not provide a numeric H")
if head < cut:
    fail("successor head is below H")
if head - cut > 10_000:
    fail(f"refusing an unbounded block scan from H={cut} to head={head}")
for height in range(cut + 1, head + 1):
    status, block = post("/v1/chain/get_block", {"block_num_or_id": height})
    if status != 200:
        fail(f"get_block failed for successor height {height} (HTTP {status})")
    for row in block.get("transactions", []):
        trx = row.get("trx") if isinstance(row, dict) else None
        txid = trx if isinstance(trx, str) else (trx.get("id") if isinstance(trx, dict) else None)
        if txid is None and isinstance(row, dict):
            txid = row.get("id")
        if isinstance(txid, str) and txid.lower() == expected_txid:
            fail(f"pre-cut transaction {expected_txid} appears in successor block {height}")

pathlib.Path(output).write_text(json.dumps({
    "transaction_id": expected_txid,
    "expiration_unix": expiration,
    "http_status": push_status,
    "duplicate_code": error["code"],
    "duplicate_name": error["name"],
    "cut_height": cut,
    "head_height": head,
    "blocks_scanned": head - cut,
    "balances_unchanged": True,
    "successor_occurrences": 0,
    "packed_transaction_unchanged": True,
}, indent=2) + "\n")
print(f"pre-cut replay: successor-signed duplicate {expected_txid} refused; packed transaction unchanged; balances unchanged; no occurrence in {head - cut} successor blocks")
PYEOF
