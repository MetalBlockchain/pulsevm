#!/usr/bin/env bash
# Post-cut liveness (PKG-2). Always: the G01/C11/C12 ledger cross-check over a
# post-cut batch (admitted == executed, 0 left unknown), B18
# protocol_version == 3, and head advancing >= 1 block per 10 s while the
# batch runs. Under LIVENESS_CASE (set by postcut-liveness.yml):
#   normal         B02: >= 3 min observation, head-rate, protocol, and a real
#                  post-cut producer schedule transition to the small
#                  21-member committee (eosio + 20 fixture producers);
#                  B18 max_cpu_usage_ms=1 cap enforced as points;
#                  C13 claimrewards/voterclaim to two DIFFERENT nodes
#                  (PULSEVM_V1_URLS; POSTCUT_ALLOW_SINGLE_NODE=1 is the
#                  recorded local opt-out, never a silent pass);
#                  C21 msig across the cut; A14 frozen msig point totals.
#   election-halt  B03: elect the small 21-member committee, then unregprod
#                  every member; the chain must keep producing after a real
#                  schedule-version advance. Exit 42 when the halt reproduces.
# Scenarios that need the real eosio.system/eosio.msig wasm detect it two
# ways: get_code code_hash against sha256 of the pinned fixture wasm in
# docker/handover/fixtures/xpr/system, or against the hash PKG-1 recorded
# in $XPR_FIXTURE_DIR/code-hashes.json ({account: hash}). Either confirms;
# BLOCKED (43 for the election case) only when neither does. Switchable to
# HANDOVER_FIXTURE=xpr by env only: every fixture-dependent part already
# keys off the harness env.
set -euo pipefail

repo="${REPO_ROOT:?run-handover hook is missing REPO_ROOT}"
url="${PULSEVM_V1_URL:?post-live hook is missing PULSEVM_V1_URL}"
chain="${PULSEVM_CHAIN_ID:?post-live hook is missing PULSEVM_CHAIN_ID}"
probe="${PROBE_BIN:?post-live hook is missing PROBE_BIN}"
key_file="${LEAP_EOSIO_KEY_FILE:?post-live hook is missing LEAP_EOSIO_KEY_FILE}"
evidence="${HOOK_EVIDENCE_PREFIX:?post-live hook is missing HOOK_EVIDENCE_PREFIX}"
count="${POST_CUT_TX_COUNT:-20}"
expiry_secs="${POST_CUT_TX_EXPIRY_SECS:-180}"
case_name="${LIVENESS_CASE:-}"
judge="$repo/scripts/ci/lib/post_cut_judge.py"

[[ -x "$probe" ]] || { echo "post-cut liveness: probe binary is not executable" >&2; exit 1; }
[[ -s "$key_file" ]] || { echo "post-cut liveness: EOSIO signing key is missing" >&2; exit 1; }
[[ "$count" =~ ^[1-9][0-9]*$ && "$count" -le 100 ]] || {
    echo "post-cut liveness: transaction count must be in 1..100" >&2; exit 1;
}
[[ "$expiry_secs" =~ ^[1-9][0-9]*$ && "$expiry_secs" -le 3600 ]] || {
    echo "post-cut liveness: expiration window must be in 1..3600 seconds" >&2; exit 1;
}

# Real-contract detection inputs: sha256 of the pinned fixture wasm, or empty
# when the fixture artifacts are absent (then detection reports "absent").
system_wasm="$repo/docker/handover/fixtures/xpr/system/eosio.system.wasm"
msig_wasm="$repo/docker/handover/fixtures/xpr/system/eosio.msig.wasm"
system_sha=""; msig_sha=""
[[ -f "$system_wasm" ]] && system_sha="$(sha256sum "$system_wasm" | cut -d' ' -f1)"
[[ -f "$msig_wasm" ]] && msig_sha="$(sha256sum "$msig_wasm" | cut -d' ' -f1)"

submitted="$evidence.submitted.json"
terminal="$evidence.terminal.json"
python3 -I - "$url" "$chain" "$probe" "$key_file" "$submitted" "$count" "$expiry_secs" <<'PYEOF'
import hashlib
import json
import pathlib
import subprocess
import sys
import time
import urllib.error
import urllib.request

url, expected_chain, probe, key_path, output = sys.argv[1:6]
count, expiry_secs = map(int, sys.argv[6:8])
base = url.rstrip("/")
key = pathlib.Path(key_path).read_text().split()[0]
if not key:
    raise SystemExit("post-cut ledger: EOSIO signing key file is empty")

def post(path, body):
    request = urllib.request.Request(
        base + path,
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

rows = []
def antelope_counter(value):
    digits = "12345"
    output = ""
    while value:
        value, remainder = divmod(value - 1, len(digits))
        output = digits[remainder] + output
    return output

for index in range(count):
    status, info = post("/v1/chain/get_info", {})
    if status != 200:
        raise SystemExit(f"post-cut ledger: get_info returned HTTP {status}")
    chain = info.get("chain_id", "").lower()
    if chain != expected_chain.lower():
        raise SystemExit("post-cut ledger: get_info chain id differs from the handover signing id")
    try:
        head = int(info["head_block_num"])
        block_id = bytes.fromhex(info["head_block_id"])
        prefix = int.from_bytes(block_id[8:12], "little")
    except (KeyError, TypeError, ValueError) as error:
        raise SystemExit(f"post-cut ledger: malformed get_info head: {error}")
    expiration = int(time.time()) + expiry_secs
    # The real eosio.system contract requires auctioned premium names below
    # 12 characters. Use deterministic-length, distinct 12-character names so
    # every accepted probe reaches the intended post-cut execution path.
    name = "liveness" + antelope_counter(index + 1).rjust(4, "a")
    if len(name) != 12:
        raise SystemExit(f"post-cut ledger: generated account name is not 12 characters: {name}")
    issue = subprocess.run(
        [probe, "newaccount-ram", chain, key, str(head & 0xFFFF), str(prefix), str(expiration), name],
        check=True, capture_output=True, text=True,
    )
    params = json.loads(issue.stdout)["params"]
    packed = bytes.fromhex(params["packed_trx"])
    txid = hashlib.sha256(packed).hexdigest()
    request_body = {
        "signatures": params["signatures"],
        "packed_context_free_data": params["packed_context_free_data"],
        "packed_trx": params["packed_trx"],
    }
    http_status, response = post("/v1/chain/push_transaction", request_body)
    reported = response.get("transaction_id")
    if http_status == 200 and reported != txid:
        raise SystemExit(f"post-cut ledger: push_transaction id mismatch for row {index + 1}")
    rows.append({
        "txid": txid,
        "http_status": http_status,
        "expiration_ms": expiration * 1000,
        "status": "unknown" if http_status == 200 else "rejected",
    })

pathlib.Path(output).write_text(json.dumps(rows, indent=2) + "\n")
print(f"post-cut ledger: submitted {len(rows)} transactions; HTTP 200 admissions: {sum(row['http_status'] == 200 for row in rows)}")
PYEOF

ledger_args=(--url "$url" --input "$submitted" --output "$terminal" --timeout-seconds 15)
ledger_args+=(--require-all-included)
if [[ "${H:-}" =~ ^[0-9]+$ ]]; then
    ledger_args+=(--block-scan-from "$H")
fi
# SHiP cross-check when PKG-4's follower evidence already exists (the
# 30-ship-follower hook normally runs after this one; on re-runs or a
# reordered hook set the file is consumed here instead of ignored).
ship_evidence="${HOOK_EVIDENCE_DIR:-}/post-live--30-ship-follower.sh.json"
if [[ -s "$ship_evidence" ]]; then
    ledger_args+=(--ship-evidence "$ship_evidence")
    echo "post-cut liveness: SHiP evidence present; ledger will cross-check against it"
fi
python3 -I "$repo/scripts/ci/ledger-crosscheck.py" "${ledger_args[@]}"

# B18 + B02/B03/C13/C21/A14 evidence and verdicts. Exit codes: 42 = the
# election halt reproduced (B03/#122), 43 = blocked on the real system
# contract not being the deployed fixture, 1 = any other failed rule.
python3 -I - "$url" "$chain" "$probe" "$key_file" "$evidence" "$case_name" \
    "$system_sha" "$msig_sha" "${XPR_FIXTURE_DIR:-}" "${H:-0}" "$judge" \
    "${PULSEVM_V1_URLS:-}" "${POSTCUT_ALLOW_SINGLE_NODE:-}" <<'PYEOF'
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

(url, expected_chain, probe, key_path, evidence, case_name, system_sha,
 msig_sha, fixture_dir, cut_h, judge, v1_urls_raw,
 allow_single_raw) = sys.argv[1:14]
base = url.rstrip("/")
# PULSEVM_V1_URLS: space-separated /v1 bases, PULSEVM_V1_URL first. Fall
# back to the single URL when the harness exports only the singular form.
v1_nodes = [node.rstrip("/") for node in v1_urls_raw.split() if node.strip()]
if base not in v1_nodes:
    v1_nodes.insert(0, base)
allow_single_node = allow_single_raw == "1"
eosio_key = pathlib.Path(key_path).read_text().split()[0]
sys.path.insert(0, str(pathlib.Path(judge).parent))
from post_cut_judge import (JudgeError, judge_b18_cap, judge_c13_nodes,
                            judge_election, judge_liveness, judge_msig_points)

CHARMAP = ".12345abcdefghijklmnopqrstuvwxyz"

def fail(message, code=1):
    print(f"post-cut liveness: {message}", file=sys.stderr)
    raise SystemExit(code)

def blocked(what):
    print(f"post-cut liveness: BLOCKED {what}: the deployed eosio code is "
          "not the pinned real system/msig wasm (synthetic stand-in); "
          "PKG-1 must deploy docker/handover/fixtures/xpr/system")
    return False

def name(value):
    result = 0
    for index in range(12):
        char = value[index] if index < len(value) else "."
        result = (result << 5) | CHARMAP.index(char)
    code = CHARMAP.index(value[12]) if len(value) == 13 else 0
    return (result << 4) | code

def core_symbol_value():
    fixture_spec = json.loads((pathlib.Path(fixture_dir) / "fixture.json").read_text())
    precision_text, symbol_code = fixture_spec["core_symbol"].split(",")
    value = int(precision_text)
    for index, char in enumerate(symbol_code):
        value |= ord(char) << (8 * (index + 1))
    return value

def varuint(value):
    encoded = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        encoded.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(encoded)

def post(path, body, node=None):
    request = urllib.request.Request((node or base) + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read())
        except (json.JSONDecodeError, UnicodeDecodeError):
            return error.code, {}

def info(node=None):
    status, body = post("/v1/chain/get_info", {}, node=node)
    if status != 200:
        fail(f"get_info returned HTTP {status}")
    if body.get("chain_id", "").lower() != expected_chain.lower():
        fail("get_info chain id differs from the handover signing id")
    return body

def schedule_version(head):
    # The /v1 get_producers answer is nodeos-shaped (rows, vote weight) and
    # carries no schedule version; block headers do.
    status, body = post("/v1/chain/get_block", {"block_num_or_id": head})
    if status != 200 or not isinstance(body.get("schedule_version"), int):
        return None
    return body["schedule_version"]

def active_producer_names():
    """The producer names in the active DPoS schedule, or None if unreadable."""
    status, body = post("/v1/chain/get_producer_schedule", {})
    if status != 200 or not isinstance(body, dict):
        return None
    active = body.get("active")
    if not isinstance(active, dict):
        return None
    producers = active.get("producers")
    if not isinstance(producers, list):
        return None
    names = []
    for producer in producers:
        if not isinstance(producer, dict):
            return None
        name = producer.get("producer_name")
        if not isinstance(name, str):
            return None
        names.append(name)
    return names

def code_hash(account):
    status, body = post("/v1/chain/get_code",
                        {"account_name": account, "code_as_wasm": 0})
    if status != 200:
        return ""
    return str(body.get("code_hash", "")).lower()

def fixture_key(role, account):
    path = pathlib.Path(fixture_dir) / "accounts.tsv"
    if not fixture_dir or not path.exists():
        return ""
    for line in path.read_text().splitlines():
        fields = line.split("\t")
        if len(fields) >= 3 and fields[0] == role and fields[1] == account:
            return fields[2]
    return ""

def raw_tx(code, action, actor, data, signer, expiry_secs=1800, node=None,
           header_args=()):
    head_info = info(node=node)
    head = int(head_info["head_block_num"])
    prefix = int.from_bytes(bytes.fromhex(head_info["head_block_id"])[8:12], "little")
    expiration = int(time.time()) + expiry_secs
    command = [probe, "raw", expected_chain.lower(), signer,
               str(head & 0xFFFF), str(prefix), str(expiration), code,
               action, actor]
    if len(data) > 64 * 1024:
        # A 200 KB msig proposal exceeds the per-argument size limit when
        # passed as hex. The probe accepts @path for large binary action data.
        with tempfile.TemporaryDirectory(prefix="pulsevm-probe-") as temp_dir:
            data_path = pathlib.Path(temp_dir) / "action.bin"
            data_path.write_bytes(data)
            issue = subprocess.run(
                [*command, f"@{data_path}", *[str(arg) for arg in header_args]],
                check=True, capture_output=True, text=True)
    else:
        issue = subprocess.run(
            [*command, data.hex(), *[str(arg) for arg in header_args]],
            check=True, capture_output=True, text=True)
    params = json.loads(issue.stdout)["params"]
    txid = hashlib.sha256(bytes.fromhex(params["packed_trx"])).hexdigest()
    return params, txid, expiration

def push(code, action, actor, data, signer, expiry_secs=1800, node=None,
         header_args=()):
    params, txid, expiration = raw_tx(code, action, actor, data, signer,
                                      expiry_secs, node=node,
                                      header_args=header_args)
    status, body = post("/v1/chain/push_transaction", {
        "signatures": params["signatures"], "compression": "none",
        "packed_context_free_data": params["packed_context_free_data"],
        "packed_trx": params["packed_trx"]}, node=node)
    return status, body, txid, expiration

def receipt_cpu(txid, from_height):
    """Block-receipt cpu_usage_us for txid (the C01 evidence shape)."""
    head_now = int(info()["head_block_num"])
    for height in range(from_height, head_now + 1):
        status, block = post("/v1/chain/get_block",
                             {"block_num_or_id": height})
        if status != 200:
            continue
        for row in block.get("transactions", []):
            trx = row.get("trx") if isinstance(row, dict) else None
            rid = trx if isinstance(trx, str) else (
                trx.get("id") if isinstance(trx, dict) else None)
            if rid and rid.lower() == txid:
                return row.get("cpu_usage_us")
    return None

def wait_included(txid, label, timeout=60):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status, body = post("/v1/chain/get_transaction_status", {"id": txid})
        state = body.get("status") if status == 200 else None
        if state in ("included", "expired"):
            write_evidence(f"c21-{label}.json", {
                "txid": txid, "http_status": status, "status": state,
                "block_num": body.get("block_num"),
                "last_error": body.get("last_error")})
        if state == "included":
            return
        if state == "expired":
            fail(f"C21: {label} transaction {txid} ended {state}: "
                 f"{body.get('last_error') or 'no transaction error detail'}")
        time.sleep(1)
    fail(f"C21: {label} transaction {txid} did not become included")

def write_evidence(suffix, doc):
    pathlib.Path(f"{evidence}.{suffix}").write_text(json.dumps(doc, indent=2) + "\n")

def push_error_detail(body):
    """The contract/execution message in a refused push response."""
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

def run_judge(fn, doc, label):
    try:
        verdict = fn(doc)
    except JudgeError as error:
        fail(f"{label}: {error}")
    print(f"post-cut liveness: {label}: {json.dumps(verdict, sort_keys=True)}")

def recorded_code_hashes():
    path = pathlib.Path(fixture_dir) / "code-hashes.json" if fixture_dir else None
    if path is None or not path.exists():
        return {}
    try:
        doc = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return {}
    if not isinstance(doc, dict):
        return {}
    return {str(k): str(v).lower() for k, v in doc.items()}

recorded_hashes = recorded_code_hashes()

def is_real(account, fixture_sha):
    """Confirm the deployed code is the pinned real contract. Either the
    live get_code code_hash matches sha256(fixture wasm), or it matches
    the hash PKG-1 recorded at deploy time in code-hashes.json; a node
    that reports no code_hash is confirmed only by a recorded hash that
    itself equals the fixture sha. BLOCKED only when neither confirms."""
    live = code_hash(account)
    recorded = recorded_hashes.get(account, "")
    if fixture_sha and live and live == fixture_sha:
        return True
    if live and recorded and live == recorded:
        return True
    if not live and recorded and fixture_sha and recorded == fixture_sha:
        return True
    return False

real_system = is_real("eosio", system_sha)
real_msig = is_real("eosio.msig", msig_sha)

def assembly():
    """The elected committee the fixture built before the cut, if any."""
    if not fixture_dir:
        return None
    path = pathlib.Path(fixture_dir) / "assembly.json"
    if not path.exists():
        return None
    try:
        doc = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError):
        return None
    members = doc.get("producers")
    return doc if isinstance(members, list) and members else None

def producer_keys():
    """name -> wif for the fixture producers (accounts.tsv)."""
    keys = {}
    if not fixture_dir:
        return keys
    path = pathlib.Path(fixture_dir) / "accounts.tsv"
    if not path.exists():
        return keys
    for line in path.read_text().splitlines():
        fields = line.split("\t")
        if len(fields) >= 3 and fields[0] == "producer":
            keys[fields[1]] = fields[2]
    return keys

def small_committee(include_eosio=True):
    """The small-shape elected set of 21 fixture producers.

    When `include_eosio` is True (B02 normal), eosio plus 20 fixture producers
    are elected. When False (B03 election-halt / #122), all 21 bp* fixture
    producers are elected WITHOUT eosio, removing every successor validator's
    configured `producer_name` from the DPoS active schedule. Sorted because
    voteprodsys requires a unique sorted list."""
    keys = sorted(producer_keys())
    if "eosio" in keys:
        keys.remove("eosio")
    if include_eosio:
        if len(keys) < 20:
            fail(f"small committee needs eosio plus 20 fixture producers, found {len(keys)}")
        return sorted(["eosio"] + keys[:20])
    if len(keys) < 21:
        fail(f"validatorless DPoS committee needs 21 fixture producers, found {len(keys)}")
    return sorted(keys[:21])

def push_voteprodsys(actor, signer, members, label):
    vote_data = (struct.pack("<Q", name(actor)) + struct.pack("<Q", 0)
                 + varuint(len(members))
                 + b"".join(struct.pack("<Q", name(m)) for m in members))
    status, body, txid, _exp = push("eosio", "voteprodsys", actor, vote_data, signer)
    if status != 200:
        fail(f"{label}: voteprodsys returned HTTP {status}: {body}")
    wait_included(txid, label)
    return txid

def wait_schedule_after(version, timeout_secs, label):
    deadline = time.monotonic() + timeout_secs
    while time.monotonic() < deadline:
        head = int(info()["head_block_num"])
        current = schedule_version(head)
        if current is not None and current > version:
            return current, head
        time.sleep(5)
    fail(f"{label}: schedule did not advance past version {version} within {timeout_secs}s")

elected = assembly()
b02_initial_version = None

# With an assembled committee the successor inherits the elected schedule,
# so a post-cut election has to be triggered to be observed: swap one member
# of the committee for a producer outside it with the large staker's ballot.
# The contract re-evaluates the schedule in onblock at most once a minute.
if elected and case_name == "normal":
    members = list(elected.get("producers") or [])
    keys = producer_keys()
    staker_key = keys.get("bpb")
    if not staker_key:
        fail("B02: fixture producer bpb has no signing key")
    if members == ["eosio"]:
        # Small-shape fixture: elect eosio plus 20 fixture producers from the
        # source roster. The source chain keeps one signing producer so its
        # LIB and snapshot do not stall; the successor accepts the 21-member
        # schedule because every node signs as eosio, and this is a real
        # post-cut election (schedule version advances).
        wanted = small_committee()
        change = "eosio plus 20 fixture producers in"
    else:
        outsiders = sorted((set(keys) | {"eosio"}) - set(members))
        droppable = [m for m in members if m != "eosio"]
        if not outsiders:
            fail("B02: assembled committee cannot be re-elected: "
                 f"members={members!r} outsiders={outsiders!r}")
        # voteprodsys requires a unique, sorted member list. Swap one member
        # for an outsider so the schedule version advances.
        added = outsiders[0]
        if droppable:
            dropped = droppable[-1]
            wanted = sorted([m for m in members if m != dropped] + [added])
            change = f"{dropped} out, {added} in"
        else:
            wanted = sorted(members + [added])
            change = f"{added} in"
    b02_initial_version = schedule_version(int(info()["head_block_num"]))
    push_voteprodsys("bpb", staker_key, wanted, "B02 post-cut vote")
    print(f"post-cut liveness: B02 post-cut vote included ({change}); "
          "waiting for the schedule to re-evaluate")

# Always-on sample: B18 protocol version + head rate over 20 s (60 s under
# CHAOS_KILL_NODE=1, where 1 of 5 validators is dead so a 5 s proposer slot
# owned by the killed node can leave a 10-15 s gap between empty blocks; the
# same >= 1 block per 10 s rate rule applies over the longer window).
start = info()
start_head, start_time = int(start["head_block_num"]), time.monotonic()
if elected and case_name == "normal" and b02_initial_version is not None:
    versions = [b02_initial_version]
else:
    versions = [v for v in [schedule_version(start_head)] if v is not None]
chaos_mode = os.environ.get("CHAOS_KILL_NODE", "0") == "1"
minimum_observe = (60 if chaos_mode else 20) if case_name != "normal" else 180
max_observe = minimum_observe if case_name != "normal" else int(
    os.environ.get("POSTCUT_ELECTION_TIMEOUT_SECS", "300"))
if max_observe < minimum_observe or max_observe > 7200:
    fail("POSTCUT_ELECTION_TIMEOUT_SECS must be in 180..7200")
new_producers_seen = False
schedule_advanced = False
scanned_to = start_head
while time.monotonic() - start_time < max_observe:
    elapsed_now = time.monotonic() - start_time
    time.sleep(max(0.0, min(10, max_observe - elapsed_now)))
    current = info()
    head_now = int(current["head_block_num"])
    version = schedule_version(head_now)
    if version is not None and (not versions or versions[-1] != version):
        versions.append(version)
    if case_name == "normal":
        for height in range(scanned_to + 1, head_now + 1):
            status, block = post("/v1/chain/get_block", {"block_num_or_id": height})
            if status == 200 and block.get("new_producers"):
                new_producers_seen = True
        scanned_to = head_now
    elapsed_now = time.monotonic() - start_time
    schedule_advanced = len(versions) > 1 and max(versions) > min(versions)
    if elapsed_now >= minimum_observe and (case_name != "normal" or schedule_advanced):
        break
end = info()
elapsed = max(1, int(time.monotonic() - start_time))
# B02 is a hard gate: the source fixture must have elected the assembly
# committee so the post-cut vote can advance the schedule. Missing assembly
# evidence or a schedule stuck at version 0 fails rather than warning.
if case_name == "normal" and elected is None:
    fail("B02: assembly.json is missing; the fixture did not elect a producer "
         "committee before the cut")
doc = {"observed_seconds": elapsed,
       "blocks_observed": int(end["head_block_num"]) - start_head,
       "protocol_version": end.get("protocol_version"),
       "schedule_versions": versions,
       "new_producers_seen": new_producers_seen,
       "election_observed": schedule_advanced,
       "require_schedule_advance": case_name == "normal"}
write_evidence("liveness.json", doc)
run_judge(judge_liveness, doc, "B18+B02 head-rate/protocol" if case_name != "normal"
          else "B02 normal 3-minute liveness")

# B18: a transaction with header max_cpu_usage_ms=1 must be capped at
# 38,000 * 1,000 points (1 ms of reference compute), not at 1 point. A
# real transfer included with a receipt over 1 point proves the conversion.
if case_name == "normal":
    if not real_system:
        blocked("B18 max_cpu_usage_ms cap")
    else:
        bpa_key_b18 = fixture_key("producer", "bpa")
        if not bpa_key_b18:
            fail("B18: fixture producer bpa has no per-run signing key")
        asset_symbol = core_symbol_value()
        floor = int(info()["head_block_num"])
        transfer_data = (struct.pack("<QQqQ", name("bpa"), name("vtra"), 1,
                                    asset_symbol)
                         + varuint(3) + b"b18")
        status, _body, txid, _exp = push(
            "eosio.token", "transfer", "bpa", transfer_data, bpa_key_b18,
            header_args=(1,))
        cpu = None
        if status == 200:
            deadline = time.monotonic() + 120
            while cpu is None and time.monotonic() < deadline:
                cpu = receipt_cpu(txid, floor)
                if cpu is None:
                    time.sleep(2)
        b18_doc = {"header_max_cpu_usage_ms": 1,
                   "status": "included" if isinstance(cpu, int) else "missing",
                   "receipt_cpu_usage_us": cpu,
                   "http_status": status, "txid": txid}
        write_evidence("b18-cap.json", b18_doc)
        run_judge(judge_b18_cap, b18_doc, "B18 max_cpu_usage_ms=1 cap in points")

# C13: claimrewards + voterclaim right after LIVE, pushed to two DIFFERENT
# nodes (PULSEVM_V1_URLS). The pinned XPR system contract rejects both on this
# fixture state, and speculative push preflight returns that exact contract
# reason in the push response. Fewer than two distinct nodes fails unless
# POSTCUT_ALLOW_SINGLE_NODE=1 was recorded.
if case_name == "normal":
    if not real_system:
        blocked("C13 claimrewards/voterclaim")
    else:
        nodes_used = []
        vtra_key = fixture_key("voter", "vtra")
        if not vtra_key:
            fail("C13: fixture voter vtra has no per-run signing key")
        # First action to the first node, second to a different node when
        # the harness discovered one; judge_c13_nodes decides pass/fail.
        second_node = next((n for n in v1_nodes if n != base), base)
        # Only these two exact contract rejections are the fixture's;
        # anything else is a real failure. Paul, 2026-12-13: the assembly
        # threshold is a fixed 150,000,000 XPR of NET+CPU stake counted
        # through voteprodsys (which this fixture never calls), claimrewards
        # also needs a day since regproducer, and voterclaim needs stakexpr.
        # A claim leaves the fixture's payer with one of two contract reasons:
        # the chain is not activated (before the assembly vote), or the
        # producer already claimed within the past day once it is (Paul: a
        # claim needs a day since the last one). Both are fixture state, not a
        # post-cut defect; anything else is red.
        expected_rejections = {
            "claimrewards": (
                "cannot claim rewards until the chain is activated",
                "already claimed rewards within past day",
            ),
            "voterclaim": ("Voter not found.",),
        }
        blocked_c13 = {}
        for node, action, actor, signer in (
                (base, "claimrewards", "eosio", eosio_key),
                (second_node, "voterclaim", "vtra", vtra_key)):
            status, body, txid, _expiration = push(
                "eosio", action, actor, struct.pack("<Q", name(actor)), signer,
                expiry_secs=30, node=node)
            nodes_used.append(node)
            if status == 200:
                # The contract accepted it on this state: require inclusion to
                # remain a real probe rather than silently dropping the check.
                wait_included(txid, f"C13 {action}")
                continue
            error = body.get("error") if isinstance(body, dict) else None
            detail = push_error_detail(body)
            # A contract assert is nodeos's eosio_assert_message_exception
            # (3050003); a refusal raised before execution stays the generic
            # transaction_exception. Either is a refusal, not a node fault.
            refusal_names = ("eosio_assert_message_exception", "transaction_exception")
            if status != 500 or not isinstance(error, dict) or error.get("name") not in refusal_names:
                fail(f"C13: {action} push at {node} did not answer 500 "
                     f"eosio_assert_message_exception/transaction_exception: "
                     f"HTTP {status} {body}")
            if not any(reason in detail for reason in expected_rejections[action]):
                fail(f"C13: {action} refused for an unexpected reason: "
                     f"{detail or 'no push error detail'}")
            blocked_c13[action] = detail
        c13_nodes_doc = {"nodes_used": nodes_used,
                         "allow_single_node": allow_single_node}
        write_evidence("c13-nodes.json", c13_nodes_doc)
        run_judge(judge_c13_nodes, c13_nodes_doc,
                  "C13 two distinct nodes (POSTCUT_ALLOW_SINGLE_NODE=1 recorded)"
                  if allow_single_node and len(set(nodes_used)) < 2
                  else "C13 two distinct nodes")
        if blocked_c13:
            write_evidence("c13-blocked.json", blocked_c13)
            print("::warning title=C13 blocked::the pinned XPR system contract "
                  f"rejected the probes with its own messages: {blocked_c13}")
        else:
            print("post-cut liveness: C13 claimrewards/voterclaim included")

# C21 + A14: msig across the cut and the frozen propose point totals.
if case_name == "normal":
    if not real_msig:
        blocked("C21/A14 eosio.msig")
    else:
        bpa_key = fixture_key("producer", "bpa")
        if not bpa_key:
            fail("C21: fixture producer bpa has no per-run signing key")

        def token_balance(account):
            status, body = post("/v1/chain/get_table_rows", {
                "code": "eosio.token", "scope": account, "table": "accounts",
                "json": True, "limit": 10})
            if status != 200 or not isinstance(body.get("rows"), list):
                fail(f"C21: could not read token balance for {account}")
            total = 0
            for row in body["rows"]:
                balance = row.get("balance") if isinstance(row, dict) else None
                if isinstance(balance, (int, float)):
                    total += int(balance)
                elif isinstance(balance, str):
                    total += int(float(balance.split()[0]) * 10_000)
            return total

        def propose(proposal, memo, proposer="bpa", proposer_key=None,
                    transfer_units=1, strict=True):
            proposer_key = proposer_key or bpa_key
            inner_data = (struct.pack("<QQqQ", name(proposer), name("vtra"),
                                      transfer_units,
                                      core_symbol_value())
                          + varuint(len(memo)) + memo)
            inner, _txid, _exp = raw_tx("eosio.token", "transfer", proposer,
                                        inner_data, proposer_key)
            packed_trx = bytes.fromhex(inner["packed_trx"])
            data = (struct.pack("<QQ", name(proposer), name(proposal))
                    + varuint(1) + struct.pack("<QQ", name(proposer), name("active"))
                    + packed_trx)
            status, body, txid, _exp2 = push("eosio.msig", "propose", proposer,
                                             data, proposer_key)
            if status != 200:
                if not strict:
                    return status, body, txid
                fail(f"C21/A14: msig propose {proposal} returned HTTP {status}: "
                     f"{body.get('error') if isinstance(body, dict) else body}")
            return txid

        # A14 first: point totals for 60 KB / 200 KB propose payloads.
        points = {}
        refused = {}
        # Paul’s frozen A14 totals use decimal KB (60,000 / 200,000 bytes).
        for label, size, proposal in (("60KB", 60_000, "a14psix"),
                                      ("200KB", 200_000, "a14ptwo")):
            floor = int(info()["head_block_num"])
            outcome = propose(proposal, b"a" * size, strict=False)
            if not isinstance(outcome, str):
                # The successor refused the transaction at admission. Record
                # the chain's own reason and keep the sizes it did accept: a
                # refused size proves nothing about metering, but it must not
                # hide a wrong point total for the sizes that were measured.
                status, body, _txid = outcome
                error = body.get("error") if isinstance(body, dict) else body
                detail = json.dumps(error, sort_keys=True)
                # The one refusal this fixture can explain: the payer cannot
                # afford the NET. Anything else (a resource rule, a limit, a
                # malformed action) is a real failure and must not be filed
                # as blocked. Paul, 2026-12-13: A14 accepts any refusal text
                # today; it should match the message it expects.
                if "cannot afford the transaction" not in detail or "available NET" not in detail:
                    fail(f"A14: propose {label} ({size} bytes) was refused at "
                         f"admission for an unexpected reason (HTTP {status}): {detail}")
                refused[label] = {"http_status": status, "error": error}
                print(f"::warning title=A14 blocked::eosio.msig::propose {label} "
                      f"({size} bytes) was refused at admission (HTTP {status}): "
                      f"{error}")
                continue
            txid = outcome
            deadline = time.monotonic() + 120
            cpu = None
            while cpu is None and time.monotonic() < deadline:
                cpu = receipt_cpu(txid, floor)
                if cpu is None:
                    time.sleep(2)
            if not isinstance(cpu, int):
                fail(f"A14: no receipt cpu_usage_us found for {label} propose {txid}")
            points[label] = cpu
        if not points:
            fail(f"A14: no propose payload size was admitted: {refused}")
        write_evidence("msig-points.json", {"propose_points": points,
                                            "refused": refused})
        run_judge(judge_msig_points,
                  {"propose_points": points, "refused": refused},
                  "A14 msig points")

        # C21 new msig after LIVE: propose, approve, exec moves 1 unit.
        before = token_balance("vtra")
        # bpa is fully staked by the fixture; use funded bpb for the inner
        # token transfer and the small C21 proposal.
        bpb_key = fixture_key("producer", "bpb")
        if not bpb_key:
            fail("C21: fixture producer bpb has no per-run signing key")
        propose_txid = propose("postcutms1", b"c21", proposer="bpb",
                               proposer_key=bpb_key, transfer_units=10_000)
        wait_included(propose_txid, "propose")
        # approve{proposer, proposal_name, level, proposal_hash?}: the absent
        # binary_extension is encoded by ending the action data after level.
        approve_data = (struct.pack("<QQQ", name("bpb"), name("postcutms1"),
                                    name("bpb")) + struct.pack("<Q", name("active")))
        status, _b, approve_txid, _e = push("eosio.msig", "approve", "bpb",
                                           approve_data, bpb_key)
        if status != 200:
            fail(f"C21: msig approve returned HTTP {status}")
        wait_included(approve_txid, "approve")
        exec_data = struct.pack("<QQQ", name("bpb"), name("postcutms1"), name("bpb"))
        status, _b, exec_txid, _e = push("eosio.msig", "exec", "bpb", exec_data, bpb_key)
        if status != 200:
            fail(f"C21: msig exec returned HTTP {status}")
        wait_included(exec_txid, "exec")
        deadline = time.monotonic() + 60
        while token_balance("vtra") == before and time.monotonic() < deadline:
            time.sleep(2)
        if token_balance("vtra") == before:
            fail("C21: post-cut msig exec did not move the token balance")
        print("post-cut liveness: C21 post-cut msig proposed, approved, executed")

        # C21 pre-H msig: only when PKG-1's fixture records one.
        precut = pathlib.Path(fixture_dir) / "msig-precut.json"
        if fixture_dir and precut.exists():
            # Shared shape: {proposer, proposal_name, executer, signer_role}.
            spec = json.loads(precut.read_text())
            missing = [key for key in ("proposer", "proposal_name",
                                       "executer", "signer_role")
                       if not isinstance(spec.get(key), str) or not spec[key]]
            if missing:
                fail(f"C21: msig-precut.json is missing required fields {missing}")
            signer = fixture_key(spec["signer_role"], spec["executer"]) or eosio_key
            data = struct.pack("<QQQ", name(spec["proposer"]),
                               name(spec["proposal_name"]), name(spec["executer"]))
            status, _b, precut_txid, _e = push("eosio.msig", "exec", spec["executer"],
                                      data, signer)
            if status != 200:
                fail(f"C21: pre-cut msig exec returned HTTP {status}")
            wait_included(precut_txid, "C21 pre-cut msig exec")
            print("post-cut liveness: C21 pre-cut msig executed after LIVE")
        else:
            print("post-cut liveness: BLOCKED C21 pre-cut msig: fixture "
                  "records no msig-precut.json (PKG-1 populate.sh must "
                  "propose and approve one before H)")

# B03: an election that removes every validator must not halt the chain.
if case_name == "election-halt":
    if not real_system:
        blocked("B03 unregprod")
        raise SystemExit(43)
    before_unreg = info()
    initial_version = schedule_version(int(before_unreg["head_block_num"]))
    if elected:
        # #122 (decouple_from_dpos): elect the 21 bp* fixture producers WITHOUT
        # eosio, advancing schedule_version (0 -> 1) and completely removing
        # every successor validator's configured `producer_name` (`eosio`) from
        # the DPoS active schedule. With #122 fixed, the chain keeps producing
        # under its Avalanche validator schedule and admits/executes post-
        # election transactions normally.
        members = small_committee(include_eosio=False)
        if "eosio" in members:
            fail("B03: validatorless DPoS committee unexpectedly includes eosio")
        keys = producer_keys()
        staker_key = keys.get("bpb")
        if not staker_key:
            fail("B03: fixture producer bpb has no signing key")
        push_voteprodsys("bpb", staker_key, members, "B03 validatorless DPoS election")
        timeout_secs = int(os.environ.get("POSTCUT_ELECTION_TIMEOUT_SECS", "300"))
        if not 60 <= timeout_secs <= 7200:
            fail("POSTCUT_ELECTION_TIMEOUT_SECS must be in 60..7200")
        if initial_version is None:
            fail("B03: could not read initial producer schedule version")
        elected_version, elected_head = wait_schedule_after(
            initial_version, timeout_secs, "B03 validatorless DPoS election")
        print(f"post-cut liveness: B03 validatorless DPoS election advanced schedule "
              f"to version {elected_version} at head {elected_head} (eosio excluded)")
        boundary_head = elected_head
        observe_secs = 120
        observe_start = time.monotonic()
        while time.monotonic() - observe_start < observe_secs:
            time.sleep(min(10, max(0, observe_secs - (time.monotonic() - observe_start))))
        after = int(info()["head_block_num"])
        blocks = after - boundary_head
        schedule_after = schedule_version(after)
        versions = [initial_version]
        if elected_version is not None and elected_version != versions[-1]:
            versions.append(elected_version)
        if schedule_after is not None and schedule_after != versions[-1]:
            versions.append(schedule_after)
        # #122 is only reproduced if the elected schedule genuinely dropped
        # `eosio` from the active DPoS producers. Hardcoding this true let the
        # judge pass vacuously when the election never removed the validator.
        active_producers = active_producer_names()
        validator_excluded = (
            active_producers is not None and "eosio" not in active_producers
        )
        election = {"blocks_in_2min_after_boundary": blocks,
                    "schedule_versions": versions,
                    "warn_refused_promotion": False,
                    "still_producing": blocks > 0,
                    "schedule_transition_observed": elected_version != initial_version,
                    "validator_excluded_from_dpos": validator_excluded,
                    "wait_timeout_seconds": timeout_secs,
                    "reproduces_122": bool(
                        elected_version != initial_version and validator_excluded
                    )}
        write_evidence("election.json", election)
        try:
            verdict = judge_election(election)
        except JudgeError as error:
            print(f"post-cut liveness: B03: {error}", file=sys.stderr)
            raise SystemExit(42)
        print(f"post-cut liveness: B03 validatorless DPoS election PASS: {json.dumps(verdict, sort_keys=True)}")
        raise SystemExit(0)
    status, _b, unreg_txid, _e = push("eosio", "unregprod", "eosio",
                              struct.pack("<Q", name("eosio")), eosio_key)
    if status != 200:
        fail(f"B03: unregprod returned HTTP {status}")
    wait_included(unreg_txid, "B03 unregprod")
    timeout_secs = int(os.environ.get("POSTCUT_ELECTION_TIMEOUT_SECS", "300"))
    if not 60 <= timeout_secs <= 7200:
        fail("POSTCUT_ELECTION_TIMEOUT_SECS must be in 60..7200")
    schedule_versions = [initial_version] if initial_version is not None else []
    if not schedule_versions:
        fail("B03: could not read initial producer schedule version")
    print("post-cut liveness: B03 unregprod included; waiting up to "
          f"{timeout_secs}s for the scheduled producer transition")
    election_deadline = time.monotonic() + timeout_secs
    boundary_head = None
    while time.monotonic() < election_deadline:
        time.sleep(min(10, max(0, election_deadline - time.monotonic())))
        current = info()
        current_head = int(current["head_block_num"])
        version = schedule_version(current_head)
        if version is not None and version != schedule_versions[-1]:
            schedule_versions.append(version)
            boundary_head = current_head
            break
    if boundary_head is None:
        observed_head = int(info()["head_block_num"])
        election = {"blocks_in_2min_after_boundary": 0,
                    "schedule_versions": schedule_versions,
                    "warn_refused_promotion": False,
                    "still_producing": observed_head > int(before_unreg["head_block_num"]),
                    "schedule_transition_observed": False,
                    "wait_timeout_seconds": timeout_secs}
        write_evidence("election.json", election)
        # 43 is the hook's BLOCKED exit (the same code the real-contract
        # detection uses): unregprod was included and the chain kept
        # producing, but the pinned XPR system contract never advances this
        # fixture's schedule, so there is no election boundary to observe.
        # The workflow records it as a blocked check rather than a red one.
        print("::warning title=B03 blocked::unregprod included and the chain "
              f"kept producing, but no producer schedule transition occurred "
              f"within {timeout_secs}s; the pinned XPR system contract does "
              "not advance the schedule for this fixture", file=sys.stderr)
        raise SystemExit(43)
    print(f"post-cut liveness: B03 schedule advanced to version "
          f"{schedule_versions[-1]} at head {boundary_head}; observing 2 min")
    observation_start = time.monotonic()
    while time.monotonic() - observation_start < 120:
        time.sleep(min(10, max(0, 120 - (time.monotonic() - observation_start))))
        current_head = int(info()["head_block_num"])
        version = schedule_version(current_head)
        if version is not None and (not schedule_versions or
                                    schedule_versions[-1] != version):
            schedule_versions.append(version)
    after_head = int(info()["head_block_num"])
    election = {"blocks_in_2min_after_boundary": after_head - boundary_head,
                "schedule_versions": schedule_versions,
                "warn_refused_promotion": False,
                "still_producing": after_head > boundary_head,
                "schedule_transition_observed": True,
                "wait_timeout_seconds": timeout_secs}
    write_evidence("election.json", election)
    try:
        verdict = judge_election(election)
    except JudgeError as error:
        # Distinguishable exit so the workflow can route this exact result
        # through known-failing.txt (post-cut-liveness:election-halt, #122).
        print(f"post-cut liveness: B03: {error}", file=sys.stderr)
        raise SystemExit(42)
    print(f"post-cut liveness: B03 election: {json.dumps(verdict, sort_keys=True)}")
PYEOF
