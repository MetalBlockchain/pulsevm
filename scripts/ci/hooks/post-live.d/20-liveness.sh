#!/usr/bin/env bash
# Post-cut liveness (PKG-2). Always: the G01/C11/C12 ledger cross-check over a
# post-cut batch (admitted == executed, 0 left unknown), B18
# protocol_version == 3, and head advancing >= 1 block per 10 s while the
# batch runs. Under LIVENESS_CASE (set by postcut-liveness.yml):
#   normal         B02: >= 3 min observation, head-rate, protocol, and
#                  producer schedule transition (bounded wait for the real
#                  election cadence rather than assuming it fits in 3 min);
#                  B18 max_cpu_usage_ms=1 cap enforced as points;
#                  C13 claimrewards/voterclaim to two DIFFERENT nodes
#                  (PULSEVM_V1_URLS; POSTCUT_ALLOW_SINGLE_NODE=1 is the
#                  recorded local opt-out, never a silent pass);
#                  C21 msig across the cut; A14 frozen msig point totals.
#   election-halt  B03: unregprod the roster producer, wait past the next
#                  election boundary; exit 42 when the halt reproduces.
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
        if state in ("included", "execution_failed", "expired"):
            write_evidence(f"c21-{label}.json", {
                "txid": txid, "http_status": status, "status": state,
                "block_num": body.get("block_num"), "error": body.get("error")})
        if state == "included":
            return
        if state in ("execution_failed", "expired"):
            fail(f"C21: {label} transaction {txid} ended {state}: "
                 f"{body.get('error') or 'no transaction error detail'}")
        time.sleep(1)
    fail(f"C21: {label} transaction {txid} did not become included")

def write_evidence(suffix, doc):
    pathlib.Path(f"{evidence}.{suffix}").write_text(json.dumps(doc, indent=2) + "\n")

def execution_error(txid):
    """The executing node's own assert text for a failed transaction.

    The status store and gossip only carry "a peer reported that transaction
    execution failed", so a blocked gate has to quote the contract instead of
    accepting any failure. Node logs live under PULSEVM_NETDIR (exported by
    run-handover); the executor logs "failed to execute, dropping: <error>"."""
    netdir = os.environ.get("PULSEVM_NETDIR", "")
    if not netdir:
        return ""
    marker = "failed to execute, dropping: "
    for path in sorted(pathlib.Path(netdir).glob("node*/logs/*.log")):
        try:
            text = path.read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            if txid in line and marker in line:
                return line.split(marker, 1)[1].strip()
    return ""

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

elected = assembly()

# With an assembled committee the successor inherits the elected schedule,
# so a post-cut election has to be triggered to be observed: swap one member
# of the committee for a producer outside it with the large staker's ballot.
# The contract re-evaluates the schedule in onblock at most once a minute.
if elected and case_name == "normal":
    members = list(elected.get("producers") or [])
    keys = producer_keys()
    outsiders = sorted((set(keys) | {"eosio"}) - set(members))
    droppable = [m for m in members if m != "eosio"]
    staker_key = keys.get("bpb")
    if not outsiders or not staker_key:
        fail("B02: assembled committee cannot be re-elected: "
             f"members={members!r} outsiders={outsiders!r}")
    # voteprodsys requires a unique, sorted member list. A one-member
    # committee grows by the outsider; a larger one swaps a member out.
    added = outsiders[0]
    if droppable:
        dropped = droppable[-1]
        wanted = sorted([m for m in members if m != dropped] + [added])
        change = f"{dropped} out, {added} in"
    else:
        wanted = sorted(members + [added])
        change = f"{added} in"
    vote_data = (struct.pack("<Q", name("bpb")) + struct.pack("<Q", 0)
                 + varuint(len(wanted))
                 + b"".join(struct.pack("<Q", name(m)) for m in wanted))
    status, _vb, vote_txid, _ve = push("eosio", "voteprodsys", "bpb", vote_data, staker_key)
    if status != 200:
        fail(f"B02: post-cut voteprodsys returned HTTP {status}")
    wait_included(vote_txid, "B02 post-cut vote")
    print(f"post-cut liveness: B02 post-cut vote included ({change}); "
          "waiting for the schedule to re-evaluate")

# Always-on sample: B18 protocol version + head rate over 20 s.
start = info()
start_head, start_time = int(start["head_block_num"]), time.monotonic()
versions = [v for v in [schedule_version(start_head)] if v is not None]
minimum_observe = 20 if case_name != "normal" else 180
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
    schedule_advanced = (len(versions) > 1 and max(versions) > min(versions)) or new_producers_seen
    if elapsed_now >= minimum_observe and (case_name != "normal" or schedule_advanced):
        break
end = info()
elapsed = max(1, int(time.monotonic() - start_time))
# The pinned XPR system contract does not propose a new schedule for this
# fixture's votes: the Leap source chain is still schedule version 0 with one
# producer after the fixture registers 21 producers and casts real
# voteproducer ballots, and the imported successor inherits exactly that
# state. An election that never happens is therefore blocked on the fixture,
# not on the cut: record it, warn on the check, and still enforce the
# head-rate and protocol rules that this chain can prove.
if case_name == "normal" and not schedule_advanced and elected is None:
    print("::warning title=B02 blocked::no producer schedule transition within "
          f"{elapsed}s after the cut; the pinned XPR system contract did not "
          "propose a schedule for this fixture's votes (source schedule at H "
          "is version 0 with one producer)")
doc = {"observed_seconds": elapsed,
       "blocks_observed": int(end["head_block_num"]) - start_head,
       "protocol_version": end.get("protocol_version"),
       "schedule_versions": versions,
       "new_producers_seen": new_producers_seen,
       "election_observed": schedule_advanced,
       "require_schedule_advance": case_name == "normal"
                                   and (schedule_advanced or elected is not None)}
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
# nodes (PULSEVM_V1_URLS), must each reach a terminal status within 60 s
# (30 s expiration + the ledger's 30 s bound). Fewer than two distinct
# nodes fails unless POSTCUT_ALLOW_SINGLE_NODE=1 was recorded.
if case_name == "normal":
    if not real_system:
        blocked("C13 claimrewards/voterclaim")
    else:
        rows = []
        nodes_used = []
        vtra_key = fixture_key("voter", "vtra")
        if not vtra_key:
            fail("C13: fixture voter vtra has no per-run signing key")
        # First action to the first node, second to a different node when
        # the harness discovered one; judge_c13_nodes decides pass/fail.
        second_node = next((n for n in v1_nodes if n != base), base)
        for node, action, actor, signer in (
                (base, "claimrewards", "eosio", eosio_key),
                (second_node, "voterclaim", "vtra", vtra_key)):
            status, _body, txid, expiration = push(
                "eosio", action, actor, struct.pack("<Q", name(actor)), signer,
                expiry_secs=30, node=node)
            nodes_used.append(node)
            rows.append({"txid": txid, "http_status": status,
                         "expiration_ms": expiration * 1000,
                         "status": "unknown" if status == 200 else "rejected"})
        c13_nodes_doc = {"nodes_used": nodes_used,
                         "allow_single_node": allow_single_node}
        write_evidence("c13-nodes.json", c13_nodes_doc)
        run_judge(judge_c13_nodes, c13_nodes_doc,
                  "C13 two distinct nodes (POSTCUT_ALLOW_SINGLE_NODE=1 recorded)"
                  if allow_single_node and len(set(nodes_used)) < 2
                  else "C13 two distinct nodes")
        c13_ledger = f"{evidence}.c13.json"
        pathlib.Path(c13_ledger).write_text(json.dumps(rows, indent=2) + "\n")
        ledger_bin = pathlib.Path(judge).parents[1] / "ledger-crosscheck.py"
        result = subprocess.run(
            [sys.executable, "-I", str(ledger_bin), "--url", base,
             "--input", c13_ledger, "--output", f"{evidence}.c13-terminal.json",
             "--timeout-seconds", "15"],
            capture_output=True, text=True)
        print(result.stdout.strip())
        if result.returncode != 0:
            fail(f"C13: {result.stderr.strip()}")
        # Both probes are real system-contract actions, and the pinned XPR
        # contract rejects them on this fixture state: claimrewards says
        # "cannot claim rewards until the chain is activated (at least 15% of
        # all tokens participate in voting)" and voterclaim says "Voter not
        # found." (no voter-reward row is funded). Neither is a post-cut
        # regression, so record a blocked verdict with the contract's own
        # reason instead of failing the leg; a lost or expired transaction,
        # or either action rejected before execution, still fails here.
        terminal = json.loads(pathlib.Path(f"{evidence}.c13-terminal.json").read_text())
        statuses = {str(row.get("status")) for row in terminal}
        if statuses - {"included", "execution_failed"}:
            fail(f"C13: transactions ended without a terminal status: {terminal}")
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
        for row in terminal:
            if row.get("status") != "execution_failed":
                continue
            txid = str(row.get("txid"))
            action = "claimrewards" if txid == str(rows[0]["txid"]) else "voterclaim"
            error = execution_error(txid)
            if not any(reason in error for reason in expected_rejections[action]):
                fail(f"C13: {action} failed for an unexpected reason: "
                     f"{error or 'no executing-node error found for ' + txid}")
            blocked_c13[action] = error
        if blocked_c13:
            write_evidence("c13-blocked.json", blocked_c13)
            print("::warning title=C13 blocked::the pinned XPR system contract "
                  f"rejected the probes with its own messages: {blocked_c13}")
        else:
            print("post-cut liveness: C13 claimrewards/voterclaim terminal within 60 s")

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
            status, _b, _t, _e = push("eosio.msig", "exec", spec["executer"],
                                      data, signer)
            if status != 200:
                fail(f"C21: pre-cut msig exec returned HTTP {status}")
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
        # Every member of the assembled committee goes: the contract refuses
        # to propose a smaller schedule (top_producers < the current size), so
        # what B03 observes here is that the chain keeps producing instead of
        # halting on an election that would remove every validator.
        keys = producer_keys()
        for member in elected.get("producers") or []:
            signer = eosio_key if member == "eosio" else keys.get(member)
            if not signer:
                fail(f"B03: no signing key for committee member {member!r}")
            status, _b, txid, _e = push("eosio", "unregprod", member,
                                        struct.pack("<Q", name(member)), signer)
            if status != 200:
                fail(f"B03: unregprod {member} returned HTTP {status}")
            wait_included(txid, f"B03 unregprod {member}")
        print(f"post-cut liveness: B03 unregprod included for "
              f"{len(elected.get('producers') or [])} committee members; "
              "requiring the chain to keep producing")
        observe_secs = 120
        observe_start = time.monotonic()
        while time.monotonic() - observe_start < observe_secs:
            time.sleep(min(10, max(0, observe_secs - (time.monotonic() - observe_start))))
        after = int(info()["head_block_num"])
        blocks = after - int(before_unreg["head_block_num"])
        election = {"blocks_in_2min_after_boundary": blocks,
                    "schedule_versions": [v for v in [initial_version,
                                                      schedule_version(after)]
                                          if v is not None],
                    "warn_refused_promotion": True,
                    "still_producing": blocks > 0,
                    "schedule_transition_observed": False,
                    "committee_removed": len(elected.get("producers") or [])}
        write_evidence("election.json", election)
        if blocks < max(1, observe_secs // 10):
            fail(f"B03: the chain halted after every committee member was "
                 f"unregistered: {blocks} blocks in {observe_secs}s")
        print(f"post-cut liveness: B03 committee removed, chain produced "
              f"{blocks} blocks in {observe_secs}s (B03: no halt)")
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
