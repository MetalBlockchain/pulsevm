#!/usr/bin/env bash
# Populate an XPR-shaped Leap state before the cut, driving the REAL pinned
# system/token/msig contracts (docker/handover/fixtures/xpr/system) through
# their real ABIs. The synthetic xprfix contract remains only on xprfixtest,
# for the float64/long-double multi-index rows and the send_deferred/note
# shapes no real contract covers; test_api_multi_index.wasm is tracked under
# reference_contracts/ but has no tracked ABI there, so it cannot be driven
# through an ABI and xprfix stays. xprfix is also installed on eosio
# TEMPORARILY, only to activate protocol features through its privileged
# preactivate_feature wrapper, and is then replaced by the real system wasm.
set -euo pipefail

repo_root="${REPO_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)}"
fixture_src="$repo_root/scripts/ci/xpr-fixture"
system_src="$repo_root/docker/handover/fixtures/xpr/system"
work_dir="${XPR_FIXTURE_DIR:?run-handover must set XPR_FIXTURE_DIR}"
probe="${PROBE_BIN:?run-handover must set PROBE_BIN}"
api="${LEAP_API:?run-handover must set LEAP_API}"
key_file="${LEAP_EOSIO_KEY_FILE:?run-handover must set LEAP_EOSIO_KEY_FILE}"

[[ -x "$probe" ]] || { echo "xpr-fixture: make_probe_tx is not executable: $probe" >&2; exit 1; }
[[ -s "$key_file" ]] || { echo "xpr-fixture: Leap signing key is missing" >&2; exit 1; }
for artifact in eosio.system.wasm eosio.system.abi eosio.token.wasm eosio.token.abi eosio.msig.wasm eosio.msig.abi eosio.proton.wasm eosio.proton.abi; do
  [[ -s "$system_src/$artifact" ]] || { echo "xpr-fixture: real contract artifact missing: $artifact" >&2; exit 1; }
done
command -v wat2wasm >/dev/null || { echo "xpr-fixture: wat2wasm (WABT) is required" >&2; exit 1; }
mkdir -p "$work_dir"
chmod 700 "$work_dir"
umask 077

wasm="$work_dir/xprfix.wasm"
wat2wasm "$fixture_src/xprfix.wat" -o "$wasm"
sha256sum "$fixture_src/xprfix.wat" "$fixture_src/xprfix.abi" "$wasm" \
  "$system_src/eosio.system.wasm" "$system_src/eosio.system.abi" \
  "$system_src/eosio.token.wasm" "$system_src/eosio.token.abi" \
  "$system_src/eosio.msig.wasm" "$system_src/eosio.msig.abi" \
  "$system_src/eosio.proton.wasm" "$system_src/eosio.proton.abi" \
  >"$work_dir/source-sha256.txt"

export XPR_POPULATE_PROBE="$probe" XPR_POPULATE_API="$api" \
  XPR_POPULATE_KEY_FILE="$key_file" XPR_POPULATE_DIR="$work_dir" \
  XPR_POPULATE_SRC="$fixture_src" XPR_POPULATE_SYSTEM="$system_src" \
  XPR_POPULATE_WASM="$wasm"
python3 -I - <<'PY'
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request

probe = os.environ["XPR_POPULATE_PROBE"]
api = os.environ["XPR_POPULATE_API"].rstrip("/")
work = pathlib.Path(os.environ["XPR_POPULATE_DIR"])
source = pathlib.Path(os.environ["XPR_POPULATE_SRC"])
system = pathlib.Path(os.environ["XPR_POPULATE_SYSTEM"])
wasm = pathlib.Path(os.environ["XPR_POPULATE_WASM"])
sidecar_enabled = os.environ.get("HANDOVER_SIDECAR", "0") == "1"
# XPR_FIXTURE_ASSEMBLY=1 makes the large staker activate the chain through
# voteprodsys instead of voting with voteproducer, keeping the source schedule
# at [eosio] so the single running Leap producer does not stall LIB. It records
# that source schedule in assembly.json; post-cut B02/B03 elect the small
# 21-member committee (eosio plus 20 fixture producers).
assembly = os.environ.get("XPR_FIXTURE_ASSEMBLY", "0") == "1"
eosio_key = pathlib.Path(os.environ["XPR_POPULATE_KEY_FILE"]).read_text().strip().split()[0]
host = "0.0.0.0:8888"

# Core token: the pinned Proton system contract's init takes the core symbol;
# 4,XPR is that chain's core precision/code pair.
CORE_PRECISION = 4
CORE_CODE = "XPR"
UNIT = 10 ** CORE_PRECISION


def fail(message):
    print(f"xpr-fixture: {message}", file=sys.stderr)
    raise SystemExit(1)


def post(path, body, allow_missing_account=False):
    req = urllib.request.Request(
        api + path,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Host": host},
        method="POST",
    )
    try:
        # 60 s, not 15: deploying the 368 KiB system wasm under amd64
        # emulation can take longer than a small synthetic action.
        with urllib.request.urlopen(req, timeout=60) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        response_body = exc.read().decode("utf-8", errors="replace")
        # Leap 5.0.3 reports a missing account from get_account as HTTP 400
        # (account_query_exception / unknown key). Older builds used 500.
        # Only treat the specific missing-key response as absent; malformed
        # account names and unrelated client errors must remain fatal.
        if allow_missing_account and exc.code in (400, 500):
            try:
                error = json.loads(response_body)
            except json.JSONDecodeError:
                error = {}
            err = error.get("error", {})
            details = " ".join(
                str(item.get("message", ""))
                for item in err.get("details", [])
                if isinstance(item, dict)
            )
            detail = f"{err.get('what', '')} {details}".lower()
            if "unknown key" in detail or (
                "account" in detail and ("unknown" in detail or "not found" in detail)
            ):
                return {}
        fail(f"Leap {path} returned HTTP {exc.code}: {response_body[:600]}")
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        fail(f"Leap {path} request failed: {exc}")


def head():
    info = post("/v1/chain/get_info", {})
    return info["chain_id"], int(info["head_block_num"]), info["head_block_id"]


def varuint(value):
    out = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


CHARMAP = ".12345abcdefghijklmnopqrstuvwxyz"


def name(value):
    if not value or len(value) > 13:
        fail(f"invalid Antelope name {value!r}")
    result = 0
    for i in range(12):
        c = value[i] if i < len(value) else "."
        try:
            symbol = CHARMAP.index(c)
        except ValueError:
            fail(f"invalid Antelope name character in {value!r}")
        result = (result << 5) | symbol
    if len(value) == 13:
        c = value[12]
        try:
            symbol = CHARMAP.index(c)
        except ValueError:
            fail(f"invalid Antelope name character in {value!r}")
        if symbol > 15:
            fail(f"thirteenth name character is out of range in {value!r}")
    else:
        symbol = 0
    return (result << 4) | symbol


def pack_name(value):
    return struct.pack("<Q", name(value))


def pack_string(value):
    raw = value.encode()
    return varuint(len(raw)) + raw


def pack_symbol():
    value = CORE_PRECISION
    for i, ch in enumerate(CORE_CODE):
        value |= ord(ch) << (8 * (i + 1))
    return struct.pack("<Q", value)


def pack_asset(units):
    return struct.pack("<q", units) + pack_symbol()


def pack_public_key(pub_hex):
    key = bytes.fromhex(pub_hex)
    if len(key) != 33 or key[0] not in (2, 3):
        fail("make_probe_tx returned a malformed public key")
    return varuint(0) + key


def send_issue(issue, what):
    params = issue["params"]
    sent = post("/v1/chain/send_transaction", {
        "signatures": params["signatures"], "compression": "none",
        "packed_context_free_data": params["packed_context_free_data"],
        "packed_trx": params["packed_trx"],
    })
    txid = sent.get("transaction_id")
    if not txid:
        fail(f"Leap rejected {what}: {sent}")
    return txid, sent


def wait_past(block, what):
    for _ in range(120):
        if head()[1] > block:
            return
        time.sleep(0.25)
    fail(f"Leap did not include {what} before the head stopped")


def raw_action(code, action, actor, data, signer):
    chain, block, block_id = head()
    ref = int.from_bytes(bytes.fromhex(block_id)[8:12], "little")
    expiration = int(time.time()) + 1800
    body = subprocess.check_output(
        [probe, "raw", chain, signer, str(block & 0xffff), str(ref), str(expiration),
         code, action, actor, data.hex()],
        text=True,
    )
    txid, _sent = send_issue(json.loads(body), f"{code}::{action}")
    wait_past(block, f"{code}::{action}")
    return txid


def push_probe(mode, args, signer=None, file_args=None):
    chain, block, block_id = head()
    ref = int.from_bytes(bytes.fromhex(block_id)[8:12], "little")
    expiration = int(time.time()) + 1800
    body = subprocess.check_output(
        [probe, mode, chain, signer or eosio_key, str(block & 0xffff), str(ref),
         str(expiration), *args],
        text=True,
    )
    txid, _sent = send_issue(json.loads(body), mode)
    wait_past(block, mode)
    return txid, body


def account_exists(account):
    return post("/v1/chain/get_account", {"account_name": account},
                allow_missing_account=True).get("account_name") == account


def table_rows(code, scope, table, limit=100):
    body = post("/v1/chain/get_table_rows", {
        "json": True, "code": code, "scope": scope, "table": table,
        "limit": limit,
    })
    rows = body.get("rows")
    if not isinstance(rows, list):
        fail(f"get_table_rows {code}/{table} returned no rows list")
    return rows


def make_key():
    wif, pub = subprocess.check_output([probe, "newkey"], text=True).split()
    return wif, pub


def fixture_name(prefix, number):
    # EOS names have no zero digit. Use alphabetic suffixes so every account
    # remains valid through producer/voter 30.
    suffix = ""
    while number:
        number, remainder = divmod(number - 1, 26)
        suffix = chr(ord("a") + remainder) + suffix
    return prefix + suffix


def ensure_account(account, pub):
    if account_exists(account):
        return
    push_probe("newaccount", [account, pub])


def install(account, abi_path, wasm_path, signer=None):
    push_probe("setabi", [account, str(abi_path)], signer=signer)
    push_probe("setcode", [account, str(wasm_path)], signer=signer)


def install_with_retries(account, abi_path, wasm_path, attempts=5, signer=None):
    # Deploying eosio.system under amd64 emulation can exceed the source
    # chain's 150 ms max_transaction_cpu_usage when a hosted runner is busy.
    # The failure commits nothing and changes with load, so retry the deploy.
    for attempt in range(1, attempts + 1):
        try:
            install(account, abi_path, wasm_path, signer=signer)
            return
        except SystemExit:
            if attempt == attempts:
                raise
            print(
                f"xpr-fixture: retrying {account} install after transient failure "
                f"({attempt}/{attempts})",
                file=sys.stderr,
            )
            time.sleep(2 * attempt)


def feature_digests():
    supported = post("/v1/producer/get_supported_protocol_features", {})
    digests = {}
    for entry in supported if isinstance(supported, list) else []:
        for spec in entry.get("specification", []):
            digests[spec.get("value")] = entry.get("feature_digest")
    return digests


def activated_digests():
    activated = post("/v1/chain/get_activated_protocol_features", {"limit": 100})
    return {row.get("feature_digest") for row in activated.get("activated_protocol_features", [])}


keys_path = work / "accounts.tsv"
keys = []
producer_rows = []
voter_rows = []

# Create every account before the real system contract replaces native
# newaccount (the system contract's newaccount bills RAM). These names are
# intentionally stable and local. The eosio.* system accounts are the ones
# the real eosio.system boot expects (ram market, name bids, producer pay).
eosio_pub = subprocess.check_output([probe, "pubkey", eosio_key], text=True).strip()
for account in ("eosio.token", "eosio.msig", "eosio.proton", "eosio.ram", "eosio.ramfee",
                "eosio.names", "eosio.bpay", "eosio.vpay", "eosio.saving",
                "eosio.stake", "eosio.rex", "xprfixtest"):
    if not account_exists(account):
        # Deployed with eosio's fixture key, so later setcode/setabi actions
        # can authorize account@active without persisting another key.
        push_probe("newaccount", [account, eosio_pub])

for i in range(1, 22):
    account = fixture_name("bp", i)
    wif, pub = make_key()
    ensure_account(account, pub)
    keys.append(("producer", account, wif, pub))
    producer_rows.append((account, wif, pub))

for i in range(1, 31):
    account = fixture_name("vtr", i)
    wif, pub = make_key()
    ensure_account(account, pub)
    keys.append(("voter", account, wif, pub))
    voter_rows.append((account, wif, pub))

keys.append(("roster", "eosio", eosio_key, eosio_pub))
with keys_path.open("w") as f:
    for row in keys:
        f.write("\t".join(row) + "\n")
os.chmod(keys_path, 0o600)

# The fixture imports preactivate_feature, which Leap only resolves once
# PREACTIVATE_FEATURE itself is active; schedule it before any setcode.
_supported = post("/v1/producer/get_supported_protocol_features", {})
_preactivate = None
for _entry in _supported if isinstance(_supported, list) else []:
    for _spec in _entry.get("specification", []):
        if _spec.get("value") == "PREACTIVATE_FEATURE":
            _preactivate = _entry.get("feature_digest")
if not _preactivate:
    fail("Leap does not support PREACTIVATE_FEATURE")
_activated = post("/v1/chain/get_activated_protocol_features", {"limit": 100})
_active = {row.get("feature_digest") for row in _activated.get("activated_protocol_features", [])}
if _preactivate not in _active:
    post("/v1/producer/schedule_protocol_feature_activations",
         {"protocol_features_to_activate": [_preactivate]})
    for _ in range(120):
        _activated = post("/v1/chain/get_activated_protocol_features", {"limit": 100})
        _active = {row.get("feature_digest") for row in _activated.get("activated_protocol_features", [])}
        if _preactivate in _active:
            break
        time.sleep(0.5)
    else:
        fail("PREACTIVATE_FEATURE never activated")

# Install xprfix on eosio TEMPORARILY and on xprfixtest permanently. On eosio
# it serves one purpose: its privileged activate action turns on the
# protocol features the real system contract needs (the same set a Leap
# bios boot activates). The deferred-disabling features stay OFF so the
# pending deferred transaction below can exist; their state is recorded.
install("eosio", source / "xprfix.abi", wasm)
install("xprfixtest", source / "xprfix.abi", wasm)

DEFERRED_OFF = ("DISABLE_DEFERRED_TRXS_STAGE_1", "DISABLE_DEFERRED_TRXS_STAGE_2")
digests = feature_digests()
# Features depend on each other (preactivate_feature refuses until every
# dependency is active), so activate in passes: a refused feature is
# deferred to the next pass, and a pass with no progress is fatal.
pending = {feature for feature in digests
           if feature not in DEFERRED_OFF
           and digests[feature] not in activated_digests()}
while pending:
    progressed = False
    for feature in sorted(pending):
        try:
            raw_action("eosio", "activate", "eosio",
                       bytes.fromhex(digests[feature]), eosio_key)
        except SystemExit:
            continue
        for _ in range(60):
            if digests[feature] in activated_digests():
                break
            time.sleep(0.5)
        else:
            fail(f"feature {feature} never activated")
        pending.discard(feature)
        progressed = True
    if not progressed:
        fail(f"protocol features stuck (unmet dependencies): {sorted(pending)}")
deferred_feature_active = {
    feature: digests.get(feature) in activated_digests() for feature in DEFERRED_OFF
}
if any(deferred_feature_active.values()):
    fail(f"a deferred-disabling feature is active: {deferred_feature_active}")
activated_features = sorted(
    feature for feature in digests if digests[feature] in activated_digests())

# Deploy the REAL contracts. Token and msig first, then the real system
# contract replaces xprfix on eosio (setcode/setabi stay native actions, but
# every later call in this script goes through the real ABIs).
install_with_retries("eosio.token", system / "eosio.token.abi", system / "eosio.token.wasm")
install_with_retries("eosio.msig", system / "eosio.msig.abi", system / "eosio.msig.wasm")
install_with_retries("eosio", system / "eosio.system.abi", system / "eosio.system.wasm")
# eosio.proton goes last: while xprfix still sits on eosio its dispatcher
# asserts action data <= 60 KiB, and the 83 KiB proton setcode exceeds it.
install_with_retries("eosio.proton", system / "eosio.proton.abi", system / "eosio.proton.wasm")
# eosio.msig must be privileged to execute approved proposals after the cut.
raw_action("eosio", "setpriv", "eosio",
           pack_name("eosio.msig") + b"\x01", eosio_key)

# Token create first (the pinned system's init reads the core token's
# stats row and aborts with "unable to find key" without it), then
# eosio.system::init(version=0, core=4,XPR), then issue. create is
# authorized by the token contract account.
raw_action("eosio.token", "create", "eosio.token",
           pack_name("eosio") + pack_asset(10_000_000_000 * UNIT), eosio_key)
# Issue before init as well: init asserts "system token supply must be
# greater than 0".
raw_action("eosio.token", "issue", "eosio",
           pack_name("eosio") + pack_asset(2_000_000_000 * UNIT)
           + pack_string("fixture issue"), eosio_key)
raw_action("eosio", "init", "eosio", varuint(0) + pack_symbol(), eosio_key)

# The pinned system contract gates regproducer, voteproducer, delegatebw
# and buyram on eosio.proton's permissions table (checkPermission reads it;
# only the eosio account is excepted). Grant every fixture account all
# eleven permissions through the real setperm2 ABI, authorized by the
# eosio.proton account itself (created above with the fixture key).
for account, _wif, _pub in producer_rows + voter_rows:
    raw_action("eosio.proton", "setperm2", "eosio.proton",
               pack_name(account) + varuint(11) + bytes([1] * 11), eosio_key)
raw_action("eosio.proton", "setperm2", "eosio.proton",
           pack_name("xprfixtest") + varuint(11) + bytes([1] * 11), eosio_key)


def transfer(sender, recipient, units, signer, memo="fixture"):
    data = (pack_name(sender) + pack_name(recipient) + pack_asset(units)
            + pack_string(memo))
    return raw_action("eosio.token", "transfer", sender, data, signer)


def delegate(funder, receiver, net_units, cpu_units, signer):
    data = (pack_name(funder) + pack_name(receiver) + pack_asset(net_units)
            + pack_asset(cpu_units) + b"\x00")
    return raw_action("eosio", "delegatebw", funder, data, signer)


# RAM for every account that will own contract rows (producers, voters),
# bought through the real buyrambytes action, paid by eosio.
for account, _wif, _pub in producer_rows + voter_rows:
    raw_action("eosio", "buyrambytes", "eosio",
               pack_name("eosio") + pack_name(account) + struct.pack("<I", 16384),
               eosio_key)
# xprfixtest carries its code/abi rows plus the deferred transaction row it
# pays for; 8192 bytes measured insufficient (needs >27 KB after init).
raw_action("eosio", "buyrambytes", "eosio",
           pack_name("eosio") + pack_name("xprfixtest") + struct.pack("<I", 262144),
           eosio_key)
# A14 stores 60 KB and 200 KB proposals under bpa after the cut. The default
# producer-row allocation is too small for eosio.msig's stored proposal row.
bpa_account = producer_rows[0][0]
raw_action("eosio", "buyrambytes", "eosio",
           pack_name("eosio") + pack_name(bpa_account) + struct.pack("<I", 524288),
           eosio_key)

# Register the roster producer (the live localnet producer, eosio; its exact
# key must stay available to run-handover's schedule cross-check) plus the
# 21 fixture producers, through the real regproducer ABI, each signed by its
# own per-run key. Registration happens FIRST among the real-system writes
# after RAM so the schedule is old by the time populate returns; the tail of
# this script additionally waits for the head to pass the registration
# height by more than 120 blocks (= slots at one slot per block).
def regproducer(account, pub, signer):
    data = (pack_name(account) + pack_public_key(pub)
            + pack_string(f"fixture-{account}") + struct.pack("<H", 0))
    return raw_action("eosio", "regproducer", account, data, signer)


regproducer("eosio", eosio_pub, eosio_key)
for account, wif, pub in producer_rows:
    regproducer(account, pub, wif)
_reg_chain, reg_head, _reg_id = head()
(work / "producers-planted").write_text(str(len(producer_rows) + 1) + "\n")
os.chmod(work / "producers-planted", 0o600)

# Fund and stake the 21 producers and 30 voters with real transfers and
# delegatebw, then real voteproducer votes, so producers.total_votes is
# maintained by the real system contract (context_index_double rows).
sorted_producers = sorted(account for account, _w, _p in producer_rows)
for i, (account, wif, _pub) in enumerate(producer_rows, start=1):
    transfer("eosio", account, 10_000 * UNIT, eosio_key)
    delegate(account, account, 100 * UNIT, 100 * UNIT, wif)
for i, (account, wif, _pub) in enumerate(voter_rows, start=1):
    transfer("eosio", account, 1_000 * UNIT, eosio_key)
    delegate(account, account, 10 * UNIT, 10 * UNIT, wif)
    if assembly:
        # Vote for eosio alone. A multi-member source schedule cannot work
        # here: only the eosio node runs, so the other member never confirms
        # and LIB stops advancing — create_snapshot needs LIB, so the cutover
        # died there with a 2-member committee. Keeping the active set at
        # [eosio] keeps production and LIB exactly as before; what the
        # voteprodsys buys is the activation total the successor needs to
        # re-evaluate the schedule after the cut.
        chosen = ["eosio"]
    else:
        chosen = sorted({sorted_producers[0], sorted_producers[(i - 1) % len(sorted_producers)]})
    data = (pack_name(account) + struct.pack("<Q", 0) + varuint(len(chosen))
            + b"".join(pack_name(p) for p in chosen))
    raw_action("eosio", "voteproducer", account, data, wif)

# One payer with cpu_weight 200000 (#106): a 20.0000 core CPU stake through
# delegatebw is 200000 smallest units of userres cpu_weight (the real stake
# path; the ABI also carries setalimits/setacctcpu with an int64 cpu_weight
# for the privileged form).
bpa_wif = producer_rows[0][1]
# A14's 200 KB eosio.msig::propose needs ~200,216 bytes of NET and a CPU-only
# stake left bpa with 113,645 ("available NET 113645 is below its 200216
# bytes"). The NET limit is the account's share of the virtual net limit, so a
# small weight is enough: 50,000 XPR against a ~200M total buys several times
# 200 KB, and the 200 KB propose is admitted and billed Paul's frozen
# 13,075,070 points. A 350M stake cleared it too but billed ~180-194 ms on the
# Leap source under load and tripped its 150,000 us per-transaction cap
# (cutover-chaos and cutover-faults died in pre-halt), so keep it small in the
# same transfer/delegatebw pair as before; the 20 XPR CPU stake (#106's
# cpu_weight 200000) is untouched.
transfer("eosio", "bpa", 50_000_020 * UNIT, eosio_key)
delegate("bpa", "bpa", 50_000_000 * UNIT, 20 * UNIT, bpa_wif)
# The pinned Proton system contract rejects a voteproducer action listing 20
# producers (the standard EOSIO fixture's larger vote allowance does not
# apply). Keep the concentrated 400M-XPR ballot to one producer; the ordinary
# voter ballots above still give all 21 fixture producers nonzero weight.
bpb_wif = producer_rows[1][1]
transfer("eosio", "bpb", 400_000_000 * UNIT, eosio_key)
delegate("bpb", "bpb", 200_000_000 * UNIT, 200_000_000 * UNIT, bpb_wif)
if assembly:
    # voteproducer never adds to total_activated_stake on the pinned Proton
    # contract: only a voter's first voteprodsys does, and the assembly
    # threshold is a fixed 150,000,000 XPR of NET+CPU stake (bpb's 400M stake
    # clears it). Name eosio alone: the schedule stays a single member, so the
    # one running Leap producer keeps producing every slot and LIB keeps
    # advancing (a 2-member schedule stalls LIB and create_snapshot fails; 21
    # members also rotated 21x slower and timed out updateauth).
    members = ["eosio"]
    member_data = (pack_name("bpb") + struct.pack("<Q", 0) + varuint(len(members))
                   + b"".join(pack_name(p) for p in members))
    before = post("/v1/chain/get_producer_schedule", {})
    initial_version = (before.get("active") or {}).get("version", 0)
    raw_action("eosio", "voteprodsys", "bpb", member_data, bpb_wif)
    print("xpr-fixture: assembly vote cast; waiting for the chain to activate")
    # The vote activates the chain (total_activated_stake >= 150M XPR) without
    # changing the active committee, so poll the global row rather than the
    # schedule version. The contract re-evaluates in onblock at most once a
    # minute after activation, which is what the successor inherits.
    def activated_stake():
        rows = post("/v1/chain/get_table_rows", {
            "json": True, "code": "eosio", "scope": "eosio", "table": "global",
            "limit": 1}) .get("rows") or []
        if not rows:
            return 0
        value = rows[0].get("total_activated_stake", 0)
        if isinstance(value, str):
            try:
                value = int(float(value.split()[0]) * UNIT)
            except (ValueError, IndexError):
                return 0
        return int(value or 0)

    deadline = time.time() + 180
    while time.time() < deadline:
        if activated_stake() >= 150_000_000 * UNIT:
            break
        time.sleep(5)
    else:
        fail("assembly vote did not activate the chain (total_activated_stake "
             f"{activated_stake()} below 150,000,000 XPR) within 180 s")
    elected = post("/v1/chain/get_producer_schedule", {}).get("active") or {}
    if not elected.get("producers"):
        fail("source producer schedule is empty after the assembly vote")
    producers = elected.get("producers") or []
    names = [p.get("producer_name") for p in producers]
    if "eosio" not in names:
        fail(f"assembly elected a committee without eosio: {names}")
    # Leap 4+ carries the block-signing key inside the producer authority
    # (authority: [tag, {threshold, keys: [{key, weight}]}]), not a flat
    # block_signing_key field. Only a single-key threshold-1 authority maps
    # to one signing key; anything else the harness must not guess at.
    def schedule_key(entry):
        authority = entry.get("authority")
        if not (isinstance(authority, list) and len(authority) == 2):
            return None
        payload = authority[1]
        if not isinstance(payload, dict) or payload.get("threshold") != 1:
            return None
        keys = payload.get("keys")
        if not (isinstance(keys, list) and len(keys) == 1 and isinstance(keys[0], dict)):
            return None
        key = keys[0].get("key")
        return key if isinstance(key, str) and key else None
    schedule_keys = {}
    for entry in producers:
        # Do not bind `name` here: it is the Antelope name packer every later
        # fixture step calls.
        member = entry.get("producer_name")
        member_key = schedule_key(entry)
        if not member or not member_key:
            fail(f"assembly could not read the block-signing key of {member!r}")
        schedule_keys[member] = member_key
    (work / "assembly.json").write_text(json.dumps({
        "version": elected.get("version"),
        "producers": names,
        "keys": schedule_keys,
    }, indent=2) + "\n")
    os.chmod(work / "assembly.json", 0o600)
    print(f"xpr-fixture: assembly elected version {elected.get('version')} "
          f"with {len(names)} producers")
else:
    bpb_votes = sorted_producers[:1]
    if len(bpb_votes) != 1:
        fail("fixture needs at least one producer for the concentrated vote")
    bpb_vote_data = (pack_name("bpb") + struct.pack("<Q", 0) + varuint(len(bpb_votes))
                     + b"".join(pack_name(p) for p in bpb_votes))
    raw_action("eosio", "voteproducer", "bpb", bpb_vote_data, bpb_wif)


def p256_keypair(stem):
    # Per-run software P-256 key (R1/WebAuthn permission shapes, A11). The
    # private key stays in the private fixture dir for post-cut signers.
    pem = work / f"{stem}.pem"
    subprocess.check_call(
        ["openssl", "genpkey", "-algorithm", "EC",
         "-pkeyopt", "ec_paramgen_curve:P-256",
         "-pkeyopt", "ec_param_enc:named_curve", "-out", str(pem)],
        stderr=subprocess.DEVNULL)
    os.chmod(pem, 0o600)
    der = subprocess.check_output(
        ["openssl", "ec", "-in", str(pem), "-pubout", "-conv_form", "compressed",
         "-outform", "DER"], stderr=subprocess.DEVNULL)
    point = der[-33:]
    if len(point) != 33 or point[0] not in (2, 3):
        fail(f"openssl returned a malformed P-256 public point for {stem}")
    return point


def add_permission(account, wif, permission, packed_key):
    authority = struct.pack("<I", 1) + varuint(1) + packed_key \
        + struct.pack("<H", 1) + varuint(0) + varuint(0)
    data = struct.pack("<QQQ", name(account), name(permission), name("active")) + authority
    raw_action("eosio", "updateauth", account, data, wif)


def link_transfer_permission(account, wif, permission):
    # A custom permission is irrelevant to eosio.token::transfer until it is
    # linked to that action. The post-live signer exercises these permissions
    # directly, so make the live fixture's authorization shape explicit.
    data = struct.pack("<QQQQ", name(account), name("eosio.token"),
                       name("transfer"), name(permission))
    raw_action("eosio", "linkauth", account, data, wif)


r1_account, r1_wif, _ = voter_rows[0]
r1_recipient = voter_rows[2][0]
r1_point = p256_keypair("r1-key")
add_permission(r1_account, r1_wif, "r1key", varuint(1) + r1_point)
link_transfer_permission(r1_account, r1_wif, "r1key")
wa_account, wa_wif, _ = voter_rows[1]
wa_recipient = voter_rows[3][0]
wa_point = p256_keypair("wa-key")
wa_rpid = b"fixture.invalid"
add_permission(wa_account, wa_wif, "wakey",
               varuint(2) + wa_point + bytes([1]) + varuint(len(wa_rpid)) + wa_rpid)
link_transfer_permission(wa_account, wa_wif, "wakey")

# Non-default chain parameters through the real eosio::setparams ABI
# (blockchain_parameters, 68 packed bytes). The wider CPU ceiling keeps the
# first user-account creation in the cutover rehearsal below the real system
# contract's measured CPU bill on hosted runners; this fixture tests state
# migration, not the source chain's per-transaction CPU cap. The deferred
# transaction window (900 s) and max_transaction_delay (2592000 s) differ
# from Leap defaults (600 / 3888000) and remain covered by the same state row.
config = struct.pack(
    "<Q14I2H", 1_048_576, 1000, 524_288, 12, 500, 20, 100,
    2_000_000, 1000, 1_000_000, 100, 3600, 900, 2_592_000, 4096, 4, 6,
)
assert len(config) == 68
raw_action("eosio", "setparams", "eosio", config, eosio_key)

# Float64 and long-double secondary index rows. The real producers table
# already carries float64 total_votes; the long-double shape has no real
# contract, so one xprfix row on xprfixtest covers both index tables.
# IEEE binary128 1.0, little-endian, keeps the fixture finite.
ld_one = bytes.fromhex("0000000000000000000000000000ff3f")
raw_action("xprfixtest", "idxstore", "eosio",
           struct.pack("<Qd", 1, 1.25) + ld_one, eosio_key)

# One signed pre-cut transfer through the real token ABI. The signed issueTx
# body is kept private for the post-cut duplicate-replay gate (A05).
chain, block, block_id = head()
ref = int.from_bytes(bytes.fromhex(block_id)[8:12], "little")
expiration = int(time.time()) + 1800
transfer_data = (pack_name("eosio") + pack_name("vtra") + pack_asset(1 * UNIT)
                 + pack_string("precut"))
body = subprocess.check_output(
    [probe, "raw", chain, eosio_key, str(block & 0xffff), str(ref), str(expiration),
     "eosio.token", "transfer", "eosio", transfer_data.hex()], text=True,
)
issue = json.loads(body)
transfer_id, _sent = send_issue(issue, "pre-cut transfer")
wait_past(block, "pre-cut transfer")
(work / "precut-transfer.json").write_text(json.dumps(issue, sort_keys=True) + "\n")
(work / "precut-transfer.id").write_text(transfer_id + "\n")
# The post-cut replay must carry a signature valid for the successor signing
# id, which can differ from Leap's source id. Keep only the public transaction
# header and action bytes so the post-live hook can re-sign this exact packed
# transaction without persisting another private key or changing its tx id.
(work / "precut-transfer-signing.json").write_text(json.dumps({
    "ref_block_num": block & 0xffff,
    "ref_block_prefix": ref,
    "expiration": expiration,
    "data": transfer_data.hex(),
}, sort_keys=True) + "\n")
os.chmod(work / "precut-transfer.json", 0o600)
os.chmod(work / "precut-transfer.id", 0o600)
os.chmod(work / "precut-transfer-signing.json", 0o600)

# Leap SHiP v0 omits deferred-row timing fields. Keep the pending source-chain
# row only in sidecar-enabled runs, where the complete Chainbase sidecar carries
# those fields across import. SHiP-only rehearsals create a post-cut deferred
# row in 27-xpr-delta-writes.sh instead.
# Deferred execution requires the sender's eosio.code virtual permission,
# including for the post-cut SHiP delta created in SHiP-only rehearsals.
_code_auth = (struct.pack("<I", 1) + varuint(1) + pack_public_key(eosio_pub)
              + struct.pack("<H", 1) + varuint(1)
              + struct.pack("<QQH", name("xprfixtest"), name("eosio.code"), 1)
              + varuint(0))
raw_action("eosio", "updateauth", "xprfixtest",
           struct.pack("<QQQ", name("xprfixtest"), name("active"), name("owner"))
           + _code_auth, eosio_key)

if sidecar_enabled:

    # Pending delayed transaction (delay_sec=600) via xprfixtest's
    # send_deferred wrapper; its action increments the mark counter.
    chain, block, block_id = head()
    ref = int.from_bytes(bytes.fromhex(block_id)[8:12], "little")
    inner = bytearray(struct.pack("<IHI", int(time.time()) + 3600, block & 0xffff, ref))
    inner += b"\x00\x00" + varuint(600)  # net words, CPU ms, delay seconds
    inner += b"\x00" + varuint(1)      # context-free actions, actions
    inner += struct.pack("<QQ", name("xprfixtest"), name("mark"))
    inner += varuint(1) + struct.pack("<QQ", name("xprfixtest"), name("active"))
    inner += varuint(0)  # action data (empty)
    inner += varuint(0)  # transaction_extensions (empty)
    deferred = struct.pack("<Q", 0x5850520000000001) + varuint(len(inner)) + bytes(inner)
    raw_action("xprfixtest", "defer", "eosio", deferred, eosio_key)

# A multisig proposed and approved BEFORE the cut, through the real
# eosio.msig ABI: eosio proposes a token transfer and approves it with its
# own active permission; the post-cut leg executes it. The inner
# transaction's expiration must still be valid at post-cut execution.
chain, block, block_id = head()
ref = int.from_bytes(bytes.fromhex(block_id)[8:12], "little")
msig_expiration = int(time.time()) + 86400
msig_inner = bytearray(struct.pack("<IHI", msig_expiration, block & 0xffff, ref))
msig_inner += b"\x00\x00" + varuint(0)  # net words, CPU ms, delay seconds
msig_inner += b"\x00" + varuint(1)      # context-free actions, actions
msig_inner += struct.pack("<QQ", name("eosio.token"), name("transfer"))
msig_inner += varuint(1) + struct.pack("<QQ", name("eosio"), name("active"))
msig_payload = (pack_name("eosio") + pack_name("vtra") + pack_asset(2 * UNIT)
                + pack_string("precut msig"))
msig_inner += varuint(len(msig_payload)) + msig_payload
msig_inner += varuint(0)  # transaction_extensions (empty)
proposal_name = "precutprop"
propose_data = (pack_name("eosio") + pack_name(proposal_name) + varuint(1)
                + struct.pack("<QQ", name("eosio"), name("active"))
                + bytes(msig_inner))
raw_action("eosio.msig", "propose", "eosio", propose_data, eosio_key)
# proposal_hash is a binary_extension in the msig ABI: absent means the
# packed data simply ends (an explicit zero byte reads as a truncated hash).
approve_data = (pack_name("eosio") + pack_name(proposal_name)
                + struct.pack("<QQ", name("eosio"), name("active")))
raw_action("eosio.msig", "approve", "eosio", approve_data, eosio_key)
proposal_rows = table_rows("eosio.msig", "eosio", "proposal")
if not any(row.get("proposal_name") == proposal_name for row in proposal_rows):
    fail("eosio.msig proposal row is missing after propose")
(work / "msig-precut.json").write_text(json.dumps({
    "proposer": "eosio",
    "proposal_name": proposal_name,
    "executer": "eosio",
    "signer_role": "roster",
}, indent=2) + "\n")
os.chmod(work / "msig-precut.json", 0o600)

# Verify the real tables carry the planted shape before returning.
producers = table_rows("eosio", "eosio", "producers")
if len(producers) < 22:
    fail(f"producers table has {len(producers)} rows; expected at least 22")
# Leap renders float64 table fields as JSON strings; parse before comparing.
if not any(float(row.get("total_votes") or 0) > 0 for row in producers):
    fail("no producers row carries a positive total_votes float64")
voters = table_rows("eosio", "eosio", "voters")
if len(voters) < 30:
    fail(f"voters table has {len(voters)} rows; expected at least 30")

# Schedule aging: one Leap block is one 0.5 s slot, so waiting until the
# head passes the registration height by more than 120 blocks ages
# last_producer_schedule_update by more than 120 slots at the cut. The
# fixture writes above already consumed most of that; wait out the rest.
for _ in range(600):
    if head()[1] > reg_head + 120:
        break
    time.sleep(0.5)
else:
    fail("head never aged 120 blocks past producer registration")
final_head = head()[1]

# B01 (PKG-4 40-clients) needs the source (Leap) chain id after the cut, when
# no Leap validator answers any more. Record it while head() still can.
source_chain_id = head()[0]
(work / "source-chain-id.txt").write_text(source_chain_id + "\n")
os.chmod(work / "source-chain-id.txt", 0o600)
# PKG-2 real-contract detection cross-check: nodeos get_code code_hash equals
# plain sha256(wasm) (proven live), recorded here at deploy time.
(work / "code-hashes.json").write_text(json.dumps({
    account: hashlib.sha256((system / wasm_name).read_bytes()).hexdigest()
    for account, wasm_name in (
        ("eosio", "eosio.system.wasm"), ("eosio.token", "eosio.token.wasm"),
        ("eosio.msig", "eosio.msig.wasm"), ("eosio.proton", "eosio.proton.wasm"))
}, indent=2) + "\n")
os.chmod(work / "code-hashes.json", 0o600)

(work / "fixture.json").write_text(json.dumps({
    "fixture": "real-xpr-system-contracts",
    "source_chain_id": source_chain_id,
    "source_sha256": (work / "source-sha256.txt").read_text().splitlines(),
    "core_symbol": f"{CORE_PRECISION},{CORE_CODE}",
    "producer_count": 22,
    "voter_count": len(voter_rows),
    "producers_table_rows": len(producers),
    "voters_table_rows": len(voters),
    "float64_rows": len(producers),
    "long_double_rows": 1,
    "cpu_weight_payer": "bpa",
    "cpu_weight_units": 200000,
    "large_stake_account": "bpb",
    "large_stake_xpr": 400_000_000,
    "activated_features": activated_features,
    "deferred_feature_active": deferred_feature_active,
    "registration_head": reg_head,
    "final_head": final_head,
    "schedule_age_blocks": final_head - reg_head,
    "precut_transfer_id": transfer_id,
    "msig_precut": {"proposer": "eosio", "proposal_name": proposal_name,
                    "executer": "eosio", "signer_role": "roster"},
    "r1_account": r1_account,
    "r1_recipient": r1_recipient,
    "r1_permission": "r1key",
    "r1_public_point": r1_point.hex(),
    "r1_private_key_file": "r1-key.pem",
    "wa_account": wa_account,
    "wa_recipient": wa_recipient,
    "wa_permission": "wakey",
    "wa_public_point": wa_point.hex(),
    "wa_rpid": wa_rpid.decode(),
    "wa_private_key_file": "wa-key.pem",
    "deferred_transaction": ({
        "sender_id": "5850520000000001",
        "delay_sec": 600,
    } if sidecar_enabled else None),
}, indent=2) + "\n")
deferred_summary = "one delayed transaction, " if sidecar_enabled else "no source deferred row (SHiP-only mode), "
print("xpr-fixture: seeded real system/token/msig, 22 producer rows, 30 voter "
      "rows with real stake and votes, float/long-double indexes, non-default "
      f"setparams, R1/WebAuthn permissions, {deferred_summary}and one pre-cut multisig")
PY
