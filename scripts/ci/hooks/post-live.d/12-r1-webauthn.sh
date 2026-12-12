#!/usr/bin/env bash
# R1/WebAuthn permissions after LIVE (A11): sign with the fixture's planted
# per-run P-256 keys, plus four negatives. make_probe_tx signs K1 only, so
# transactions are packed and signed here with scripts/ci/lib/p256_signer.py
# (stdlib Python; the private scalars stay in memory and are never printed).
set -euo pipefail

[[ "${HANDOVER_FIXTURE:-}" == xpr ]] || exit 0

repo="${REPO_ROOT:?run-handover must pass REPO_ROOT}"
url="${PULSEVM_V1_URL:?post-live hook is missing PULSEVM_V1_URL}"
chain="${PULSEVM_CHAIN_ID:?post-live hook is missing PULSEVM_CHAIN_ID}"
fixture="${XPR_FIXTURE_DIR:?post-live hook is missing XPR_FIXTURE_DIR}"
evidence="${HOOK_EVIDENCE_PREFIX:?post-live hook is missing HOOK_EVIDENCE_PREFIX}"
judge="$repo/scripts/ci/lib/r1_judge.py"

[[ -s "$fixture/fixture.json" ]] || { echo "r1-webauthn: fixture record missing" >&2; exit 1; }

results="$evidence.results.json"
python3 -I - "$url" "$chain" "$fixture" "$results" "$repo" <<'PYEOF'
import hashlib
import json
import pathlib
import secrets
import struct
import sys
import time
import urllib.error
import urllib.request

url, chain_id, fixture_dir, out_path, repo = sys.argv[1:6]
base = url.rstrip("/")
fixture = pathlib.Path(fixture_dir)
spec = json.loads((fixture / "fixture.json").read_text())
sys.path.insert(0, str(pathlib.Path(repo) / "scripts/ci/lib"))
import p256_signer as signer

r1_scalar = signer.scalar_from_pem((fixture / spec["r1_private_key_file"]).read_text())
wa_scalar = signer.scalar_from_pem((fixture / spec["wa_private_key_file"]).read_text())
if signer.public_point(r1_scalar).hex() != spec["r1_public_point"]:
    raise SystemExit("r1-webauthn: R1 private key does not match the planted point")
if signer.public_point(wa_scalar).hex() != spec["wa_public_point"]:
    raise SystemExit("r1-webauthn: WebAuthn private key does not match the planted point")

CHARMAP = ".12345abcdefghijklmnopqrstuvwxyz"


def fail(message):
    print(f"r1-webauthn: {message}", file=sys.stderr)
    raise SystemExit(1)


def name(value):
    result = 0
    for i in range(12):
        result = (result << 5) | CHARMAP.index(value[i] if i < len(value) else ".")
    return (result << 4) | (CHARMAP.index(value[12]) if len(value) == 13 else 0)


def varuint(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def post(path, body):
    request = urllib.request.Request(base + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            return error.code, json.loads(error.read())
        except (json.JSONDecodeError, UnicodeDecodeError):
            return error.code, {}
    except (urllib.error.URLError, TimeoutError):
        return 0, {}


def transfer_packed(sender, recipient, permission, memo):
    status, info = post("/v1/chain/get_info", {})
    if status != 200:
        fail(f"get_info returned HTTP {status}")
    head = int(info["head_block_num"])
    prefix = int.from_bytes(bytes.fromhex(info["head_block_id"])[8:12], "little")
    precision_text, code = spec["core_symbol"].split(",")
    symbol = int(precision_text)
    for i, ch in enumerate(code):
        symbol |= ord(ch) << (8 * (i + 1))
    memo_bytes = memo.encode()
    # Keep the acceptance probe an ordinary token transfer to a distinct
    # fixture account. Sending to eosio invokes the system contract's
    # stake-transfer notification, which rejects an arbitrary test memo with
    # "Wrong memo" before it can prove R1/WA auth; a self-transfer is rejected
    # by eosio.token before authorization is exercised.
    if sender == recipient:
        fail(f"refusing self-transfer probe for {sender}")
    data = (struct.pack("<QQqQ", name(sender), name(recipient), 1, symbol)
            + varuint(len(memo_bytes)) + memo_bytes)
    action = (struct.pack("<QQ", name("eosio.token"), name("transfer"))
              + varuint(1) + struct.pack("<QQ", name(sender), name(permission))
              + varuint(len(data)) + data)
    packed = bytearray(struct.pack("<IHI", int(time.time()) + 1800, head & 0xFFFF, prefix))
    packed += b"\x00\x00" + varuint(0) + b"\x00" + varuint(1) + action + varuint(0)
    return bytes(packed)


def submit(packed, signature):
    txid = hashlib.sha256(packed).hexdigest()
    status, body = post("/v1/chain/push_transaction", {
        "signatures": [signature],
        "packed_context_free_data": "",
        "packed_trx": packed.hex(),
    })
    return {"http_status": status, "body": body, "txid": txid,
            "expiration_ms": int(time.time() + 1800) * 1000}


def wait_included(entry, label):
    if entry["http_status"] != 200 or entry["body"].get("transaction_id") != entry["txid"]:
        fail(f"{label}: admission did not return its transaction id")
    deadline = time.monotonic() + 60
    last_status = "unknown"
    while time.monotonic() < deadline:
        status, body = post("/v1/chain/get_transaction_status", {"id": entry["txid"]})
        state = body.get("status") if status == 200 else None
        last_status = state or f"HTTP {status}"
        if state == "included":
            entry["transaction_status"] = state
            return
        if state == "execution_failed" and body.get("error") == \
                "a peer reported that transaction execution failed":
            # Gossip failure is an advisory from an unauthenticated peer. A
            # later accepted block must override it, so do not treat this hint
            # as a terminal result before checking for actual inclusion.
            entry["peer_failure_hint"] = body["error"]
        elif state in ("execution_failed", "expired"):
            fail(f"{label}: transaction ended {state}: {body.get('error')}")
        time.sleep(1)
    hint = entry.get("peer_failure_hint")
    detail = f"; last status {last_status}"
    if hint:
        detail += f"; peer hint was {hint!r}"
    fail(f"{label}: transaction did not become included{detail}")


def tx_digest(packed):
    # Antelope signing digest with no context-free data.
    return hashlib.sha256(bytes.fromhex(chain_id) + packed + b"\x00" * 32).digest()


results = {}

packed = transfer_packed(spec["r1_account"], spec["r1_recipient"],
                         spec["r1_permission"], "a11 r1")
digest = tx_digest(packed)
results["r1-accept"] = submit(packed, signer.sig_r1_string(signer.sign_prehash(r1_scalar, digest)))
wait_included(results["r1-accept"], "R1 acceptance")

packed = transfer_packed(spec["wa_account"], spec["wa_recipient"],
                         spec["wa_permission"], "a11 wa")
digest = tx_digest(packed)
results["wa-accept"] = submit(
    packed, signer.webauthn_assertion(wa_scalar, digest, spec["wa_rpid"]))
wait_included(results["wa-accept"], "WebAuthn acceptance")

# Negative: a P-256 key that was never granted the permission.
packed = transfer_packed(spec["r1_account"], spec["r1_recipient"],
                         spec["r1_permission"], "a11 r1 other")
digest = tx_digest(packed)
other = secrets.randbelow(signer.N - 1) + 1
results["neg-unauthorized-r1"] = submit(
    packed, signer.sig_r1_string(signer.sign_prehash(other, digest)))

# Negative: the WebAuthn key presented as a plain R1 signature (wrong
# signature variant for the planted key type).
packed = transfer_packed(spec["wa_account"], spec["wa_recipient"],
                         spec["wa_permission"], "a11 wa as r1")
digest = tx_digest(packed)
results["neg-wrong-key-type"] = submit(
    packed, signer.sig_r1_string(signer.sign_prehash(wa_scalar, digest)))

# Negative: a WebAuthn assertion whose challenge is not the transaction
# digest (signed consistently over the wrong challenge).
packed = transfer_packed(spec["wa_account"], spec["wa_recipient"],
                         spec["wa_permission"], "a11 wa challenge")
digest = tx_digest(packed)
results["neg-wa-challenge"] = submit(packed, signer.webauthn_assertion(
    wa_scalar, digest, spec["wa_rpid"], challenge=hashlib.sha256(b"wrong").digest()))

# Negative: a self-consistent assertion for a different relying party than
# the planted key carries.
packed = transfer_packed(spec["wa_account"], spec["wa_recipient"],
                         spec["wa_permission"], "a11 wa origin")
digest = tx_digest(packed)
results["neg-wa-origin"] = submit(packed, signer.webauthn_assertion(
    wa_scalar, digest, "evil.invalid"))

pathlib.Path(out_path).write_text(json.dumps(results, indent=2) + "\n")
pathlib.Path(out_path + ".ledger.json").write_text(json.dumps([
    {"txid": results[case]["txid"], "http_status": results[case]["http_status"],
     "expiration_ms": results[case]["expiration_ms"]}
    for case in ("r1-accept", "wa-accept")
], indent=2) + "\n")
print("r1-webauthn: submitted 2 acceptance and 4 negative cases")
PYEOF

python3 -I "$repo/scripts/ci/ledger-crosscheck.py" \
    --url "$PULSEVM_V1_URL" --input "$results.ledger.json" \
    --output "$results.inclusion.json" --block-scan-from "${H:?missing cut height}" \
    --require-all-included

if ! python3 -I "$judge" results "$results" >"$evidence.verdict.json"; then
    echo "r1-webauthn: response records for diagnosis:"
    cat "$results"
    exit 1
fi
echo "r1-webauthn: R1 and WebAuthn accepted; four negatives refused for the right reasons"
