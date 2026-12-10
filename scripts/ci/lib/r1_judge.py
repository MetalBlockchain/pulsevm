#!/usr/bin/env python3
"""Verdicts for the post-cut R1/WebAuthn gate (A11).

The hook submits real transactions signed with the fixture's planted
R1/WebAuthn permissions plus four negatives; this module classifies each
/v1 answer and refuses to call a case proven unless the outcome matches
what the case exists to prove. A refusal for the wrong reason (a network
error dressed as an authority refusal, a duplicate instead of a challenge
mismatch) fails, the same no-silent-pass rule as the other judges.
"""

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))


class JudgeError(Exception):
    pass


def _error_text(body):
    parts = []

    def collect(value):
        # Nodeos-compatible errors may put the useful text in details,
        # message, or a nested data object depending on which route rejected
        # the transaction. Walk the response instead of assuming one shape.
        if isinstance(value, str):
            parts.append(value)
        elif isinstance(value, dict):
            for child in value.values():
                collect(child)
        elif isinstance(value, list):
            for child in value:
                collect(child)

    collect(body)
    return " ".join(parts).lower()


def classify(status, body):
    """One outcome class per submission: accepted, challenge, origin,
    authority, signature, duplicate, other-refused, or no-answer."""
    if status == 200 and isinstance(body, dict) and body.get("transaction_id"):
        return "accepted"
    if status == 0:
        return "no-answer"
    text = _error_text(body)
    if "webauthn challenge" in text or "wrong webauthn challenge" in text:
        return "challenge"
    if "rp-id" in text or "rpid" in text or "webauthn origin" in text:
        return "origin"
    if "duplicate" in text or "already" in text and "transaction" in text:
        return "duplicate"
    if ("unsatisfied_authorization" in text or "missing authority" in text
            or "do not satisfy declared authorizations" in text
            or "missing_auth" in text or "authoriz" in text
            or "unauthorized" in text):
        return "authority"
    if "signature" in text or "recover" in text:
        return "signature"
    return "other-refused"


# case id -> (accepted?, allowed refusal classes). The wrong-key-type and
# wrong-origin negatives can legitimately surface as either a signature
# failure or an unsatisfied authority (the recovered key simply does not
# match the planted one); both prove the gate, a duplicate proves nothing.
CASES = {
    "r1-accept": (True, set()),
    "wa-accept": (True, set()),
    "neg-unauthorized-r1": (False, {"authority", "signature"}),
    "neg-wrong-key-type": (False, {"authority", "signature"}),
    "neg-wa-challenge": (False, {"challenge", "signature"}),
    "neg-wa-origin": (False, {"origin", "authority", "signature"}),
}


def judge_case(case_id, status, body, transaction_status=None):
    if case_id not in CASES:
        raise JudgeError(f"unknown R1/WebAuthn case {case_id}")
    want_accept, allowed = CASES[case_id]
    outcome = classify(status, body)
    if want_accept and outcome != "accepted":
        raise JudgeError(f"{case_id}: expected acceptance, got {outcome} (HTTP {status})")
    if want_accept and transaction_status != "included":
        raise JudgeError(
            f"{case_id}: accepted at admission but terminal status is {transaction_status!r}, expected included")
    if not want_accept and outcome not in allowed:
        raise JudgeError(
            f"{case_id}: expected refusal {sorted(allowed)}, got {outcome} (HTTP {status})")
    return {"case": case_id, "outcome": outcome, "http_status": status}


def judge_results(results):
    if not isinstance(results, dict) or set(results) != set(CASES):
        raise JudgeError(f"results must cover exactly {sorted(CASES)}")
    verdicts = []
    for case_id in sorted(CASES):
        entry = results[case_id]
        if not isinstance(entry, dict) or "http_status" not in entry:
            raise JudgeError(f"{case_id}: malformed result entry")
        verdicts.append(judge_case(case_id, int(entry["http_status"]),
                                   entry.get("body") or {},
                                   entry.get("transaction_status")))
    return {"passed": True, "cases": verdicts}


def _self_test_signer():
    import hashlib

    import p256_signer as signer

    scalar = int.from_bytes(bytes([7] * 32), "big")
    digest = bytes([42] * 32)
    compact = signer.sign_prehash(scalar, digest)
    if signer.recover_point(digest, compact) != signer.public_point(scalar):
        raise JudgeError("self-test regression: R1 sign/recover round-trip")
    if signer.sign_prehash(scalar, digest) != compact:
        raise JudgeError("self-test regression: RFC 6979 nonce is not deterministic")
    encoded = signer.sig_r1_string(compact)
    if signer.b58_checked_decode(encoded.removeprefix("SIG_R1_"), b"R1") != compact:
        raise JudgeError("self-test regression: SIG_R1 base58 round-trip")
    sig = signer.webauthn_assertion(scalar, digest, "fixture.invalid")
    payload = signer.b58_checked_decode(sig.removeprefix("SIG_WA_"), b"WA")
    wa_compact = payload[:65]
    # Re-derive what the assertion committed to, the way the chain does.
    pos = 65
    auth_len = payload[pos]
    pos += 1
    auth_data = payload[pos:pos + auth_len]
    pos += auth_len
    json_len = payload[pos]
    pos += 1
    client_json = payload[pos:pos + json_len]
    if auth_data[:32] != hashlib.sha256(b"fixture.invalid").digest():
        raise JudgeError("self-test regression: WebAuthn RP-ID hash")
    signed = hashlib.sha256(auth_data + hashlib.sha256(client_json).digest()).digest()
    if signer.recover_point(signed, wa_compact) != signer.public_point(scalar):
        raise JudgeError("self-test regression: WebAuthn sign/recover round-trip")
    print("self-test ok: P-256 signer round-trips (R1, SIG_WA_)")


def self_test():
    _self_test_signer()
    accepted = {"transaction_id": "ab" * 32}
    authority = {"error": {"name": "unsatisfied_authorization",
                           "what": "Provided keys do not satisfy declared authorizations"}}
    nested_authority = {
        "code": 500,
        "message": "Internal Service Error",
        "error": {"data": {"name": "transaction_exception",
                            "message": "transaction authorization failed"}},
    }
    challenge = {"error": {"name": "tx_validation_exception",
                           "what": "wrong WebAuthn challenge"}}
    origin = {"error": {"name": "tx_validation_exception",
                        "what": "WebAuthn RP-ID hash does not match origin"}}
    checks = [
        ("r1 accept passes", "r1-accept", 200, accepted, "included", True),
        ("r1 admission without inclusion fails", "r1-accept", 200, accepted, None, False),
        ("r1 accept refused fails", "r1-accept", 500, authority, None, False),
        ("wa accept passes", "wa-accept", 200, accepted, "included", True),
        ("wa admission without inclusion fails", "wa-accept", 200, accepted, "admitted", False),
        ("wa accept challenged fails", "wa-accept", 500, challenge, None, False),
        ("unauthorized r1 refused passes", "neg-unauthorized-r1", 500, authority, None, True),
        ("nested nodeos authorization refusal passes",
         "neg-unauthorized-r1", 500, nested_authority, None, True),
        ("unauthorized r1 accepted fails", "neg-unauthorized-r1", 200, accepted, None, False),
        ("wrong key type refused passes", "neg-wrong-key-type", 500, authority, None, True),
        ("wrong key type duplicate does not prove the gate",
         "neg-wrong-key-type", 500,
         {"error": {"name": "duplicate_transaction", "what": "duplicate transaction"}}, None, False),
        ("tampered challenge refused passes", "neg-wa-challenge", 500, challenge, None, True),
        ("tampered challenge as authority does not pass", "neg-wa-challenge", 500, authority, None, False),
        ("wrong origin refused passes", "neg-wa-origin", 500, origin, None, True),
        ("wrong origin accepted fails", "neg-wa-origin", 200, accepted, None, False),
        ("no answer proves nothing", "neg-wa-origin", 0, {}, None, False),
    ]
    for label, case_id, status, body, transaction_status, want_pass in checks:
        try:
            judge_case(case_id, status, body, transaction_status)
            actual_pass = True
        except JudgeError:
            actual_pass = False
        if actual_pass != want_pass:
            raise JudgeError(f"self-test regression: {label}")
        print(f"self-test ok: {label}")
    print("r1 judge self-test passed")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    if len(argv) != 2 or argv[0] != "results":
        print(f"usage: {pathlib.Path(sys.argv[0]).name} results RESULTS.json | --self-test",
              file=sys.stderr)
        return 2
    try:
        result = judge_results(json.loads(pathlib.Path(argv[1]).read_text()))
    except (OSError, ValueError, json.JSONDecodeError, JudgeError) as exc:
        print(f"r1 judge: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
