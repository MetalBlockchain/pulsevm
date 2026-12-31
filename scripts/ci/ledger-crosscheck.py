#!/usr/bin/env python3
"""Poll every HTTP-200 txid in a submission ledger to its terminal state.

Optionally (--block-scan-from H) cross-check the status store against the
blocks themselves: each included txid must appear in exactly one block in
(H, head]. The status store and the block contents are independent records;
a transaction the blocks never carried, or carried twice, fails the judge
even if the status store claims `included` (G01 admitted == executed).

Optionally (--ship-evidence FILE) also cross-check against the SHiP
follower's evidence (scripts/ci/clients/ship-follower.mjs, written by
hooks/post-live.d/30-ship-follower.sh to its HOOK_EVIDENCE_PREFIX.json).
That document carries no txids -- receipt_sequences hold {block, global,
receiver} -- so alignment is by block: every included ledger block must
lie inside the follower's [first_block, last_block] window and carry at
least one SHiP receipt sequence. A block the follower never delivered,
or delivered without receipts, fails. This needs --block-scan-from so
included rows carry their block.

--self-test runs synthetic status sequences (lost, duplicated-in-blocks,
stuck-unknown) and ship mismatches through the same judges; each red case
must actually turn red.
"""

import argparse
import json
import pathlib
import re
import sys
import time
import urllib.error
import urllib.request

TERMINAL = {"included", "expired"}
HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")
MAX_BLOCK_SCAN = 10_000


def post(url, body, timeout):
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        try:
            payload = json.loads(error.read())
        except (json.JSONDecodeError, UnicodeDecodeError):
            payload = {}
        return error.code, payload


def resolve_from_polls(polls):
    """Final status from a sequence of get_transaction_status answers:
    the first terminal value wins; without one the last answer stands
    (stuck `unknown` past the deadline is the lost-tx symptom)."""
    last = "unknown"
    for status in polls:
        if isinstance(status, str):
            last = status
        if last in TERMINAL:
            return last
    return last


def crosscheck_ship(rows, ship):
    """Align included ledger rows against SHiP follower evidence by block.

    Raises ValueError on any mismatch; returns a summary dict otherwise.
    """
    if not isinstance(ship, dict):
        raise ValueError("ship evidence must be a JSON object")
    first = ship.get("first_block")
    last = ship.get("last_block")
    if not isinstance(first, int) or not isinstance(last, int) or last < first:
        raise ValueError("ship evidence needs integer first_block <= last_block")
    receipts = ship.get("receipt_sequences")
    if not isinstance(receipts, list):
        raise ValueError("ship evidence needs a receipt_sequences array")
    receipt_blocks = set()
    for entry in receipts:
        block = entry.get("block") if isinstance(entry, dict) else None
        if not isinstance(block, int):
            raise ValueError("ship receipt_sequences entries need an integer block")
        receipt_blocks.add(block)
    checked = 0
    for row in rows:
        if row.get("http_status") != 200 or row.get("status") != "included":
            continue
        txid = row.get("txid")
        blocks = row.get("blocks")
        if not isinstance(blocks, list) or not blocks:
            raise ValueError(
                f"ship cross-check: included transaction {txid} carries no block; "
                "run with --block-scan-from")
        for block in blocks:
            if not first <= block <= last:
                raise ValueError(
                    f"ship cross-check: transaction {txid} included in block "
                    f"{block}, outside the follower window [{first}, {last}]")
            if receipt_blocks and block not in receipt_blocks:
                raise ValueError(
                    f"ship cross-check: block {block} (transaction {txid}) has "
                    "no SHiP receipt sequences")
        checked += 1
    return {"ship_checked": checked, "ship_first_block": first,
            "ship_last_block": last}


def _self_test_check(label, fn, should_pass, errors):
    try:
        fn()
        passed = True
    except errors:
        passed = False
    if passed != should_pass:
        raise SystemExit(f"ledger cross-check self-test regression: {label}")
    print(f"self-test ok: {label}")


def self_test():
    sys.path.insert(0, str(pathlib.Path(__file__).parent / "lib"))
    from post_cut_judge import judge_ledger, JudgeError

    def ledger_from_polls(polls_by_txid):
        return [{"txid": txid, "http_status": 200,
                 "status": resolve_from_polls(polls)}
                for txid, polls in polls_by_txid]

    good = ledger_from_polls([("a" * 64, ["unknown", "included"]),
                              ("b" * 64, ["admitted", "expired"]),
                              ("c" * 64, ["unknown", "expired"])])
    _self_test_check("poll sequences reaching terminal states pass",
                     lambda: judge_ledger(good), True, JudgeError)
    legacy = ledger_from_polls([("d" * 64, ["execution_failed"])])
    _self_test_check("legacy execution_failed status is no longer terminal",
                     lambda: judge_ledger(legacy), False, JudgeError)
    stuck = ledger_from_polls([("a" * 64, ["unknown", "unknown", "unknown"])])
    _self_test_check("stuck-unknown past the deadline (lost tx) fails",
                     lambda: judge_ledger(stuck), False, JudgeError)
    lost = ledger_from_polls([("a" * 64, [])])
    _self_test_check("no status answer at all (lost tx) fails",
                     lambda: judge_ledger(lost), False, JudgeError)
    duplicated = json.loads(json.dumps(good))
    duplicated[0]["blocks"] = [11, 12]
    _self_test_check("transaction in two blocks (duplicated) fails",
                     lambda: judge_ledger(duplicated), False, JudgeError)

    ship = {"first_block": 10, "last_block": 20,
            "receipt_sequences": [{"block": 11, "global": 1, "receiver": "eosio"}]}
    included = json.loads(json.dumps(good))
    included[0]["blocks"] = [11]
    _self_test_check("included block inside the ship window passes",
                     lambda: crosscheck_ship(included, ship), True, ValueError)
    outside = json.loads(json.dumps(included)); outside[0]["blocks"] = [21]
    _self_test_check("included block the follower never delivered fails",
                     lambda: crosscheck_ship(outside, ship), False, ValueError)
    no_receipt = json.loads(json.dumps(included)); no_receipt[0]["blocks"] = [12]
    _self_test_check("included block without ship receipts fails",
                     lambda: crosscheck_ship(no_receipt, ship), False, ValueError)
    no_blocks = json.loads(json.dumps(good))
    _self_test_check("included row without block scan fails the ship check",
                     lambda: crosscheck_ship(no_blocks, ship), False, ValueError)
    bad_ship = {"first_block": 20, "last_block": 10, "receipt_sequences": []}
    _self_test_check("inverted ship window fails",
                     lambda: crosscheck_ship(included, bad_ship), False, ValueError)
    print("ledger cross-check self-test passed")
    return 0


def block_txids(block):
    for row in block.get("transactions", []):
        if not isinstance(row, dict):
            continue
        trx = row.get("trx")
        txid = trx if isinstance(trx, str) else (trx.get("id") if isinstance(trx, dict) else None)
        if txid is None:
            txid = row.get("id")
        if isinstance(txid, str):
            yield txid.lower()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true",
                        help="run synthetic status/ship sequences through the judges and exit")
    parser.add_argument("--url", help="native /v1 base URL")
    parser.add_argument("--input", help="JSON array with txid, http_status and expiration_ms")
    parser.add_argument("--output", help="write final ledger JSON here")
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    parser.add_argument("--timeout-seconds", type=float, default=15.0)
    parser.add_argument("--block-scan-from", type=int, default=None,
                        help="also require each included txid in exactly one block after this height")
    parser.add_argument("--ship-evidence", default=None,
                        help="SHiP follower evidence JSON; included blocks must lie in its window")
    parser.add_argument("--require-all-included", action="store_true",
                        help="require every submitted transaction to be admitted and included")
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if not args.url or not args.input or not args.output:
        parser.error("--url, --input and --output are required unless --self-test")
    base = args.url.rstrip("/")
    url = base + "/v1/chain/get_transaction_status"
    rows = json.loads(pathlib.Path(args.input).read_text())
    if not isinstance(rows, list):
        raise ValueError("input ledger must be a JSON array")
    now_ms = lambda: int(time.time() * 1000)
    for row in rows:
        if row.get("http_status") != 200:
            row["status"] = "rejected"
            continue
        txid = row.get("txid")
        expiration = row.get("expiration_ms")
        if not isinstance(txid, str) or not HEX64.match(txid.lower()) or not isinstance(expiration, int):
            raise ValueError("each admitted row needs a 64-hex txid and integer expiration_ms")
        # Paul's bound: terminal within expiration + 30 s, 0 left unknown.
        deadline = expiration + 30_000
        polls = []
        status_error = None
        while now_ms() <= deadline:
            status, body = post(url, {"id": txid}, args.timeout_seconds)
            if status == 200 and isinstance(body.get("status"), str):
                polls.append(body["status"])
                if isinstance(body.get("last_error"), str):
                    status_error = body["last_error"]
            if resolve_from_polls(polls) in TERMINAL:
                break
            remaining = max(0, deadline - now_ms()) / 1000
            time.sleep(min(args.poll_seconds, remaining))
        row["status"] = resolve_from_polls(polls)
        if status_error is not None:
            row["status_error"] = status_error
    if args.block_scan_from is not None:
        status, info = post(base + "/v1/chain/get_info", {}, args.timeout_seconds)
        if status != 200:
            raise ValueError(f"get_info returned HTTP {status} for the block scan")
        head = int(info["head_block_num"])
        if head - args.block_scan_from > MAX_BLOCK_SCAN:
            raise ValueError(
                f"refusing an unbounded block scan from {args.block_scan_from} to head {head}")
        wanted = {row["txid"].lower(): row for row in rows if row.get("http_status") == 200}
        for row in wanted.values():
            row["blocks"] = []
        for height in range(args.block_scan_from + 1, head + 1):
            status, block = post(base + "/v1/chain/get_block",
                                 {"block_num_or_id": height}, args.timeout_seconds)
            if status != 200:
                raise ValueError(f"get_block failed for height {height} (HTTP {status})")
            for txid in block_txids(block):
                if txid in wanted:
                    wanted[txid]["blocks"].append(height)
    ship_summary = None
    if args.ship_evidence:
        ship = json.loads(pathlib.Path(args.ship_evidence).read_text())
        ship_summary = crosscheck_ship(rows, ship)
    out = pathlib.Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(rows, indent=2) + "\n")
    sys.path.insert(0, str(pathlib.Path(__file__).parent / "lib"))
    from post_cut_judge import judge_ledger, JudgeError
    try:
        verdict = judge_ledger(rows, require_all_included=args.require_all_included)
    except JudgeError as error:
        noted = next((row for row in rows if row.get("status_error")), None)
        detail = noted.get("status_error") if noted else None
        suffix = f"; last_error: {detail}" if detail else ""
        print(f"ledger cross-check failed: {error}{suffix}", file=sys.stderr)
        return 1
    if ship_summary is not None:
        verdict = {**verdict, **ship_summary}
    print(json.dumps(verdict, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
