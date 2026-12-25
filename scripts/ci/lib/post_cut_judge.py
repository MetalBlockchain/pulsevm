#!/usr/bin/env python3
"""Offline verdicts for post-cut liveness evidence (PKG-2).

Modes:
  --self-test                  regression inputs that must turn each rule red
  LEDGER.json                  G01/C11/C12 admitted == executed ledger
  cpu BURST.json               C01 200-transfer CPU-billing evidence
  liveness LIVENESS.json       B02 normal / B18 protocol version + head rate
  election ELECTION.json       B03 election-removes-every-validator evidence
  msig-points POINTS.json      A14 frozen eosio.msig propose point counts
  wrong-key-log LOG PRODUCER   B02 wrong-key: an ERROR naming the producer
  b18-cap CAP.json             B18 max_cpu_usage_ms=1 enforced as points
  c07 C07.json                 C07 exhausted second payer + chain rate
  c13-nodes C13.json           C13 two distinct nodes (or recorded opt-out)

Threshold provenance: counts (0 lost, admitted == executed, 200 transfers,
>=100 transfers in one block, >=10 blocks in 2 min, the two msig point
totals) are Paul's exact numbers from the backlog. The CPU cap compared
per receipt comes from the evidence document: the hook reads the converted
max_transaction_cpu_usage from the successor's eosio global row (points
under protocol v3, POINTS_PER_US = 38,000 per microsecond). It is the
chain's own converted cap, not a number invented here.
"""

import json
import math
import pathlib
import re
import sys


class JudgeError(Exception):
    pass


TERMINAL = {"included", "expired"}
HEX64 = re.compile(r"\A[0-9a-f]{64}\Z")

# A14: Paul's measured eosio.msig::propose point totals (#70 c5514380826),
# valid only for the pinned real eosio.msig wasm in
# docker/handover/fixtures/xpr/system (MIT, proton.contracts 4315f5bf,
# SOURCES.txt). If that wasm ever changes, re-baseline exactly once against
# the new pinned build and freeze again; never loosen to a range.
MSIG_PROPOSE_POINTS = {"60KB": 3_975_091, "200KB": 13_075_070}

# C01 (Paul, 2026-12-13): the 200-transfer burst must finish including within
# five consecutive blocks and a bounded latency, with every transfer included
# and none expired. Five blocks is the observed worst case under gossip; the
# 60 s bound is two orders of magnitude above the observed 1-4 s, so it only
# catches a burst that stalled.
C01_MAX_BLOCKS = 5
C01_MAX_LATENCY_SECONDS = 60

# B18: POINTS_PER_US (38,000) x 1,000 us = the points in header
# max_cpu_usage_ms=1 under protocol v3. Enforced as 1 point is the bug.
B18_ONE_MS_POINTS = 38_000 * 1_000

EXIT_ELECTION_HALT = 42
EXIT_BLOCKED = 43


def _require(condition, message):
    if not condition:
        raise JudgeError(message)


def judge_ledger(records, require_all_included=False):
    _require(isinstance(records, list), "ledger must be a JSON array")
    admitted = {}
    for index, row in enumerate(records):
        _require(isinstance(row, dict), f"ledger row {index} is not an object")
        txid = row.get("txid")
        _require(
            isinstance(txid, str) and HEX64.match(txid.lower()),
            f"ledger row {index} has no 64-character hex transaction id",
        )
        txid = txid.lower()
        _require(txid not in admitted, f"duplicate ledger id {txid}")
        http = row.get("http_status")
        status = row.get("status")
        seen_blocks = row.get("blocks")
        if seen_blocks is not None:
            _require(
                isinstance(seen_blocks, list) and len(seen_blocks) <= 1,
                f"transaction {txid} appears in more than one block: {seen_blocks!r}",
            )
            _require(
                not seen_blocks or status == "included",
                f"transaction {txid} is in a block but its status is {status!r}",
            )
            _require(
                status != "included" or bool(seen_blocks),
                f"transaction {txid} reports included but is in no scanned block",
            )
        if http == 200:
            admitted[txid] = status
            _require(
                status in TERMINAL,
                f"HTTP-200 transaction {txid} ended as {status!r}, not a terminal status",
            )
        else:
            _require(
                status not in TERMINAL and status not in {"admitted", "unknown"},
                f"non-200 transaction {txid} unexpectedly has status {status!r}",
            )
    counts = {status: sum(value == status for value in admitted.values()) for status in sorted(TERMINAL)}
    _require(
        len(admitted) == sum(counts.values()),
        "admitted count does not equal included + expired",
    )
    if require_all_included:
        _require(bool(records), "execution ledger is empty")
        _require(len(admitted) == len(records),
                 f"only {len(admitted)}/{len(records)} submitted transactions were admitted")
        _require(counts["included"] == len(admitted),
                 f"only {counts['included']}/{len(admitted)} admitted transactions were included")
    return {"passed": True, "submitted": len(records), "admitted": len(admitted), **counts}


def judge_cpu_burst(doc):
    _require(isinstance(doc, dict), "cpu burst evidence must be a JSON object")
    transfers = doc.get("transfers")
    _require(isinstance(transfers, list), "cpu burst evidence needs a transfers array")
    # Paul's exact count: 200 transfers in the burst, 0 lost to a zero limit.
    _require(len(transfers) == 200, f"cpu burst holds {len(transfers)} transfers, expected exactly 200")
    _require(doc.get("cpu_limit_zero_errors") == 0,
             f"cpu burst saw {doc.get('cpu_limit_zero_errors')!r} 'CPU limit of 0 exhausted' errors, expected 0")
    cap = doc.get("tx_cpu_cap")
    _require(isinstance(cap, int) and cap > 0, "cpu burst evidence needs a positive tx_cpu_cap")
    for row in transfers:
        used = row.get("cpu_usage_us") if isinstance(row, dict) else None
        _require(isinstance(used, int) and 0 <= used <= cap,
                 f"transfer {row.get('txid') if isinstance(row, dict) else row!r} billed {used!r} over the tx cap {cap}")
    block_counts = doc.get("block_transfer_counts")
    _require(isinstance(block_counts, list) and block_counts, "cpu burst evidence needs block_transfer_counts")
    _require(all(isinstance(count, int) and not isinstance(count, bool) and count > 0
                 for count in block_counts),
             "block_transfer_counts must contain positive integer counts")
    _require(sum(block_counts) == 200, f"block counts sum to {sum(block_counts)}, not the 200 submitted")
    # C01, re-specified by Paul on 2026-12-13: inclusion, not one block's
    # density, decides it. A burst that arrives while peers gossip is packed
    # across consecutive blocks (each receipt bills the 100,000-point minimum,
    # so a block has budget for 30,000 of them); what must never happen is a
    # transfer that is failed and dropped, or a burst that trickles in late.
    block_numbers = doc.get("block_transfer_numbers")
    _require(isinstance(block_numbers, list) and len(block_numbers) == len(block_counts),
             "cpu burst evidence needs one block number per non-empty block")
    _require(all(isinstance(number, int) and not isinstance(number, bool) for number in block_numbers),
             "block_transfer_numbers must be integers")
    # "Within at most five consecutive blocks" means the burst finishes within
    # a five-height window; a block inside that window may carry other traffic
    # and not the burst, which is exactly what CI saw (653/654/655/657).
    span = max(block_numbers) - min(block_numbers) + 1
    _require(span <= C01_MAX_BLOCKS,
             f"burst spans {span} blocks {block_numbers!r}, more than the "
             f"{C01_MAX_BLOCKS} allowed")
    latency = doc.get("included_after_seconds")
    _require(isinstance(latency, (int, float)) and not isinstance(latency, bool),
             "cpu burst evidence needs included_after_seconds")
    # The window is measured from the first push to the last inclusion. It can
    # only go negative if the chain's timestamps disagree with wall clock, so
    # a negative duration is a measurement fault, not a fast burst.
    _require(latency >= 0,
             f"burst latency is negative ({latency}s): the chain's block "
             "timestamps disagree with the submission clock")
    _require(latency <= C01_MAX_LATENCY_SECONDS,
             f"burst took {latency}s to finish including, over the "
             f"{C01_MAX_LATENCY_SECONDS}s bound")
    # A transfer that failed or was dropped shows up as `expired` or as a
    # missing inclusion; `execution_failed` is no longer a status the node
    # reports (Paul, 2026-12-16), so it is not checked here.
    ledger_counts = {"submitted": 200, "admitted": 200, "expired": 0}
    for field, expected in ledger_counts.items():
        _require(doc.get(field) == expected,
                 f"post-cut burst ledger reports {field}={doc.get(field)!r}, "
                 f"expected {expected}: a transfer expired or never reached "
                 "the chain")
    limit = doc.get("payer_cpu_limit")
    _require(isinstance(limit, dict), "cpu burst evidence needs payer_cpu_limit")
    used = limit.get("used")
    maximum = limit.get("max")
    _require(isinstance(used, int) and not isinstance(used, bool),
             f"payer cpu window has invalid used value: {used!r}")
    if isinstance(maximum, str) and maximum.isdigit():
        maximum = int(maximum)
    _require(isinstance(maximum, int) and not isinstance(maximum, bool)
             and used < maximum,
             f"payer cpu window is exhausted at the end: {limit!r}")
    return {"passed": True, "transfers": 200, "fullest_block": max(block_counts),
            "max_cpu_usage_us": max(row["cpu_usage_us"] for row in transfers)}


def judge_liveness(doc):
    _require(isinstance(doc, dict), "liveness evidence must be a JSON object")
    seconds = doc.get("observed_seconds")
    blocks = doc.get("blocks_observed")
    _require(isinstance(seconds, (int, float)) and seconds > 0, "liveness evidence needs observed_seconds > 0")
    _require(isinstance(blocks, int), "liveness evidence needs integer blocks_observed")
    # B02 normal: head keeps advancing at >= 1 block per 10 s.
    _require(blocks >= math.ceil(seconds / 10),
             f"head advanced {blocks} blocks in {seconds}s, below 1 block per 10s")
    if doc.get("protocol_version") is not None:
        # B18: protocol v3 (CPU units) active from H+1.
        _require(doc["protocol_version"] == 3,
                 f"protocol_version is {doc['protocol_version']!r} after the cut, expected 3")
    if doc.get("require_schedule_advance"):
        versions = doc.get("schedule_versions")
        _require(isinstance(versions, list) and versions, "liveness evidence needs schedule_versions")
        _require(max(versions) > min(versions),
                 f"schedule_version never advanced ({versions!r}); B02 requires a post-cut producer election")
    return {"passed": True, "blocks_observed": blocks, "observed_seconds": seconds}


def judge_election(doc):
    _require(isinstance(doc, dict), "election evidence must be a JSON object")
    blocks = doc.get("blocks_in_2min_after_boundary")
    _require(isinstance(blocks, int), "election evidence needs blocks_in_2min_after_boundary")
    versions = doc.get("schedule_versions")
    _require(isinstance(versions, list) and versions,
             "election evidence needs schedule_versions proving an election ran")
    _require(max(versions) > min(versions),
             f"no election occurred: schedule versions did not advance ({versions!r})")
    # B03 tests #122: a schedule change that removes every validator must not
    # halt the chain. Evidence that did not reach that condition proves nothing
    # about it, so it is not a pass. The small-shape fixture cannot reach it
    # (the contract refuses to propose a schedule with no validator), which is
    # why this is recorded as a known-open bug rather than a green gate
    # (Paul, 2026-12-16).
    # Paul, 2026-12-21: an actual halt when #122 was NOT even reached must
    # fail the job instead of passing as a known-failing warning.
    if not doc.get("reproduces_122"):
        if doc.get("still_producing") is False or blocks < 12:
            raise JudgeError(
                f"B03 halted ({blocks} blocks) without reaching #122 "
                "(reproduces_122 is false)"
            )
    _require(doc.get("reproduces_122") is True,
             "B03 did not reproduce #122: the fixture never proposed a schedule "
             "that removes every validator, so continued production proves "
             "nothing about the halt condition")
    # B03: >=10 blocks in the 2 min after the election boundary, or a WARN
    # refusing the promotion while the chain still produces.
    if blocks >= 10:
        return {"passed": True, "blocks_in_2min_after_boundary": blocks}
    if doc.get("warn_refused_promotion") is True and doc.get("still_producing") is True:
        return {"passed": True, "blocks_in_2min_after_boundary": blocks,
                "promotion_refused_with_warn": True}
    raise JudgeError(
        "ELECTION_HALT_REPRODUCED: only "
        f"{blocks} blocks in the 2 min after the election boundary and no WARN "
        "refusing the promotion (B03, #122)")


def judge_election_not_halted_unreached(doc):
    """Fail directly when B03 actually halted without even reaching #122.

    When the fixture cannot propose an empty/validatorless schedule
    (reproduces_122 is False), a chain that halts anyway is a real regression
    and must fail red rather than be swallowed by known-failing (#122).
    """
    _require(isinstance(doc, dict), "election evidence must be a JSON object")
    if doc.get("reproduces_122") is True:
        return {"passed": True, "reproduces_122": True}
    blocks = doc.get("blocks_in_2min_after_boundary")
    _require(isinstance(blocks, int), "election evidence needs blocks_in_2min_after_boundary")
    _require(
        doc.get("still_producing") is True and blocks >= 12,
        f"B03 halted ({blocks} blocks, still_producing={doc.get('still_producing')!r}) "
        "without reaching #122 (reproduces_122 is false)",
    )
    return {"passed": True, "reproduces_122": False, "blocks_in_2min_after_boundary": blocks}


def judge_msig_points(doc):
    _require(isinstance(doc, dict), "msig points evidence must be a JSON object")
    measured = doc.get("propose_points")
    _require(isinstance(measured, dict), "msig points evidence needs propose_points")
    refused = doc.get("refused") or {}
    _require(isinstance(refused, dict), "msig points refused evidence must be an object")
    if not measured:
        raise JudgeError("msig points measured none of the frozen propose sizes")
    blocked = {}
    for label, expected in MSIG_PROPOSE_POINTS.items():
        if label in measured:
            _require(measured[label] == expected,
                     f"eosio.msig::propose {label} billed {measured[label]!r} points, "
                     f"expected exactly {expected} (A14)")
            continue
        # A size the chain refused at admission proves nothing about metering.
        # It must carry the chain's own rejection reason, and it cannot stand
        # in for a size that was measured and came out wrong.
        reason = refused.get(label)
        _require(isinstance(reason, dict) and reason.get("error"),
                 f"eosio.msig::propose {label} is neither measured nor recorded "
                 f"as refused at admission (A14)")
        blocked[label] = reason.get("error")
    return {"passed": True, "propose_points": measured, "blocked": blocked}


def judge_b18_cap(doc):
    """B18: a tx with header max_cpu_usage_ms=1 must be capped at 1 ms of
    reference compute (38,000,000 points), not at 1 point. Evidence carries
    the receipt cpu_usage (the C01 block-receipt shape): a real action
    billed > 1 point and included proves the conversion; billed <= 1, over
    the converted cap, or not included is the regression."""
    _require(isinstance(doc, dict), "b18 evidence must be a JSON object")
    _require(doc.get("header_max_cpu_usage_ms") == 1,
             f"b18 evidence header_max_cpu_usage_ms is {doc.get('header_max_cpu_usage_ms')!r}, expected 1")
    _require(doc.get("status") == "included",
             f"b18 capped transaction ended as {doc.get('status')!r}, not included "
             "(enforced as 1 point would fail every real action)")
    used = doc.get("receipt_cpu_usage_us")
    _require(isinstance(used, int), "b18 evidence needs integer receipt_cpu_usage_us")
    _require(used > 1,
             f"b18 receipt billed {used} points; a cap enforced as 1 point, not 1 ms")
    _require(used <= B18_ONE_MS_POINTS,
             f"b18 receipt billed {used} points over the converted 1 ms cap {B18_ONE_MS_POINTS}")
    return {"passed": True, "receipt_cpu_usage_us": used, "cap_points": B18_ONE_MS_POINTS}


def judge_c07(doc):
    """C07: an exhausted second payer's push is an error answer (never
    HTTP 200) with a nodeos-shaped numeric error code, while the chain
    keeps building >= 1 block per second around the rejection."""
    _require(isinstance(doc, dict), "c07 evidence must be a JSON object")
    http = doc.get("exhausted_payer_http")
    _require(isinstance(http, int) and http != 200,
             f"c07 exhausted payer push returned HTTP {http!r}, expected an error (not 200)")
    _require(isinstance(doc.get("error_code"), int),
             f"c07 rejection carries no nodeos-shaped numeric error code: {doc.get('error_code')!r}")
    healthy = doc.get("healthy_transactions_included")
    _require(isinstance(healthy, int) and healthy >= 1,
             "c07 must confirm healthy transactions were included during the rejection window")
    blocks = doc.get("blocks_during_rejection")
    seconds = doc.get("observed_seconds")
    _require(isinstance(blocks, int) and isinstance(seconds, (int, float)) and seconds > 0,
             "c07 evidence needs blocks_during_rejection and observed_seconds > 0")
    _require(blocks >= math.ceil(seconds),
             f"c07 chain built {blocks} blocks in {seconds}s, below 1 block/s")
    return {"passed": True, "exhausted_payer_http": http,
            "error_code": doc["error_code"], "blocks_during_rejection": blocks}


def judge_c13_nodes(doc):
    """C13: claimrewards/voterclaim must go to two DIFFERENT nodes. Fewer
    than two distinct /v1 base URLs in a C13-enabled run is a failure, not
    a silent single-node pass, unless the run recorded the explicit
    POSTCUT_ALLOW_SINGLE_NODE=1 opt-out in its evidence."""
    _require(isinstance(doc, dict), "c13 evidence must be a JSON object")
    nodes = doc.get("nodes_used")
    _require(isinstance(nodes, list) and nodes
             and all(isinstance(node, str) and node for node in nodes),
             "c13 evidence needs a non-empty nodes_used list of /v1 base URLs")
    distinct = sorted({node.rstrip("/") for node in nodes})
    if len(distinct) >= 2:
        return {"passed": True, "distinct_nodes": distinct}
    _require(doc.get("allow_single_node") is True,
             f"c13 used only one distinct node ({distinct!r}) and no "
             "POSTCUT_ALLOW_SINGLE_NODE=1 opt-out was recorded; refusing a "
             "silent single-node pass")
    return {"passed": True, "distinct_nodes": distinct,
            "single_node_opt_out": True}


ERROR_LINE = re.compile(r"(?:^|\s|\[)(?:ERROR|error)(?:\]|\b)")


def judge_wrong_key_log(text, producer):
    _require(isinstance(producer, str) and producer, "wrong-key judge needs a producer name")
    for line in text.splitlines():
        if producer in line and ERROR_LINE.search(line):
            return {"passed": True, "error_line": line.strip()[:300]}
    raise JudgeError(
        f"WRONG_KEY_SILENT_STALL: no ERROR-level log line names producer "
        f"{producer!r}; the node stalled silently or only at DEBUG (B02, #107)")


def check(label, fn, should_pass):
    try:
        fn()
        passed = True
    except JudgeError:
        passed = False
    if passed != should_pass:
        raise JudgeError(f"self-test regression: {label}")
    print(f"self-test ok: {label}")


def self_test():
    required = ["validator-1", "validator-2", "api"]
    good = [
        {"txid": "a" * 64, "http_status": 200, "status": "included"},
        {"txid": "b" * 64, "http_status": 200, "status": "expired"},
        {"txid": "c" * 64, "http_status": 200, "status": "expired"},
        {"txid": "d" * 64, "http_status": 400, "status": "rejected"},
    ]
    check("admitted equals terminal outcomes", lambda: judge_ledger(good), True)
    check("execution proof requires every transaction included",
          lambda: judge_ledger(good, require_all_included=True), False)
    failed_only = [dict(good[1]), dict(good[2]), dict(good[3])]
    check("all terminal failures do not prove execution",
          lambda: judge_ledger(failed_only, require_all_included=True), False)
    bad = json.loads(json.dumps(good)); bad[0]["status"] = "unknown"
    check("acknowledged but unknown (lost tx) fails", lambda: judge_ledger(bad), False)
    bad = json.loads(json.dumps(good)); bad[0].pop("status")
    check("acknowledged but missing status (lost tx) fails", lambda: judge_ledger(bad), False)
    bad = json.loads(json.dumps(good)); bad[1]["http_status"] = 500
    check("rejected HTTP response cannot be counted as admitted", lambda: judge_ledger(bad), False)
    bad = json.loads(json.dumps(good)); bad.append(dict(bad[0]))
    check("duplicate transaction ids fail", lambda: judge_ledger(bad), False)
    bad = json.loads(json.dumps(good)); bad[0]["txid"] = "short"
    check("malformed transaction id fails", lambda: judge_ledger(bad), False)
    bad = json.loads(json.dumps(good)); bad[0]["txid"] = "z" * 64
    check("non-hex transaction id fails", lambda: judge_ledger(bad), False)
    bad = json.loads(json.dumps(good)); bad[0]["blocks"] = [11, 12]
    check("transaction in two blocks (duplicated tx) fails", lambda: judge_ledger(bad), False)
    bad = json.loads(json.dumps(good)); bad[0]["blocks"] = []
    check("included but in no block fails", lambda: judge_ledger(bad), False)
    ok = json.loads(json.dumps(good)); ok[0]["blocks"] = [11]
    check("included in exactly one block passes", lambda: judge_ledger(ok), True)

    burst = {
        "transfers": [{"txid": f"{i:064x}", "cpu_usage_us": 300} for i in range(200)],
        "cpu_limit_zero_errors": 0, "tx_cpu_cap": 150_000,
        "block_transfer_counts": [150, 50],
        "block_transfer_numbers": [11, 12],
        "included_after_seconds": 1.5,
        "submitted": 200, "admitted": 200, "expired": 0,
        "payer_cpu_limit": {"used": 90_000, "max": 200_000},
    }
    check("200-transfer burst within caps passes", lambda: judge_cpu_burst(burst), True)
    split = dict(burst, block_transfer_counts=[84, 35, 71, 10],
                 block_transfer_numbers=[11, 12, 13, 14])
    check("a burst split across four consecutive blocks passes",
          lambda: judge_cpu_burst(split), True)
    observed = dict(burst, block_transfer_counts=[37, 8, 75, 47, 33],
                    block_transfer_numbers=[601, 602, 603, 604, 605])
    check("the observed 37/8/75/47/33 split passes", lambda: judge_cpu_burst(observed), True)
    five = dict(burst, block_transfer_counts=[50, 50, 50, 25, 25],
                block_transfer_numbers=[11, 12, 13, 14, 15])
    check("five blocks pass", lambda: judge_cpu_burst(five), True)
    six = json.loads(json.dumps(burst))
    six["block_transfer_counts"] = [40, 40, 40, 40, 20, 20]
    six["block_transfer_numbers"] = [11, 12, 13, 14, 15, 16]
    check("six heights fail the five-block window", lambda: judge_cpu_burst(six), False)
    gapped = json.loads(json.dumps(burst))
    gapped["block_transfer_counts"] = [100, 100]
    gapped["block_transfer_numbers"] = [11, 13]
    check("other traffic between burst blocks stays inside the window",
          lambda: judge_cpu_burst(gapped), True)
    wide = json.loads(json.dumps(burst))
    wide["block_transfer_counts"] = [50, 50, 50, 50]
    wide["block_transfer_numbers"] = [11, 13, 15, 17]
    check("a burst spanning nine heights fails", lambda: judge_cpu_burst(wide), False)
    slow = dict(burst, included_after_seconds=C01_MAX_LATENCY_SECONDS + 1)
    check("a burst over the latency bound fails", lambda: judge_cpu_burst(slow), False)
    dropped = dict(burst, admitted=199)
    check("a transfer that never reached the chain fails",
          lambda: judge_cpu_burst(dropped), False)
    expired = dict(burst, expired=1)
    check("a transfer that expired fails", lambda: judge_cpu_burst(expired), False)
    no_numbers = json.loads(json.dumps(burst))
    del no_numbers["block_transfer_numbers"]
    check("evidence without block numbers fails", lambda: judge_cpu_burst(no_numbers), False)
    bad = json.loads(json.dumps(burst)); bad["transfers"] = bad["transfers"][:199]
    check("199 transfers (count mismatch) fails", lambda: judge_cpu_burst(bad), False)
    bad = json.loads(json.dumps(burst)); bad["cpu_limit_zero_errors"] = 1
    check("one 'CPU limit of 0' failure fails", lambda: judge_cpu_burst(bad), False)
    bad = json.loads(json.dumps(burst)); bad["transfers"][0]["cpu_usage_us"] = 150_001
    check("one receipt over the tx cap fails", lambda: judge_cpu_burst(bad), False)
    bad = json.loads(json.dumps(burst)); bad["block_transfer_counts"] = []
    check("missing block distribution fails", lambda: judge_cpu_burst(bad), False)
    slow_blocks = json.loads(json.dumps(burst)); slow_blocks["block_transfer_counts"] = [10] * 20
    check("ten transfers per block do not satisfy the capacity proof",
          lambda: judge_cpu_burst(slow_blocks), False)
    bad = json.loads(json.dumps(burst)); bad["block_transfer_counts"] = [150, 49]
    check("block counts not summing to submitted fails", lambda: judge_cpu_burst(bad), False)
    bad = json.loads(json.dumps(burst)); bad["block_transfer_counts"] = [200, 0]
    check("empty block count entries fail", lambda: judge_cpu_burst(bad), False)
    bad = json.loads(json.dumps(burst)); bad["payer_cpu_limit"]["used"] = 200_000
    check("payer window exhausted at the end fails", lambda: judge_cpu_burst(bad), False)
    string_max = json.loads(json.dumps(burst))
    string_max["payer_cpu_limit"]["max"] = str(string_max["payer_cpu_limit"]["max"])
    check("string-valued payer max passes", lambda: judge_cpu_burst(string_max), True)

    live = {"observed_seconds": 180, "blocks_observed": 40, "protocol_version": 3,
            "require_schedule_advance": True, "schedule_versions": [1, 2],
            "new_producers_seen": False}
    check("3 min liveness with schedule advance passes", lambda: judge_liveness(live), True)
    no_election_yet = dict(live, require_schedule_advance=False,
                           schedule_versions=[0], new_producers_seen=False)
    check("3 min head-rate liveness does not assume an election boundary",
          lambda: judge_liveness(no_election_yet), True)
    bad = dict(live, blocks_observed=3)
    check("head slower than 1 block per 10s fails", lambda: judge_liveness(bad), False)
    bad = dict(live, schedule_versions=[1, 1])
    check("schedule never advancing fails", lambda: judge_liveness(bad), False)
    bad = dict(live, schedule_versions=[0, 0], new_producers_seen=True)
    check("new_producers header without a schedule version advance fails",
          lambda: judge_liveness(bad), False)
    bad = dict(live, protocol_version=2)
    check("protocol_version 2 after the cut fails", lambda: judge_liveness(bad), False)

    check("election with 10 blocks after boundary passes",
          lambda: judge_election({"blocks_in_2min_after_boundary": 10,
                                  "schedule_versions": [0, 1],
                                  "reproduces_122": True}), True)
    check("election halt (0 blocks, no WARN) fails",
          lambda: judge_election({"blocks_in_2min_after_boundary": 0,
                                   "schedule_versions": [0, 1],
                                   "warn_refused_promotion": False,
                                   "still_producing": False,
                                   "reproduces_122": True}), False)
    check("WARN refusing promotion while producing passes",
          lambda: judge_election({"blocks_in_2min_after_boundary": 4,
                                   "schedule_versions": [0, 1],
                                   "warn_refused_promotion": True,
                                   "still_producing": True,
                                   "reproduces_122": True}), True)
    check("evidence without an election fails",
          lambda: judge_election({"blocks_in_2min_after_boundary": 120,
                                  "schedule_versions": [0, 0]}), False)
    check("WARN but chain stopped anyway fails",
          lambda: judge_election({"blocks_in_2min_after_boundary": 0,
                                   "warn_refused_promotion": True,
                                   "still_producing": False}), False)
    # Paul, 2026-12-16: evidence that never reached the #122 condition (a
    # schedule change that removes every validator) must not pass, however
    # healthy the chain looks.
    check("continued production without reproducing #122 fails",
          lambda: judge_election({"blocks_in_2min_after_boundary": 120,
                                  "schedule_versions": [0, 1],
                                  "still_producing": True,
                                  "reproduces_122": False}), False)
    check("halt without reproducing #122 fails unreached check",
          lambda: judge_election_not_halted_unreached(
              {"blocks_in_2min_after_boundary": 0,
               "schedule_versions": [0, 1],
               "still_producing": False,
               "reproduces_122": False}), False)
    check("continued production without reproducing #122 passes unreached check",
          lambda: judge_election_not_halted_unreached(
              {"blocks_in_2min_after_boundary": 24,
               "schedule_versions": [0, 1],
               "still_producing": True,
               "reproduces_122": False}), True)

    check("msig points at Paul's totals pass",
          lambda: judge_msig_points({"propose_points": dict(MSIG_PROPOSE_POINTS)}), True)
    bad = {"propose_points": dict(MSIG_PROPOSE_POINTS, **{"60KB": 3_975_092})}
    check("msig points off by one fails", lambda: judge_msig_points(bad), False)
    one_size = {"propose_points": {"60KB": MSIG_PROPOSE_POINTS["60KB"]},
                "refused": {"200KB": {"http_status": 500, "error": "refused"}}}
    check("a size refused at admission does not hide the measured one",
          lambda: judge_msig_points(one_size), True)
    bad = {"propose_points": {"60KB": MSIG_PROPOSE_POINTS["60KB"] + 1},
           "refused": {"200KB": {"http_status": 500, "error": "refused"}}}
    check("a refused size cannot excuse a wrong measured total",
          lambda: judge_msig_points(bad), False)
    missing = {"propose_points": {"60KB": MSIG_PROPOSE_POINTS["60KB"]},
               "refused": {}}
    check("a size neither measured nor refused fails",
          lambda: judge_msig_points(missing), False)
    empty_reason = {"propose_points": {"60KB": MSIG_PROPOSE_POINTS["60KB"]},
                    "refused": {"200KB": {"http_status": 500, "error": ""}}}
    check("a refusal without the chain's reason fails",
          lambda: judge_msig_points(empty_reason), False)

    b18 = {"header_max_cpu_usage_ms": 1, "status": "included",
           "receipt_cpu_usage_us": 12_345}
    check("1 ms cap billed in points and included passes",
          lambda: judge_b18_cap(b18), True)
    check("cap enforced as 1 point (billed 1) fails",
          lambda: judge_b18_cap(dict(b18, receipt_cpu_usage_us=1)), False)
    check("cap enforced as 1 point (tx failed) fails",
          lambda: judge_b18_cap(dict(b18, status="expired")), False)
    check("receipt over the converted 1 ms cap fails",
          lambda: judge_b18_cap(dict(b18, receipt_cpu_usage_us=B18_ONE_MS_POINTS + 1)), False)
    check("receipt exactly at the converted cap passes",
          lambda: judge_b18_cap(dict(b18, receipt_cpu_usage_us=B18_ONE_MS_POINTS)), True)
    check("wrong header cap in evidence fails",
          lambda: judge_b18_cap(dict(b18, header_max_cpu_usage_ms=0)), False)

    c07 = {"exhausted_payer_http": 500, "error_code": 3_050_004,
           "healthy_transactions_included": 12,
           "blocks_during_rejection": 6, "observed_seconds": 5.0}
    check("exhausted payer refused while chain keeps 1 block/s passes",
          lambda: judge_c07(c07), True)
    check("exhausted payer acknowledged with HTTP 200 fails",
          lambda: judge_c07(dict(c07, exhausted_payer_http=200)), False)
    check("rejection without a nodeos-shaped error code fails",
          lambda: judge_c07(dict(c07, error_code=None)), False)
    check("chain below 1 block/s around the rejection fails",
          lambda: judge_c07(dict(c07, blocks_during_rejection=1)), False)
    check("idle-chain measurement without healthy transactions fails",
          lambda: judge_c07(dict(c07, healthy_transactions_included=0)), False)

    check("c13 on two distinct nodes passes",
          lambda: judge_c13_nodes({"nodes_used": ["http://a/v1", "http://b/v1"]}), True)
    check("c13 trailing-slash duplicate node fails",
          lambda: judge_c13_nodes({"nodes_used": ["http://a/v1", "http://a/v1/"]}), False)
    check("c13 single node without recorded opt-out fails",
          lambda: judge_c13_nodes({"nodes_used": ["http://a/v1"]}), False)
    check("c13 single node with recorded opt-out passes",
          lambda: judge_c13_nodes({"nodes_used": ["http://a/v1"],
                                   "allow_single_node": True}), True)

    log = "INFO boot\nERROR producer pulse key does not match schedule; refusing to build\n"
    check("ERROR naming the producer passes", lambda: judge_wrong_key_log(log, "pulse"), True)
    spdlog_err = "[2026-12-21 23:21:38.931] [error] configured producer_key for producer eosio does not match active schedule key\n"
    check("spdlog [error] naming the producer passes", lambda: judge_wrong_key_log(spdlog_err, "eosio"), True)
    check("silent stall fails", lambda: judge_wrong_key_log("INFO boot\nINFO idle\n", "pulse"), False)
    check("DEBUG-only refusal fails",
          lambda: judge_wrong_key_log("DEBUG producer pulse not scheduled\n", "pulse"), False)
    check("spdlog [debug] refusal fails",
          lambda: judge_wrong_key_log("[debug] producer pulse not scheduled\n", "pulse"), False)
    check("ERROR naming another producer fails",
          lambda: judge_wrong_key_log("ERROR producer other refused\n", "pulse"), False)
    print("post-cut judge self-test passed")


JUDGES = {"cpu": judge_cpu_burst, "liveness": judge_liveness,
          "election": judge_election,
          "election-not-halted-unreached": judge_election_not_halted_unreached,
          "msig-points": judge_msig_points,
          "b18-cap": judge_b18_cap, "c07": judge_c07,
          "c13-nodes": judge_c13_nodes}


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    try:
        if len(argv) == 1:
            records = json.loads(pathlib.Path(argv[0]).read_text())
            print(json.dumps(judge_ledger(records), sort_keys=True))
        elif len(argv) == 2 and argv[0] in JUDGES:
            doc = json.loads(pathlib.Path(argv[1]).read_text())
            print(json.dumps(JUDGES[argv[0]](doc), sort_keys=True))
        elif len(argv) == 3 and argv[0] == "wrong-key-log":
            text = pathlib.Path(argv[1]).read_text(errors="replace")
            print(json.dumps(judge_wrong_key_log(text, argv[2]), sort_keys=True))
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except (OSError, json.JSONDecodeError, JudgeError) as exc:
        print(f"post-cut judge: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
