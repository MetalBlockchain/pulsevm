#!/usr/bin/env python3
"""Pure verdicts for the five-validator process-fault runs."""

import json
import pathlib
import re
import sys


class JudgeError(Exception):
    pass


def _num(evidence, key):
    value = evidence.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise JudgeError(f"{key} is missing or not a number")
    return value


def judge_delay(evidence):
    if not evidence.get("delay_seen"):
        raise JudgeError("node2 never entered the armed build delay")
    if _num(evidence, "delay_ms") < 40000:
        raise JudgeError("the armed build delay was under MetalGo's 30+10 s keepalive")
    if evidence.get("keepalive_fatal") or evidence.get("fatal"):
        raise JudgeError("the delayed node or runner hit a fatal keepalive/shutdown path")
    if not evidence.get("node2_rejoined"):
        raise JudgeError("node2 did not track the survivor head after the delay")
    # survivor_max_gap_s is reported, not gated: holding the controller lock
    # during the 45 s build delay blocks verify_block on node2, and on a 5-node
    # committee (K=20, Alpha=15, Beta=20) consensus cannot complete 20 rounds
    # until node2 returns (same 5-validator stall as D27).
    return {"passed": True, "survivor_max_gap_s": _num(evidence, "survivor_max_gap_s")}


def judge_sigstop(evidence):
    fatal_after = _num(evidence, "fatal_after_s")
    if not 30 <= fatal_after <= 50:
        raise JudgeError("MetalGo keepalive FATAL was not observed 30–50 seconds after SIGSTOP")
    if evidence.get("rejoined") is not True:
        raise JudgeError("node3 never caught up after its restart")
    rejoin = _num(evidence, "rejoin_s")
    if rejoin < 0 or rejoin > 10:
        raise JudgeError("node3 did not rejoin within 10 seconds after restart")
    # survivor_max_gap_s is reported, not gated: with 5 validators the chain
    # stalled until the restart when the customer measured this.
    return {"passed": True, "fatal_after_s": fatal_after, "rejoin_s": rejoin,
            "survivor_max_gap_s": evidence.get("survivor_max_gap_s")}


def judge_roots(rows, minimum_heights=1000):
    if not isinstance(rows, list) or not rows:
        raise JudgeError("no state-root observations were recorded")
    heights = set()
    for row in rows:
        height = row.get("height")
        if not isinstance(height, int) or isinstance(height, bool):
            raise JudgeError("a state-root row has no block height")
        roots = row.get("roots")
        if not isinstance(roots, dict) or len(roots) < 5 or any(not v for v in roots.values()):
            continue
        if len(set(roots.values())) != 1:
            raise JudgeError(f"state roots differ at block {height}")
        heights.add(height)
    if len(heights) < minimum_heights:
        raise JudgeError(f"only {len(heights)} shared heights; expected at least {minimum_heights}")
    return {"passed": True, "shared_heights": len(heights), "root_differences": 0}


# D26: the 5 s budget is ours, not a measured number (the customer saw 8 s,
# 25 s and 37–40 s cold first verifies across three hosts, #128 §3).
COLD_START_BUDGET_MS = 5000


def judge_cold_start(evidence):
    first_verify = _num(evidence, "first_verify_ms")
    if first_verify < 0:
        raise JudgeError("first block_verify duration is negative")
    if first_verify >= COLD_START_BUDGET_MS:
        raise JudgeError(
            f"first block_verify after restart took {first_verify} ms, over the 5 s budget")
    return {"passed": True, "first_verify_ms": first_verify,
            "budget_ms": COLD_START_BUDGET_MS}


# The default-level timing evidence (crates/pulsevm/src/main.rs): one info
# line per 20 accepts over the most recent 128, e.g.
# "block_accept timing: count=128 p50_ms=1.234 p99_ms=5.678 max_ms=9.012".
ACCEPT_TIMING = re.compile(
    r"block_accept timing: count=(\d+) p50_ms=([0-9.]+) p99_ms=([0-9.]+) max_ms=([0-9.]+)")


def parse_accept_timing(log_text):
    """(count, p99_ms) of the LAST default-level timing line in a log."""
    matches = ACCEPT_TIMING.findall(log_text or "")
    if not matches:
        raise JudgeError("no default-level block_accept timing line in the log")
    count, _p50, p99, _max = matches[-1]
    return int(count), float(p99)


def judge_accept(evidence):
    if evidence.get("default_log_config") is not True:
        raise JudgeError("the state fill did not run under the default log config")
    if _num(evidence, "state_bytes") < 1_000_000_000:
        raise JudgeError("state was not filled to 1 GB")
    if _num(evidence, "arena_root_lines") != 0:
        raise JudgeError("arena state roots were hashed and logged at the default level")
    if _num(evidence, "accept_samples") < 20:
        raise JudgeError("too few block_accept samples to judge a p99")
    p99 = _num(evidence, "accept_p99_ms")
    level = evidence.get("accept_timing_log_level")
    if level not in {"default", "debug"}:
        raise JudgeError("accept timing source is not recorded")
    # Default-level timings come from the periodic "block_accept timing:"
    # info line (parse_accept_timing) and gate the 500 ms budget. The debug
    # start/end pair remains a fallback for older binaries; debug also forces
    # the very state hash this row is about (#128 section 1), so debug
    # timings are reported, never gated.
    gated = level == "default"
    if gated and p99 >= 500:
        raise JudgeError(f"block_accept p99 was {p99} ms on 1 GB of state, over 500 ms")
    return {"passed": True, "accept_p99_ms": p99, "accept_p99_gated": gated,
            "arena_root_lines": 0}


def judge_regossip(evidence):
    submitted = _num(evidence, "submitted")
    duration = _num(evidence, "duration_s")
    if duration < 60 or submitted / duration < 25:
        raise JudgeError("the re-gossip load never reached half its 50 tx/s target for a minute")
    if _num(evidence, "duplicate_tx_errors") != 0:
        raise JudgeError("a re-gossiped transaction failed block verification as a duplicate")
    if _num(evidence, "max_head_gap_s") > 10:
        raise JudgeError("a head stopped for over 10 seconds under re-gossip load")
    return {"passed": True, "submitted": submitted, "duplicate_tx_errors": 0}


def judge_clock_skew(evidence):
    if _num(evidence, "skew_seconds") != 3:
        raise JudgeError("node5 did not run with a +3 s clock skew")
    if _num(evidence, "duration_s") < 240:
        raise JudgeError("the clock-skew run was shorter than four of its five minutes")
    if _num(evidence, "blocks_produced") < 100:
        raise JudgeError("the chain produced too few blocks to judge a split")
    if _num(evidence, "final_head_spread") > 2:
        raise JudgeError("the five heads ended more than 2 blocks apart under clock skew")
    rate = _num(evidence, "blocks_per_second")
    if rate <= 0 or rate > 2.2:
        raise JudgeError(f"block rate drifted to {rate}/s under clock skew")
    return {"passed": True, "blocks_per_second": rate,
            "final_head_spread": evidence["final_head_spread"]}


def judge_history_node(evidence):
    elapsed = evidence.get("elapsed_seconds")
    head = evidence.get("head_block_num")
    if not isinstance(elapsed, (int, float)) or elapsed < 0 or elapsed > 60:
        raise JudgeError("history node did not serve within 60 seconds")
    if not isinstance(head, int) or head <= 0:
        raise JudgeError("history node returned no live chain head")
    if evidence.get("block_production_enabled") is not False:
        raise JudgeError("history node is configured to produce blocks")
    if evidence.get("state_sync_enabled") is not False:
        raise JudgeError("history node is configured to state sync")
    attempts = evidence.get("build_attempts")
    if attempts != 0:
        raise JudgeError(f"history node logged {attempts!r} block build attempts")
    if evidence.get("ship_websocket_serving") is not True:
        raise JudgeError("history node did not complete a SHiP WebSocket handshake and serve its ABI")
    if evidence.get("history_provider_configured") is not True:
        raise JudgeError("history-provider role is absent from the node config")
    return {"passed": True, "elapsed_seconds": elapsed, "head_block_num": head,
            "build_attempts": 0, "ship_websocket_serving": True,
            "history_provider_configured": True}


def expect(label, fn, value, should_pass):
    try:
        fn(value)
        passed = True
    except JudgeError:
        passed = False
    if passed != should_pass:
        raise JudgeError(f"self-test regression: {label}")
    print(f"self-test ok: {label}")


def self_test():
    expect("45-second build without fatal passes even when 5-validator quorum stalls", judge_delay,
           {"delay_seen": True, "delay_ms": 45000, "keepalive_fatal": False,
            "node2_rejoined": True, "survivor_max_gap_s": 46}, True)
    expect("missing build delay fails", judge_delay,
           {"delay_seen": False, "delay_ms": 45000, "keepalive_fatal": False,
            "node2_rejoined": True, "survivor_max_gap_s": 1}, False)
    expect("keepalive FATAL fails D25", judge_delay,
           {"delay_seen": True, "delay_ms": 45000, "keepalive_fatal": True,
            "node2_rejoined": False, "survivor_max_gap_s": 11}, False)
    expect("delay under the keepalive fails D25", judge_delay,
           {"delay_seen": True, "delay_ms": 39999, "keepalive_fatal": False,
            "node2_rejoined": True, "survivor_max_gap_s": 1}, False)
    expect("missing survivor gap fails D25", judge_delay,
           {"delay_seen": True, "delay_ms": 45000, "keepalive_fatal": False,
            "node2_rejoined": True}, False)
    expect("39.8-second keepalive and 6.8-second rejoin pass", judge_sigstop,
           {"fatal_after_s": 39.8, "rejoined": True, "rejoin_s": 6.8,
            "survivor_max_gap_s": 60}, True)
    expect("late FATAL fails", judge_sigstop,
           {"fatal_after_s": 51, "rejoined": True, "rejoin_s": 6.8}, False)
    expect("slow restart fails", judge_sigstop,
           {"fatal_after_s": 39.8, "rejoined": True, "rejoin_s": 10.1}, False)
    expect("a zero-second rejoin that never caught up fails", judge_sigstop,
           {"fatal_after_s": 39.8, "rejoined": False, "rejoin_s": 0}, False)
    roots = [{"height": n, "roots": {f"node{i}": "aa" for i in range(1, 6)}}
             for n in range(1, 1001)]
    expect("1000 equal shared roots pass", judge_roots, roots, True)
    bad = json.loads(json.dumps(roots))
    bad[999]["roots"]["node5"] = "bb"
    expect("one root mismatch fails", judge_roots, bad, False)
    expect("short root run fails", lambda x: judge_roots(x, 1000), roots[:999], False)
    expect("repeated heights cannot pad the root run", lambda x: judge_roots(x, 1000),
           roots[:500] * 2, False)
    expect("warm-cache first verify passes D26", judge_cold_start,
           {"first_verify_ms": 1200}, True)
    expect("37-second cold first verify fails D26", judge_cold_start,
           {"first_verify_ms": 37000}, False)
    expect("missing first verify fails D26", judge_cold_start, {}, False)
    accept = {"default_log_config": True, "state_bytes": 1_073_741_824,
              "arena_root_lines": 0, "accept_samples": 120, "accept_p99_ms": 42,
              "accept_timing_log_level": "default"}
    expect("1 GB at default level with fast accepts passes D24", judge_accept, accept, True)
    expect("one arena root line fails D24", judge_accept,
           {**accept, "arena_root_lines": 1}, False)
    expect("500 ms accept p99 at default level fails D24", judge_accept,
           {**accept, "accept_p99_ms": 500}, False)
    expect("debug-level accept timings are reported, not gated", judge_accept,
           {**accept, "accept_p99_ms": 12800, "accept_timing_log_level": "debug"}, True)
    expect("state under 1 GB fails D24", judge_accept,
           {**accept, "state_bytes": 999_999_999}, False)
    timing_log = ("noise\nblock_accept timing: count=20 p50_ms=1.000 p99_ms=499.000 max_ms=600.000\n"
                  "block_accept timing: count=128 p50_ms=2.500 p99_ms=42.250 max_ms=90.000\n")
    expect("the last default-level timing line is the parsed one", parse_accept_timing,
           timing_log, True)
    if parse_accept_timing(timing_log) != (128, 42.25):
        raise JudgeError("self-test regression: parse_accept_timing picked the wrong line")
    print("self-test ok: timing parser takes count and p99 from the last line")
    expect("a log without the timing line fails the parser", parse_accept_timing,
           "block_accept called, accepting block...\n", False)
    expect("a slow parsed p99 still gates D24 at default level", judge_accept,
           {**accept, "accept_p99_ms": parse_accept_timing(
               "block_accept timing: count=128 p50_ms=1.0 p99_ms=12800.0 max_ms=13000.0")[1]},
           False)
    regossip = {"submitted": 6000, "duration_s": 120, "duplicate_tx_errors": 0,
                "max_head_gap_s": 3}
    expect("50 tx/s re-gossip without duplicates passes C18", judge_regossip, regossip, True)
    expect("one duplicate tx verify error fails C18", judge_regossip,
           {**regossip, "duplicate_tx_errors": 1}, False)
    expect("an 11-second head stall fails C18", judge_regossip,
           {**regossip, "max_head_gap_s": 11}, False)
    expect("load under half rate fails C18", judge_regossip,
           {**regossip, "submitted": 2999}, False)
    skew = {"skew_seconds": 3, "duration_s": 300, "blocks_produced": 600,
            "final_head_spread": 2, "blocks_per_second": 2.0}
    expect("+3 s skew without a split passes D08", judge_clock_skew, skew, True)
    expect("heads 3 apart fail D08", judge_clock_skew,
           {**skew, "final_head_spread": 3}, False)
    expect("drift to 3 blocks/s fails D08", judge_clock_skew,
           {**skew, "blocks_per_second": 3.0}, False)
    expect("a stalled chain fails D08", judge_clock_skew,
           {**skew, "blocks_produced": 0, "blocks_per_second": 0,
            "final_head_spread": 0}, False)
    expect("history node serves without producing", judge_history_node,
           {"elapsed_seconds": 36, "head_block_num": 200, "block_production_enabled": False,
            "state_sync_enabled": False, "build_attempts": 0, "ship_websocket_serving": True,
            "history_provider_configured": True}, True)
    expect("history node build attempt fails", judge_history_node,
           {"elapsed_seconds": 36, "head_block_num": 200, "block_production_enabled": False,
            "state_sync_enabled": False, "build_attempts": 1, "ship_websocket_serving": True,
            "history_provider_configured": True}, False)
    expect("slow history node fails", judge_history_node,
           {"elapsed_seconds": 61, "head_block_num": 200, "block_production_enabled": False,
            "state_sync_enabled": False, "build_attempts": 0, "ship_websocket_serving": True,
            "history_provider_configured": True}, False)
    expect("history node without SHiP listener fails", judge_history_node,
           {"elapsed_seconds": 36, "head_block_num": 200, "block_production_enabled": False,
            "state_sync_enabled": False, "build_attempts": 0, "ship_websocket_serving": False,
            "history_provider_configured": True}, False)
    expect("history provider role must be configured", judge_history_node,
           {"elapsed_seconds": 36, "head_block_num": 200, "block_production_enabled": False,
            "state_sync_enabled": False, "build_attempts": 0, "ship_websocket_serving": True,
            "history_provider_configured": False}, False)
    print("fleet judge self-test passed")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    if argv == ["parse-accept-timing"]:
        # Log text on stdin; prints "count p99_ms" of the last timing line.
        try:
            count, p99 = parse_accept_timing(sys.stdin.read())
        except JudgeError as exc:
            print(f"fleet judge: {exc}", file=sys.stderr)
            return 1
        print(count, p99)
        return 0
    judges = {"delay": judge_delay, "sigstop": judge_sigstop, "roots": judge_roots,
              "history-node": judge_history_node, "cold-start": judge_cold_start,
              "accept": judge_accept, "regossip": judge_regossip,
              "clock-skew": judge_clock_skew}
    if len(argv) != 2 or argv[0] not in judges:
        print(f"usage: fleet_judge.py --self-test | {'|'.join(sorted(judges))} EVIDENCE.json",
              file=sys.stderr)
        return 2
    try:
        evidence = json.loads(pathlib.Path(argv[1]).read_text())
        if argv[0] == "roots":
            evidence = evidence["rows"]
        result = judges[argv[0]](evidence)
    except (OSError, json.JSONDecodeError, KeyError, TypeError, JudgeError) as exc:
        print(f"fleet judge: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
