#!/usr/bin/env python3
"""Verdict for the F03 idle-cost measurement taken by heartbeat-timing.sh.

Separate from compat_judge.py's gap rules on purpose: the heartbeat *rate*
rules live there (see `judge_heartbeat_profile`, the F02 envelopes), this
only judges what an idle heartbeat costs in bytes.

Subcommands (exit 0 = pass, 1 = fail, 3 = proved nothing, 2 = usage):

  idle-cost FILE
      FILE: one row, "interval_ms bytes_before bytes_after elapsed_s".
      The bytes are the sum of node1's append-only history files
      (block_log*, chain_state_log*, trace logs) around the idle window: a
      proxy for Paul's history-node bytes/hour, named as a proxy here and in
      the script, never as his measurement.
      Rule at 500 ms: <= 2x Paul's 7.86 MB/h, i.e. 15.72 MB/h (his absolute
      timing/cost numbers are used as upper bounds with a 2x margin).
      At other settings the rate is reported, not judged: Paul measured the
      default at 0.71 MB/h but no budget is set for it in the backlog.
      A window too short or a size that shrank is inconclusive, not a pass:
      compaction can shrink a store, and a shrinking proxy proves nothing.

  self-test
"""

import sys

PAUL_MB_PER_H_AT_500 = 7.86
MIN_ELAPSED_S = 30


class Usage(Exception):
    pass


def judge_idle_cost(interval_ms, before, after, elapsed_s):
    """Returns (mb_per_h, failures, inconclusive)."""
    if elapsed_s < MIN_ELAPSED_S:
        return None, [f"only {elapsed_s} s elapsed: too short to rate idle cost (need {MIN_ELAPSED_S} s)"], True
    if after < before:
        return None, [f"history bytes shrank from {before} to {after} (compaction?): the proxy proves nothing"], True
    mb_per_h = (after - before) / 1_000_000.0 / (elapsed_s / 3600.0)
    failures = []
    if interval_ms == 500 and mb_per_h > 2 * PAUL_MB_PER_H_AT_500:
        failures.append(
            f"idle heartbeat at 500 ms wrote {mb_per_h:.2f} MB/h of history, over the "
            f"{2 * PAUL_MB_PER_H_AT_500:.2f} MB/h bound (2x Paul's measured {PAUL_MB_PER_H_AT_500} MB/h)"
        )
    return mb_per_h, failures, False


def self_test():
    failures = []

    def check(what, cond):
        if cond:
            print(f"self-test ok: {what}")
        else:
            print(f"self-test FAIL: {what}", file=sys.stderr)
            failures.append(what)

    # Paul's own rate: 7.86 MB in one hour at 500 ms.
    rate, f, inc = judge_idle_cost(500, 0, 7_860_000, 3600)
    check("idle-cost: Paul's measured 7.86 MB/h at 500 ms passes", not f and not inc and abs(rate - 7.86) < 0.01)
    _, f, _ = judge_idle_cost(500, 0, 15_720_000, 3600)
    check("idle-cost: exactly 2x Paul's rate still passes (upper bound)", not f)
    _, f, _ = judge_idle_cost(500, 0, 20_000_000, 3600)
    check("idle-cost: over 2x Paul's rate at 500 ms fails", bool(f))
    # The same bytes over Paul's 600 s window rate 6x higher and must fail:
    # scaling by window length is checked, not just totals.
    _, f, _ = judge_idle_cost(500, 1_000_000, 4_000_000, 600)
    check("idle-cost: 3 MB in 600 s (18 MB/h) at 500 ms fails", bool(f))
    _, f, _ = judge_idle_cost(5000, 0, 20_000_000, 3600)
    check("idle-cost: other settings are reported, not judged", not f)
    _, f, inc = judge_idle_cost(500, 5_000_000, 4_000_000, 3600)
    check("idle-cost: shrinking history is inconclusive, not a pass", inc and bool(f))
    _, f, inc = judge_idle_cost(500, 0, 10_000, 10)
    check("idle-cost: a 10 s window is inconclusive, not a pass", inc and bool(f))

    if failures:
        print(f"self-test: {len(failures)} failure(s)", file=sys.stderr)
        return 1
    print("self-test passed")
    return 0


def main(argv):
    if not argv:
        raise Usage(__doc__)
    cmd, args = argv[0], argv[1:]
    if cmd == "self-test":
        return self_test()
    if cmd == "idle-cost" and len(args) == 1:
        with open(args[0]) as fh:
            rows = [line.split() for line in fh if line.strip() and not line.startswith("#")]
        if len(rows) != 1 or len(rows[0]) != 4:
            raise Usage("idle-cost wants one row: interval_ms bytes_before bytes_after elapsed_s")
        interval, before, after, elapsed = (int(x) for x in rows[0])
        rate, failures, inconclusive = judge_idle_cost(interval, before, after, elapsed)
        if rate is not None:
            print(
                f"idle-cost: {rate:.2f} MB/h of history at {interval} ms over {elapsed} s "
                f"(Paul at 500 ms: {PAUL_MB_PER_H_AT_500} MB/h; bound {2 * PAUL_MB_PER_H_AT_500:.2f} MB/h)"
            )
        for f in failures:
            print(f"idle-cost: FAIL: {f}", file=sys.stderr)
        return 3 if inconclusive else (1 if failures else 0)
    raise Usage(f"bad arguments for {cmd!r}\n\n{__doc__}")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Usage as error:
        print(f"timing_judge: {error}", file=sys.stderr)
        sys.exit(2)
