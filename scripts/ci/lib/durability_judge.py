#!/usr/bin/env python3
"""Verdicts for the PKG-6 durability checks in scripts/ci.

The shell scripts drive a real network and write down what they saw; deciding
whether that is a pass lives here, apart from the network, so that every rule
can be shown to go red on canned input without booting anything
(`durability_judge.py self-test`). A rule that has never been seen failing is
not evidence of anything.

Paul's numbers are quoted at each rule. Counts (0 lost acknowledged
transactions, 0 refusals to start, 0 empty windows) are exact. Timings are
upper bounds; where the bound is a CI budget and not Paul's measured number,
the text says so.

Subcommands (exit 0 = pass, 1 = fail, 3 = ran but proved nothing,
2 = usage or unreadable input):

  powercut ACKED_FILE AFTER_FILE MAX_RECOVERY_MS
      ACKED_FILE: "tx_id block_num" per line, one per transaction that the
        victim itself reported `included` in that block before the kill.
        That is the acknowledgement: a client was told the transaction is in
        the chain, so recovery may never un-tell it.
      AFTER_FILE: "tx_id peer_status victim_status victim_block_status" per
        line, read after the victim restarted and caught up. The transaction
        status cache is process-local, so `unknown` is allowed after restart;
        victim_block_status is derived from the recovered durable block at the
        acknowledged height. Legacy three-field rows use victim_status as the
        durable assertion. A summary line per cut is also required:
        "cut <n> recovery_ms=<ms> refusals=<n> caught_up=<0|1> head_before=<n> head_after=<n>"
      Rules: every acknowledged tx is `included` on a surviving peer and is
        still in the recovered victim's block history (0 lost, exact: Paul's power-cut work,
        matrix D10, is a refusal/loss count, never a rate); 0 refusals to
        start across all cuts (Paul: 0 of 230 cut points refused on pebbledb,
        99 of 155 on leveldb); every cut caught up with head_after >=
        head_before; recovery within MAX_RECOVERY_MS (a CI budget, not
        Paul's number).

  cutpoint FILE MIN_ACCEPTED_BLOCKS MIN_RANDOM_CUTS
      FILE lines: "accepted_blocks <n>" and one per replayed image:
        "cut <id> kind=<flush|fua|random> started=<0|1> refusal=<0|1>"
        " caught_up=<0|1> acked_lost=<n>"
      Rules (matrix D10, the true cut-point replay): at least
        MIN_ACCEPTED_BLOCKS accepted blocks were recorded (Paul: 200), every
        flush/FUA mark present was replayed plus at least MIN_RANDOM_CUTS
        random cuts, exactly 0 refusals to start across all images (Paul:
        0 of 230 on pebbledb, 99 of 155 on leveldb), exactly 0 acknowledged
        transactions lost, and every image restarted and caught up. No
        flush/FUA row at all is inconclusive: the recorder saw no barrier,
        so the interesting cuts were never exercised.

  validator-removal FILE EXPECTED_VALIDATORS MAX_REMOVAL_SEEN_MS
      FILE lines:
        "validators <before|after_removal|after_readd> <count> <victim 0|1>"
        "event <removal_issued|removal_seen_all|readd_issued|readd_seen_all> <t_ms>"
        "window <n> <fewest_blocks_made_by_any_surviving_validator>"
      Rules (matrix E03): the removal takes effect (victim gone, count drops
        by exactly one) and the re-add restores it; 0 empty 10 s windows
        while the removed node syncs (Paul: two syncs and a 233 s replay, 0
        empty windows, exact count); removal seen by every node within
        MAX_REMOVAL_SEEN_MS of issue (Paul measured 0.42 s on his hosts; the
        CI bound the workflow passes is a budget for a polling loop on a
        loaded 4-vCPU runner, not his number).

  invalid-config FILE
      FILE lines: "invalid_lines <n>", "serving <0|1>",
        "window <n> <fewest_blocks>". Rules (matrix D19): a node booted with
        empty_block_interval_ms=10 and log_level=bogus logs INVALID CHAIN
        CONFIG at least once, still serves at the default, and no 10 s
        window on any node is empty (exact 0).

  trace-windows TRACE_FILE WINDOW_MS
      TRACE_FILE: "t_ms head head ..." per sample (0 = no answer), the
      compat-cluster head-sampler format. Prints the fewest blocks any peer
      made in each closed window, one per line, so a shell script can copy
      them into a validator-removal record. A peer reading 0 at a window's
      end makes that window negative: an unreadable peer never passes one.

  self-test
"""

import sys


class Usage(Exception):
    pass


def read_rows(path):
    with open(path) as f:
        return [line.split() for line in f if line.strip() and not line.startswith("#")]


# ------------------------------------------------------------------ powercut


def judge_powercut(acked, after_rows, max_recovery_ms):
    """acked: {tx_id: block_num}. after_rows: raw token rows of AFTER_FILE.
    Returns (failures, inconclusive, notes)."""
    failures, notes = [], []
    final = {}
    cuts = []
    for parts in after_rows:
        if parts[0] == "cut":
            fields = {}
            for tok in parts[2:]:
                if "=" not in tok:
                    raise Usage(f"bad cut field {tok!r}; want key=value")
                k, v = tok.split("=", 1)
                fields[k] = int(v)
            cuts.append((parts[1], fields))
        elif len(parts) == 3:
            final[parts[0]] = (parts[1], parts[2], parts[2])
        elif len(parts) == 4:
            final[parts[0]] = (parts[1], parts[2], parts[3])
        else:
            raise Usage(f"bad after-recovery row: {' '.join(parts)!r}")

    lost = []
    for tx, block in acked.items():
        peer, victim_status, victim_block = final.get(tx, ("missing", "missing", "missing"))
        if peer != "included" or victim_block != "included":
            lost.append(
                f"tx {tx} was included in block {block} before the kill but after "
                f"recovery reads peer={peer}, victim_status={victim_status}, "
                f"victim_block={victim_block}: an acknowledged transaction was lost"
            )
    failures.extend(lost)
    notes.append(f"acknowledged transactions checked: {len(acked)}, lost: {len(lost)} (bound: exactly 0)")

    total_refusals = 0
    for name, f in cuts:
        for key in ("recovery_ms", "refusals", "caught_up", "head_before", "head_after"):
            if key not in f:
                raise Usage(f"cut {name} is missing {key}=")
        total_refusals += f["refusals"]
        if f["refusals"] != 0:
            failures.append(f"cut {name}: {f['refusals']} refusal line(s) at restart (bound: exactly 0; Paul: 0 of 230 on pebbledb)")
        if f["caught_up"] != 1:
            failures.append(f"cut {name}: the victim never caught up after the restart")
        if f["head_after"] < f["head_before"]:
            failures.append(f"cut {name}: recovered head {f['head_after']} is below the head at the kill {f['head_before']}")
        if f["recovery_ms"] > max_recovery_ms:
            failures.append(f"cut {name}: recovery took {f['recovery_ms']} ms, over the {max_recovery_ms} ms CI budget")
    notes.append(f"cuts judged: {len(cuts)}, total refusals: {total_refusals} (bound: exactly 0)")

    inconclusive = not acked or not cuts
    if not acked:
        failures.append("no transaction was acknowledged (included) before any kill: nothing was proved about loss")
    if not cuts:
        failures.append("no cut summary was recorded: nothing was proved about recovery")
    return failures, inconclusive, notes


# ------------------------------------------------------------- cut points


def judge_cutpoint(rows, min_accepted, min_random):
    """Returns (failures, inconclusive, notes)."""
    failures, notes = [], []
    accepted, cuts = None, []
    for parts in rows:
        if parts[:1] == ["accepted_blocks"] and len(parts) == 2:
            accepted = int(parts[1])
        elif parts[:1] == ["cut"] and len(parts) >= 3:
            fields = {}
            for tok in parts[2:]:
                if "=" not in tok:
                    raise Usage(f"bad cut field {tok!r}; want key=value")
                k, v = tok.split("=", 1)
                fields[k] = v
            cuts.append((parts[1], fields))
        else:
            raise Usage(f"bad cutpoint row: {' '.join(parts)!r}")
    if accepted is None or accepted < min_accepted:
        failures.append(f"recorded accepted_blocks={accepted}: fewer than the {min_accepted} required (Paul recorded 200)")
    kinds = [f.get("kind") for _, f in cuts]
    bad_kind = [k for k in kinds if k not in ("flush", "fua", "random")]
    if bad_kind:
        failures.append(f"cut(s) with unknown kind {bad_kind}: only flush/fua/random are replay points")
    random_cuts = kinds.count("random")
    barrier_cuts = kinds.count("flush") + kinds.count("fua")
    if random_cuts < min_random:
        failures.append(f"only {random_cuts} random cut(s) replayed, fewer than the {min_random} required")
    total_refusals = total_lost = 0
    for name, f in cuts:
        for key in ("started", "refusal", "caught_up", "acked_lost"):
            if key not in f:
                raise Usage(f"cut {name} is missing {key}=")
        total_refusals += int(f["refusal"])
        total_lost += int(f["acked_lost"])
        if int(f["refusal"]) != 0 or int(f["started"]) != 1:
            failures.append(f"cut {name} ({f.get('kind')}): the image refused to start (bound: exactly 0 refusals; Paul: 0 of 230 on pebbledb)")
        if int(f["acked_lost"]) != 0:
            failures.append(f"cut {name} ({f.get('kind')}): lost {f['acked_lost']} acknowledged transaction(s) (bound: exactly 0)")
        if int(f["caught_up"]) != 1:
            failures.append(f"cut {name} ({f.get('kind')}): the node never caught up after the restart")
    notes.append(f"accepted blocks recorded: {accepted}; cut images judged: {len(cuts)} (barrier {barrier_cuts}, random {random_cuts}); refusals: {total_refusals} (bound: exactly 0); acknowledged lost: {total_lost} (bound: exactly 0)")
    inconclusive = not cuts or barrier_cuts == 0
    if not cuts:
        failures.append("no cut image was replayed: nothing was proved")
    elif barrier_cuts == 0:
        failures.append("no flush/FUA cut was replayed: the recorder saw no barrier, so the interesting cuts were never exercised")
    return failures, inconclusive, notes


# ---------------------------------------------------------- validator removal


def judge_validator_removal(rows, expected, max_removal_seen_ms):
    """Returns (failures, inconclusive, notes)."""
    failures, notes = [], []
    phases, events, windows = {}, {}, []
    for parts in rows:
        if parts[0] == "validators" and len(parts) == 4:
            phases[parts[1]] = (int(parts[2]), int(parts[3]))
        elif parts[0] == "event" and len(parts) == 3:
            events[parts[1]] = int(parts[2])
        elif parts[0] == "window" and len(parts) == 3:
            windows.append((parts[1], int(parts[2])))
        else:
            raise Usage(f"bad validator-removal row: {' '.join(parts)!r}")

    for phase in ("before", "after_removal", "after_readd"):
        if phase not in phases:
            failures.append(f"no validators row for phase {phase!r} was recorded")
    if not failures:
        count, victim = phases["before"]
        if victim != 1 or count != expected:
            failures.append(f"before: victim present={victim} count={count}, want the victim in a set of {expected}")
        count, victim = phases["after_removal"]
        if victim != 0 or count != expected - 1:
            failures.append(
                f"the removal did not take effect: after_removal reads victim present={victim} "
                f"count={count}, want victim gone from a set of {expected - 1}"
            )
        count, victim = phases["after_readd"]
        if victim != 1 or count != expected:
            failures.append(f"the re-add did not take effect: after_readd reads victim present={victim} count={count}, want {expected}")

    empty = [n for n, fewest in windows if fewest < 1]
    if empty:
        failures.append(
            f"{len(empty)} of {len(windows)} window(s) empty while the removed node synced "
            f"(windows {', '.join(empty)}); bound is exactly 0 (Paul: 0 empty windows over two syncs and a 233 s replay)"
        )
    notes.append(f"windows judged: {len(windows)}, empty: {len(empty)} (bound: exactly 0)")

    for ev in ("removal_issued", "removal_seen_all"):
        if ev not in events:
            failures.append(f"no {ev} event was recorded")
    if "removal_issued" in events and "removal_seen_all" in events:
        seen_ms = events["removal_seen_all"] - events["removal_issued"]
        if seen_ms < 0:
            failures.append("removal_seen_all is stamped before removal_issued")
        elif seen_ms > max_removal_seen_ms:
            failures.append(
                f"the removal took {seen_ms} ms to be seen by every node, over the "
                f"{max_removal_seen_ms} ms CI budget (Paul measured 420 ms on his hosts)"
            )
        notes.append(f"removal seen by every node after {seen_ms} ms (Paul: 420 ms)")

    inconclusive = not windows
    if inconclusive:
        failures.append("no sync window closed while the removed node caught up: the 0-empty-windows rule judged nothing")
    return failures, inconclusive, notes


# ----------------------------------------------------------- invalid config


def judge_invalid_config(rows):
    """Returns (failures, inconclusive, notes)."""
    failures, notes = [], []
    invalid_lines, serving, windows = None, None, []
    for parts in rows:
        if parts[:1] == ["invalid_lines"] and len(parts) == 2:
            invalid_lines = int(parts[1])
        elif parts[:1] == ["serving"] and len(parts) == 2:
            serving = int(parts[1])
        elif parts[:1] == ["window"] and len(parts) == 3:
            windows.append((parts[1], int(parts[2])))
        else:
            raise Usage(f"bad invalid-config row: {' '.join(parts)!r}")
    if invalid_lines is None or invalid_lines < 1:
        failures.append("no INVALID CHAIN CONFIG line was logged for the bogus chain config")
    if serving != 1:
        failures.append("the node with the bogus chain config does not serve at the default")
    empty = [n for n, fewest in windows if fewest < 1]
    if empty:
        failures.append(f"{len(empty)} of {len(windows)} window(s) empty (bound: exactly 0)")
    notes.append(f"invalid_lines={invalid_lines} serving={serving} windows={len(windows)} empty={len(empty)}")
    inconclusive = not windows
    if inconclusive:
        failures.append("no window closed: the 0-empty-windows rule judged nothing")
    return failures, inconclusive, notes


# ------------------------------------------------------------- trace windows


def trace_windows(samples, window_ms):
    """samples: [(t_ms, [heads])]. Fewest blocks any peer made per closed
    window, in order. Same rule as scale-lib.sh's trace judging."""
    out = []
    if len(samples) < 2:
        return out
    width = len(samples[0][1])
    if width == 0 or any(len(h) != width for _, h in samples):
        raise Usage("the trace samples do not all have the same peers")
    start_t, start_heads = samples[0]
    for t, heads in samples[1:]:
        if t - start_t < window_ms:
            continue
        fewest = min((b - a) if (a > 0 and b > 0) else -1 for a, b in zip(start_heads, heads))
        out.append(fewest)
        start_t, start_heads = t, heads
    return out


# ----------------------------------------------------------------- self-test


def self_test():
    failures = []

    def check(what, cond):
        if cond:
            print(f"self-test ok: {what}")
        else:
            print(f"self-test FAIL: {what}", file=sys.stderr)
            failures.append(what)

    # Power cut: two acknowledged transactions, one clean cut.
    acked = {"txaaa": 101, "txbbb": 103}
    good = [
        ["txaaa", "included", "included"],
        ["txbbb", "included", "included"],
        ["cut", "1", "recovery_ms=8000", "refusals=0", "caught_up=1", "head_before=110", "head_after=125"],
    ]
    f, inc, _ = judge_powercut(acked, good, 120_000)
    check("powercut: acknowledged txs still included after a clean recovery passes", not f and not inc)
    cache_cleared = [
        ["txaaa", "included", "unknown", "included"],
        ["txbbb", "included", "unknown", "included"],
        *good[2:],
    ]
    f, inc, _ = judge_powercut(acked, cache_cleared, 120_000)
    check("powercut: a cleared status cache passes when recovered blocks prove inclusion", not f and not inc)
    block_missing = [
        ["txaaa", "included", "unknown", "missing"],
        ["txbbb", "included", "unknown", "included"],
        *good[2:],
    ]
    f, _, _ = judge_powercut(acked, block_missing, 120_000)
    check("powercut: a missing transaction from recovered block history fails", any("victim_block=missing" in x for x in f))
    lost = [["txaaa", "included", "unknown"], ["txbbb", "included", "included"]] + good[2:]
    f, _, _ = judge_powercut(acked, lost, 120_000)
    check("powercut: recovery that loses an acknowledged tx fails", any("acknowledged" in x for x in f))
    gone = [["txbbb", "included", "included"]] + good[2:]
    f, _, _ = judge_powercut(acked, gone, 120_000)
    check("powercut: an acknowledged tx missing from the after record fails as lost", any("txaaa" in x for x in f))
    refused = good[:2] + [["cut", "1", "recovery_ms=8000", "refusals=1", "caught_up=1", "head_before=110", "head_after=125"]]
    f, _, _ = judge_powercut(acked, refused, 120_000)
    check("powercut: one refusal to start fails (bound is exactly 0)", any("refusal" in x for x in f))
    slow = good[:2] + [["cut", "1", "recovery_ms=120001", "refusals=0", "caught_up=1", "head_before=110", "head_after=125"]]
    f, _, _ = judge_powercut(acked, slow, 120_000)
    check("powercut: recovery over the time bound fails", any("recovery took" in x for x in f))
    stuck = good[:2] + [["cut", "1", "recovery_ms=8000", "refusals=0", "caught_up=0", "head_before=110", "head_after=110"]]
    f, _, _ = judge_powercut(acked, stuck, 120_000)
    check("powercut: a victim that never catches up fails", any("never caught up" in x for x in f))
    rolled = good[:2] + [["cut", "1", "recovery_ms=8000", "refusals=0", "caught_up=1", "head_before=110", "head_after=99"]]
    f, _, _ = judge_powercut(acked, rolled, 120_000)
    check("powercut: a recovered head below the kill head fails", any("below the head" in x for x in f))
    f, inc, _ = judge_powercut({}, good, 120_000)
    check("powercut: no acknowledged tx is inconclusive, not a pass", inc and bool(f))

    # Validator removal (E03): 5 validators, removal seen in 400 ms, no
    # empty window while the removed node syncs, re-add restores the set.
    removal = [
        ["validators", "before", "5", "1"],
        ["event", "removal_issued", "100000"],
        ["event", "removal_seen_all", "100400"],
        ["validators", "after_removal", "4", "0"],
        ["window", "1", "7"], ["window", "2", "9"], ["window", "3", "8"],
        ["validators", "after_readd", "5", "1"],
    ]
    f, inc, _ = judge_validator_removal(removal, 5, 30_000)
    check("removal: takes effect, 0 empty windows, re-add restores: passes", not f and not inc)
    still = [r if r[:2] != ["validators", "after_removal"] else ["validators", "after_removal", "5", "1"] for r in removal]
    f, _, _ = judge_validator_removal(still, 5, 30_000)
    check("removal: a removal that does not take effect fails", any("did not take effect" in x for x in f))
    empty_win = [r if r[:2] != ["window", "2"] else ["window", "2", "0"] for r in removal]
    f, _, _ = judge_validator_removal(empty_win, 5, 30_000)
    check("removal: one empty window during the removed node's sync fails (bound is exactly 0)", any("empty" in x for x in f))
    slow_seen = [r if r[:2] != ["event", "removal_seen_all"] else ["event", "removal_seen_all", "131000"] for r in removal]
    f, _, _ = judge_validator_removal(slow_seen, 5, 30_000)
    check("removal: removal seen after the time bound fails", any("to be seen" in x for x in f))
    no_readd = [r if r[:2] != ["validators", "after_readd"] else ["validators", "after_readd", "4", "0"] for r in removal]
    f, _, _ = judge_validator_removal(no_readd, 5, 30_000)
    check("removal: a re-add that does not take effect fails", any("re-add" in x for x in f))
    no_windows = [r for r in removal if r[0] != "window"]
    f, inc, _ = judge_validator_removal(no_windows, 5, 30_000)
    check("removal: no closed sync window is inconclusive, not a pass", inc and bool(f))

    # Invalid chain config (D19).
    good_cfg = [["invalid_lines", "2"], ["serving", "1"], ["window", "1", "5"], ["window", "2", "6"]]
    f, inc, _ = judge_invalid_config(good_cfg)
    check("invalid-config: logged, serving, no empty window passes", not f and not inc)
    f, _, _ = judge_invalid_config([["invalid_lines", "0"], ["serving", "1"], ["window", "1", "5"]])
    check("invalid-config: no INVALID CHAIN CONFIG line fails", any("INVALID CHAIN CONFIG" in x for x in f))
    f, _, _ = judge_invalid_config([["invalid_lines", "1"], ["serving", "0"], ["window", "1", "5"]])
    check("invalid-config: a node that does not serve fails", any("does not serve" in x for x in f))
    f, _, _ = judge_invalid_config([["invalid_lines", "1"], ["serving", "1"], ["window", "1", "0"]])
    check("invalid-config: an empty window fails", any("empty" in x for x in f))

    # Cut-point replay (D10 true cuts): 200 accepted blocks recorded, every
    # flush/FUA mark plus random cuts, 0 refusals and 0 acknowledged lost.
    def cut(cid, kind, **over):
        f = {"started": "1", "refusal": "0", "caught_up": "1", "acked_lost": "0"}
        f.update({k: str(v) for k, v in over.items()})
        return ["cut", str(cid), f"kind={kind}"] + [f"{k}={v}" for k, v in f.items()]
    good_cuts = [["accepted_blocks", "200"], cut(1, "flush"), cut(2, "fua"), cut(3, "random"), cut(4, "random")]
    f, inc, _ = judge_cutpoint(good_cuts, 200, 2)
    check("cutpoint: 200 blocks, barrier + random cuts, 0 refusals/loss passes", not f and not inc)
    f, _, _ = judge_cutpoint([["accepted_blocks", "200"], cut(1, "flush"), cut(2, "random", acked_lost=1), cut(3, "random")], 200, 2)
    check("cutpoint: a cut losing an acknowledged tx fails", any("acknowledged" in x for x in f))
    f, _, _ = judge_cutpoint([["accepted_blocks", "200"], cut(1, "fua", refusal=1, started=0), cut(2, "random"), cut(3, "random")], 200, 2)
    check("cutpoint: refusal count > 0 fails (bound is exactly 0)", any("refused to start" in x for x in f))
    f, _, _ = judge_cutpoint([["accepted_blocks", "50"], cut(1, "flush"), cut(2, "random")], 200, 1)
    check("cutpoint: fewer than 200 recorded blocks fails", any("accepted_blocks" in x for x in f))
    f, _, _ = judge_cutpoint([["accepted_blocks", "200"], cut(1, "flush")], 200, 2)
    check("cutpoint: too few random cuts fails", any("random cut" in x for x in f))
    f, inc, _ = judge_cutpoint([["accepted_blocks", "200"], cut(1, "random"), cut(2, "random")], 200, 2)
    check("cutpoint: no flush/FUA cut is inconclusive, not a pass", inc and bool(f))

    # Trace windows: healthy peers vs one peer stuck from 4 s on.
    healthy = [(i * 1000, [10 + i, 10 + i]) for i in range(31)]
    check("trace-windows: a healthy trace closes three 10 s windows of 10 blocks",
          trace_windows(healthy, 10_000) == [10, 10, 10])
    stuck_trace = [(i * 1000, [10 + i, 10 + min(i, 4)]) for i in range(31)]
    check("trace-windows: a stuck peer reads as an empty window",
          trace_windows(stuck_trace, 10_000)[-1] == 0)
    silent = [(i * 1000, [10 + i, 0 if i > 5 else 10 + i]) for i in range(31)]
    check("trace-windows: an unreadable peer can never pass a window",
          min(trace_windows(silent, 10_000)) < 0)

    if failures:
        print(f"self-test: {len(failures)} failure(s)", file=sys.stderr)
        return 1
    print("self-test passed")
    return 0


# ---------------------------------------------------------------------- main


def main(argv):
    if not argv:
        raise Usage(__doc__)
    cmd, args = argv[0], argv[1:]
    if cmd == "self-test":
        return self_test()
    if cmd == "powercut" and len(args) == 3:
        acked = {}
        for parts in read_rows(args[0]):
            if len(parts) != 2:
                raise Usage(f"bad acknowledged row: {' '.join(parts)!r}")
            acked[parts[0]] = int(parts[1])
        failures, inconclusive, notes = judge_powercut(acked, read_rows(args[1]), int(args[2]))
        for n in notes:
            print(f"powercut: {n}")
        for f in failures:
            print(f"powercut: FAIL: {f}", file=sys.stderr)
        return 3 if inconclusive else (1 if failures else 0)
    if cmd == "cutpoint" and len(args) == 3:
        failures, inconclusive, notes = judge_cutpoint(read_rows(args[0]), int(args[1]), int(args[2]))
        for n in notes:
            print(f"cutpoint: {n}")
        for f in failures:
            print(f"cutpoint: FAIL: {f}", file=sys.stderr)
        return 3 if inconclusive else (1 if failures else 0)
    if cmd == "validator-removal" and len(args) == 3:
        failures, inconclusive, notes = judge_validator_removal(read_rows(args[0]), int(args[1]), int(args[2]))
        for n in notes:
            print(f"validator-removal: {n}")
        for f in failures:
            print(f"validator-removal: FAIL: {f}", file=sys.stderr)
        return 3 if inconclusive else (1 if failures else 0)
    if cmd == "invalid-config" and len(args) == 1:
        failures, inconclusive, notes = judge_invalid_config(read_rows(args[0]))
        for n in notes:
            print(f"invalid-config: {n}")
        for f in failures:
            print(f"invalid-config: FAIL: {f}", file=sys.stderr)
        return 3 if inconclusive else (1 if failures else 0)
    if cmd == "trace-windows" and len(args) == 2:
        samples = [(int(p[0]), [int(x) for x in p[1:]]) for p in read_rows(args[0])]
        for fewest in trace_windows(samples, int(args[1])):
            print(fewest)
        return 0
    raise Usage(f"bad arguments for {cmd!r}\n\n{__doc__}")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Usage as error:
        print(f"durability_judge: {error}", file=sys.stderr)
        sys.exit(2)
