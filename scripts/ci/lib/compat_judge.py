#!/usr/bin/env python3
"""Verdicts for the compat-and-timing checks in scripts/ci.

The shell scripts drive a real network and write down what they saw (block
timestamps, transaction statuses, head samples, sidecar bytes). Deciding
whether that is a pass lives here, apart from the network, so that every rule
can be shown to go red on canned input without booting anything
(`compat_judge.py self-test`). A rule that has never been seen failing is not
evidence of anything.

Subcommands (all read files the shell wrote; exit 0 = pass, 1 = fail,
3 = ran but proved nothing, 2 = usage or unreadable input):

  pub-k1 HEX33                  PUB_K1_ text of a compressed public key
  tapos HEAD_NUM HEAD_ID        "ref_block_num ref_block_prefix"
  ts-ms TIMESTAMP               block timestamp text -> epoch milliseconds
  sha256 FILE                   hex digest (sha256sum is not on macOS)
  heartbeat INTERVAL_MS FILE [ROW_JSON_OUT]
                                FILE: "block_num timestamp" per line
  heartbeat-table ROW_JSON...   the table Paul's report used
  status-sequence EXPIRATION_MS FILE
                                FILE: "wall_ms status block_num block_ts_ms"
  status-sequence-sync EXPIRATION_MS FILE
                                state-sync path: unknown/admitted is inconclusive
  stall FILE WINDOW_S MIN_BLOCKS GRACE_S
                                FILE: "t_ms head head ..." (0 = no answer)
  sidecar-inspect FILE          JSON description of a checksum sidecar
  sidecar-damage FILE KIND      stray3 | flip-record | torn | bad-header
  upgrade-summaries FILE        D18: "node <n> warnings=<n> old_present=<0|1> serving=<0|1>"
                                per restarted process: exactly one PVMSUM02/03
                                deleted-summary warning, old summary deleted
  v4-refusal FILE               B19: a previous build's log on v4-activated
                                data: must refuse (protocol version not
                                supported) and never serve
  failed-polls FILE [MAX_PCT]   E10: MetalGo /ext/metrics text; failed polls
                                <= MAX_PCT percent of polls (default 2)
  summary-rate FILE             E11: epoch-ms timestamps of summary log
                                lines, one per line; <= 1 per 10 s window
  self-test
"""

import datetime
import hashlib
import json
import math
import os
import sys
import tempfile

SLOT_MS = 500

# The chain-state checksum sidecar, as crates/pulsevm_core/src/chain/
# state_history/log.rs writes it: an 8-byte header, then 60-byte records of
# block (4) + position (8) + size (8) + SHA-256 of the payload (32) + the first
# 8 bytes of SHA-256 over those 52 bytes. Builds up to a552c519 wrote the same
# 52 bytes with no header and no self-check.
SIDECAR_HEADER = b"PVSHSUM2"
SIDECAR_BODY = 52
SIDECAR_RECORD = 60
OLD_SIDECAR_RECORD = 52
SIDECAR_WINDOW = 256

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


class Usage(Exception):
    pass


# ---------------------------------------------------------------- helpers


def b58encode(raw):
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    pad = len(raw) - len(raw.lstrip(b"\0"))
    return "1" * pad + out


def pub_k1(hex33):
    raw = bytes.fromhex(hex33)
    if len(raw) != 33 or raw[0] not in (2, 3):
        raise Usage("expected a 33-byte compressed key in hex")
    check = hashlib.new("ripemd160", raw + b"K1").digest()[:4]
    return "PUB_K1_" + b58encode(raw + check)


def tapos(head_num, head_id):
    raw = bytes.fromhex(head_id)
    if len(raw) != 32:
        raise Usage("head id must be 32 bytes of hex")
    return int(head_num) & 0xFFFF, int.from_bytes(raw[8:12], "little")


def ts_ms(text):
    """Block and head timestamps come as "2026-12-03T10:00:00.500" (UTC, no
    zone); accept a trailing Z or an explicit zone as well."""
    text = text.strip()
    if text.endswith("Z"):
        text = text[:-1]
    stamp = datetime.datetime.fromisoformat(text)
    if stamp.tzinfo is None:
        stamp = stamp.replace(tzinfo=datetime.timezone.utc)
    return int(round(stamp.timestamp() * 1000))


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_rows(path):
    with open(path) as f:
        return [line.split() for line in f if line.strip() and not line.startswith("#")]


# ---------------------------------------------------------------- heartbeat


def heartbeat_limits(interval_ms, strict, jitter_ms):
    """What an idle chain at this setting may do.

    The builder counts the interval in whole 500 ms slots from the parent and
    the timer asks once the parent is old enough, so an idle gap should be the
    interval rounded up to a slot, plus at most one slot. `strict` is that,
    plus `jitter_ms` for a loaded CI runner. Without it the check tolerates
    the behaviour from before the heartbeat followed its parent (a refused
    early build cost a whole second interval, so 2x the setting), and only
    catches something worse than the known bug."""
    eff = math.ceil(interval_ms / SLOT_MS) * SLOT_MS
    if strict:
        max_gap = eff + SLOT_MS + jitter_ms
        min_rate = 60000.0 / max_gap
        # An idle chain must not run faster than its setting either: that is
        # the heartbeat firing early, which the builder should have refused.
        min_gap = eff
        max_rate = 60000.0 / eff * 1.05
    else:
        max_gap = 2 * eff + SLOT_MS + jitter_ms
        min_rate = 60000.0 / max_gap
        min_gap = None
        max_rate = None
    return {
        "interval_ms": interval_ms,
        "effective_ms": eff,
        "max_gap_ms": max_gap,
        "min_gap_ms": min_gap,
        "min_blocks_per_min": min_rate,
        "max_blocks_per_min": max_rate,
        "strict": strict,
    }


def judge_heartbeat(interval_ms, rows, strict, jitter_ms, min_gaps=5):
    """rows: [(block_num, ts_ms)]. Returns (row, failures, inconclusive)."""
    limits = heartbeat_limits(interval_ms, strict, jitter_ms)
    rows = sorted(rows)
    failures = []
    nums = [n for n, _ in rows]
    for a, b in zip(nums, nums[1:]):
        if b != a + 1:
            failures.append(f"block {a + 1} was not read (got {a} then {b}); a gap in the record is not a gap in the chain")
    gaps = [t2 - t1 for (_, t1), (_, t2) in zip(rows, rows[1:])]
    row = {
        "setting_ms": interval_ms,
        "blocks": len(rows),
        "gaps": len(gaps),
        "span_s": round((rows[-1][1] - rows[0][1]) / 1000.0, 1) if len(rows) > 1 else 0.0,
        "blocks_per_min": None,
        "min_gap_ms": min(gaps) if gaps else None,
        "max_gap_ms": max(gaps) if gaps else None,
        "limits": limits,
        "verdict": None,
    }
    if len(gaps) < min_gaps:
        row["verdict"] = "inconclusive"
        return row, failures + [f"only {len(gaps)} gaps measured (need {min_gaps}): this proves nothing about the heartbeat"], True
    span_ms = rows[-1][1] - rows[0][1]
    rate = len(gaps) / (span_ms / 60000.0) if span_ms > 0 else float("inf")
    row["blocks_per_min"] = round(rate, 2)
    if any(g <= 0 for g in gaps):
        failures.append("two consecutive blocks carry the same or a falling timestamp")
    if row["max_gap_ms"] > limits["max_gap_ms"]:
        worst = max(range(len(gaps)), key=lambda i: gaps[i])
        failures.append(
            f"idle gap of {gaps[worst]} ms after block {rows[worst][0]} exceeds {limits['max_gap_ms']} ms "
            f"(setting {interval_ms} ms{' + one slot + jitter' if strict else ', tolerating the known 2x'})"
        )
    if limits["min_gap_ms"] is not None and row["min_gap_ms"] < limits["min_gap_ms"]:
        failures.append(
            f"an idle gap of {row['min_gap_ms']} ms is shorter than the setting ({limits['min_gap_ms']} ms): "
            "empty blocks are being made faster than configured"
        )
    if rate < limits["min_blocks_per_min"]:
        failures.append(f"{rate:.2f} blocks/min is below {limits['min_blocks_per_min']:.2f}")
    if limits["max_blocks_per_min"] is not None and rate > limits["max_blocks_per_min"]:
        failures.append(f"{rate:.2f} blocks/min is above {limits['max_blocks_per_min']:.2f}")
    row["verdict"] = "FAIL" if failures else "ok"
    return row, failures, False


def judge_heartbeat_profile(interval_ms, rows, min_gaps=5):
    """Apply the F02 thresholds from Paul's measured matrix.

    The strict generic budget is intentionally not used for 5 s: its 6.5 s
    maximum would reject Paul's measured 9.5 s gap. The profile keeps his
    count/rate bounds and uses only the 2x envelope he requested at 60 s.
    """
    rows = sorted(rows)
    gaps = [t2 - t1 for (_, t1), (_, t2) in zip(rows, rows[1:])]
    if interval_ms not in (500, 5000, 60000, "mixed"):
        raise Usage("Paul heartbeat profile supports 500, 5000, 60000, or mixed")
    for (a, _), (b, _) in zip(rows, rows[1:]):
        if b != a + 1:
            raise Usage(f"block {a + 1} was not read (got {a} then {b})")
    span_ms = rows[-1][1] - rows[0][1] if len(rows) > 1 else 0
    rate = (len(gaps) / (span_ms / 60000.0)) if span_ms > 0 else 0.0
    row = {
        "setting_ms": interval_ms,
        "blocks": len(rows),
        "gaps": len(gaps),
        "span_s": round(span_ms / 1000.0, 1),
        "blocks_per_min": round(rate, 2),
        "min_gap_ms": min(gaps) if gaps else None,
        "max_gap_ms": max(gaps) if gaps else None,
        "limits": {
            "profile": "paul-f02",
            "min_gaps": min_gaps,
            "max_gap_ms": {500: 1000, 5000: 9999, 60000: 122000, "mixed": 15000}[interval_ms],
            "min_gap_ms": None,
            "min_blocks_per_min": {500: 110.0, 5000: 9.0, 60000: None, "mixed": None}[interval_ms],
            "max_blocks_per_min": None,
            "strict": False,
        },
        "verdict": None,
    }
    failures = []
    if len(gaps) < min_gaps:
        failures.append(f"only {len(gaps)} gaps measured (need {min_gaps}): this proves nothing about the heartbeat")
    if interval_ms == "mixed":
        if gaps and max(gaps) > 15000:
            failures.append(f"maximum mixed-profile gap {max(gaps)} ms exceeds the 15 s bound")
    elif interval_ms == 500:
        if rate < 110:
            failures.append(f"{rate:.2f} blocks/min is below Paul's 110/min lower bound")
        if gaps and max(gaps) > 1000:
            failures.append(f"maximum gap {max(gaps)} ms exceeds Paul's 1.0 s bound")
    elif interval_ms == 5000:
        if rate < 9:
            failures.append(f"{rate:.2f} blocks/min is below Paul's 9/min lower bound")
        if gaps and max(gaps) >= 10000:
            failures.append(f"maximum gap {max(gaps)} ms reaches Paul's strict 10 s ceiling")
    else:
        long_gaps = sum(gap > 90000 for gap in gaps)
        if gaps and max(gaps) > 122000:
            failures.append(f"maximum gap {max(gaps)} ms exceeds 2x the interval plus 2 s")
        if long_gaps > 1:
            failures.append(f"{long_gaps} gaps exceeded 1.5x the interval; at most one is allowed")
    row["verdict"] = "FAIL" if failures else "ok"
    return row, failures, len(gaps) < min_gaps


def heartbeat_table(rows):
    lines = [
        "| setting (ms) | blocks/min | min gap (s) | max gap (s) | allowed max gap (s) | strict | verdict |",
        "|---:|---:|---:|---:|---:|:---:|:---|",
    ]
    for r in sorted(rows, key=lambda r: str(r["setting_ms"])):
        def s(ms):
            return "-" if ms is None else f"{ms / 1000:.1f}"
        lines.append(
            f"| {r['setting_ms']} | {r['blocks_per_min'] if r['blocks_per_min'] is not None else '-'} "
            f"| {s(r['min_gap_ms'])} | {s(r['max_gap_ms'])} | {s(r['limits']['max_gap_ms'])} "
            f"| {'yes' if r['limits']['strict'] else 'no'} | {r['verdict']} |"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------- statuses


def judge_status_sequence(expiration_ms, samples):
    """samples: [(wall_ms, status, block_num or None, block_ts_ms or None)] in
    poll order. Returns (failures, exercised, notes).

    The rule Paul's case is about: once a node has said `expired` it must
    never later say `included`, because a client re-signs on `expired` and
    then pays twice. `expired` is only allowed once the accepted head has
    reached the expiration, so it can never come before the expiration by
    wall clock either. An `included` that later turns into anything else is a
    final status changing and fails too.

    `exercised` says whether this run actually built the dangerous case: an
    inclusion in a block stamped before the expiration that this node only
    accepted after the expiration had passed by wall clock, with at least one
    poll in between. Without that, a pass says nothing."""
    failures = []
    notes = []
    seen_expired_at = None
    seen_included = None
    for i, (wall, status, block, block_ts) in enumerate(samples):
        if status == "expired":
            if wall < expiration_ms:
                failures.append(f"poll {i}: expired at wall {wall}, before the expiration {expiration_ms}")
            if seen_included is not None:
                failures.append(f"poll {i}: expired after poll {seen_included[0]} said included in block {seen_included[2]}")
            if seen_expired_at is None:
                seen_expired_at = (i, wall)
        elif status == "included":
            if seen_expired_at is not None:
                failures.append(
                    f"poll {i}: included in block {block} after poll {seen_expired_at[0]} said expired "
                    f"(a client that re-signed on expired has now paid twice)"
                )
            if seen_included is None:
                seen_included = (i, wall, block, block_ts)
            elif block != seen_included[2]:
                notes.append(f"poll {i}: inclusion moved from block {seen_included[2]} to {block}")
        elif status in ("admitted", "unknown", "error"):
            if seen_included is not None and status == "admitted":
                failures.append(f"poll {i}: admitted again after being included in block {seen_included[2]}")
        else:
            notes.append(f"poll {i}: status {status!r}")
    exercised = False
    if seen_included is None:
        notes.append("never included: the block carrying it was not built before the expiration")
    else:
        _, inc_wall, inc_block, inc_ts = seen_included
        waited = any(
            s == "admitted" and w > expiration_ms for (w, s, _, _) in samples if w < inc_wall
        )
        if inc_ts is None:
            notes.append(f"block {inc_block}'s timestamp was not read")
        elif inc_ts > expiration_ms:
            failures.append(f"included in block {inc_block} stamped {inc_ts}, after the expiration {expiration_ms}")
        elif inc_wall <= expiration_ms:
            notes.append("the inclusion was seen before the expiration passed: the block was not slow")
        elif not waited:
            notes.append("no poll fell between the expiration and the inclusion")
        else:
            exercised = True
    return failures, exercised, notes


def judge_status_sequence_sync(expiration_ms, samples):
    """Judge a transaction crossing the state-sync boundary.

    A syncing node may return 503 while bootstrapping, then `unknown` after
    installing a snapshot because it intentionally forgets admissions from
    blocks it skipped. Here `error` means the target RPC did not answer during
    bootstrap; the shell harness must separately prove that the target applied
    a snapshot before invoking this judge. Count the case as exercised only
    when a pre-expiry inclusion is first observed after expiration and the
    target either answered inconclusively (`unknown`/`admitted`) or was
    unavailable (`error`) after expiration before that inclusion. An
    `expired` -> `included` sequence is always a failure, as in the ordinary
    status judge. This does not claim an `unknown` answer was observable while
    the target's RPC was unavailable.
    """
    failures, _, notes = judge_status_sequence(expiration_ms, samples)
    if failures:
        return failures, False, notes
    included = next((sample for sample in samples if sample[1] == "included"), None)
    if included is None:
        return failures, False, notes + ["never included: no state-sync inclusion was observed"]
    inc_wall, _, inc_block, inc_ts = included
    if inc_ts is None:
        return failures, False, notes + [f"block {inc_block}'s timestamp was not read"]
    if inc_ts > expiration_ms:
        return failures, False, notes + [f"block {inc_block} was not stamped before expiration"]
    if inc_wall <= expiration_ms:
        return failures, False, notes + ["the inclusion was observed before expiration passed"]
    waited = any(
        status in ("unknown", "admitted", "error") and expiration_ms < wall < inc_wall
        for wall, status, _, _ in samples
    )
    if not waited:
        return failures, False, notes + ["no inconclusive status was observed between expiration and inclusion"]
    return failures, True, notes + [
        "syncing node stayed inconclusive after wall-clock expiration until it observed the pre-expiry inclusion"
    ]


# ---------------------------------------------------------------- stall


def judge_stall(samples, window_s, min_blocks, grace_s):
    """samples: [(t_ms, [heads])], one column per surviving validator.
    Every window of `window_s` after the grace period must show at least
    `min_blocks` new blocks on every survivor. A survivor that does not answer
    (head 0) counts as no blocks: it is a second affected node, which is
    exactly what this check is for. Returns (failures, judged, lines)."""
    failures, lines = [], []
    if len(samples) < 2:
        return ["fewer than two samples were taken"], 0, lines
    width = len(samples[0][1])
    if width == 0 or any(len(h) != width for _, h in samples):
        return ["the samples do not all have the same survivors"], 0, lines
    t0 = samples[0][0]
    window_ms = int(window_s * 1000)
    judged = 0
    start = samples[0]
    boundary = t0 + window_ms
    index = 1
    window = 1
    while index < len(samples):
        t, heads = samples[index]
        if t < boundary:
            index += 1
            continue
        made = []
        for a, b in zip(start[1], heads):
            made.append(0 if a <= 0 or b <= 0 else b - a)
        fewest = min(made)
        in_grace = (start[0] - t0) < grace_s * 1000
        tag = "grace" if in_grace else f"need {min_blocks}"
        lines.append(f"window {window} ({(start[0] - t0) / 1000:.0f}-{(t - t0) / 1000:.0f} s): fewest blocks on a survivor {fewest} ({tag})")
        if not in_grace:
            judged += 1
            if fewest < min_blocks:
                failures.append(
                    f"window {window}: a surviving validator made {fewest} block(s) in {window_s} s "
                    f"(heads {start[1]} -> {heads})"
                )
        start = samples[index]
        boundary = t + window_ms
        window += 1
        index += 1
    return failures, judged, lines


# ---------------------------------------------------------------- sidecar


def record_ok(record):
    return hashlib.sha256(record[:SIDECAR_BODY]).digest()[:8] == record[SIDECAR_BODY:SIDECAR_RECORD]


def make_record(block, pos, size, digest):
    body = block.to_bytes(4, "little") + pos.to_bytes(8, "little") + size.to_bytes(8, "little") + digest
    return body + hashlib.sha256(body).digest()[:8]


def inspect_sidecar(data):
    """Classify sidecar bytes the way the node does, without trusting it:
    the node's own classification is what is under test."""
    n = len(data)
    if n == 0:
        return {"state": "empty", "len": 0}
    if data[:8] != SIDECAR_HEADER:
        if n % OLD_SIDECAR_RECORD == 0:
            whole = (n - 8) // SIDECAR_RECORD if n >= 8 else 0
            looks_current = any(record_ok(data[8 + i * SIDECAR_RECORD: 8 + (i + 1) * SIDECAR_RECORD]) for i in range(min(whole, SIDECAR_WINDOW)))
            if not looks_current:
                return {"state": "old-format", "len": n, "records": n // OLD_SIDECAR_RECORD}
        return {"state": "bad-header", "len": n}
    whole = (n - 8) // SIDECAR_RECORD
    tail = (n - 8) % SIDECAR_RECORD
    first = max(0, whole - SIDECAR_WINDOW)
    bad = [8 + i * SIDECAR_RECORD for i in range(first, whole)
           if not record_ok(data[8 + i * SIDECAR_RECORD: 8 + (i + 1) * SIDECAR_RECORD])]
    return {
        "state": "current",
        "len": n,
        "records": whole,
        "tail": tail,
        "bad_records": bad,
        "on_grid": tail == 0,
    }


def damage_sidecar(data, kind):
    """Returns (new bytes, description). Only damage a current-format file
    with at least one whole record: anything else would not be the case the
    check claims to test."""
    info = inspect_sidecar(data)
    if info["state"] != "current" or info["records"] < 1 or info["tail"] or info["bad_records"]:
        raise Usage(f"refusing to damage a sidecar that is not clean to begin with: {info}")
    data = bytearray(data)
    last = 8 + (info["records"] - 1) * SIDECAR_RECORD
    if kind == "stray3":
        data += b"\xab\xab\xab"
        return bytes(data), "appended 3 stray bytes after the last whole record"
    if kind == "flip-record":
        at = last + 30  # inside the payload digest of the newest whole record
        data[at] ^= 0x40
        return bytes(data), f"flipped one bit of byte {at} (payload digest of the newest record)"
    if kind == "torn":
        cut = 17
        del data[len(data) - cut:]
        return bytes(data), f"cut the last {cut} bytes, leaving a partial record of {SIDECAR_RECORD - cut} bytes"
    if kind == "bad-header":
        data[0] ^= 0x01
        return bytes(data), "flipped one bit of the format header"
    raise Usage(f"unknown damage {kind!r}")


# ------------------------------------------------- upgrade / polls / logs


def judge_upgrade_summaries(rows):
    """Rows: ["node", n, "warnings=<n>", "old_present=<0|1>", "serving=<0|1>"].
    D18: a restarted process that found an older-format (PVMSUM02) summary
    says so exactly once (the summary_store deletion line names both
    formats), deletes the old summary, and serves. Two warnings from one
    process, a surviving old summary, or a node that does not serve all
    fail. Returns (failures, inconclusive, notes)."""
    failures, notes = [], []
    seen = 0
    for parts in rows:
        if parts[:1] != ["node"] or len(parts) < 3:
            raise Usage(f"bad upgrade-summaries row: {' '.join(parts)!r}")
        fields = {}
        for tok in parts[2:]:
            if "=" not in tok:
                raise Usage(f"bad upgrade-summaries field {tok!r}")
            k, v = tok.split("=", 1)
            fields[k] = int(v)
        for key in ("warnings", "old_present", "serving"):
            if key not in fields:
                raise Usage(f"node {parts[1]} is missing {key}=")
        seen += 1
        if fields["warnings"] != 1:
            failures.append(f"node {parts[1]}: {fields['warnings']} PVMSUM02/03 deleted-summary warning(s) in one process (bound: exactly 1)")
        if fields["old_present"] != 0:
            failures.append(f"node {parts[1]}: the older-format summary is still present after the restart (it must be deleted)")
        if fields["serving"] != 1:
            failures.append(f"node {parts[1]}: does not serve after deleting the older-format summary")
    notes.append(f"restarted processes judged: {seen}")
    if seen == 0:
        failures.append("no restarted process was recorded: nothing was proved")
    return failures, seen == 0, notes


def judge_v4_refusal(text):
    """B19: the previous build, started on data whose chain has activated a
    protocol version it does not support (v4), must refuse -- a log line
    tying the protocol version to not-supported/refusing -- and must never
    serve. Serving markers are the RPC-ready / head-advancing lines the
    harness records. Returns (failures, inconclusive, notes)."""
    lower = text.lower()
    refusal = ("protocol" in lower and ("not supported" in lower or "unsupported" in lower or "refus" in lower)) \
        or "unsupported version" in lower
    serving = "serving=1" in lower or "node serving" in lower
    failures = []
    if not refusal:
        failures.append("the previous build logged no protocol-version refusal on v4-activated data")
    if serving:
        failures.append("the previous build SERVED on v4-activated data it does not support")
    return failures, not text.strip(), [f"refusal line present: {bool(refusal)}; serving marker present: {bool(serving)}"]


def judge_failed_polls(text, max_pct=2.0):
    """E10: failed polls as a share of all polls, from MetalGo's Prometheus
    metrics. Accepts the snowman poll counters in either naming the pinned
    MetalGo emits (avalanche_/metal_ prefix, polls_successful /
    polls_failed, or a single polls counter family). Paul measured 1.8%
    while a non-validator synced during production; bound is <= max_pct
    (default 2%). No poll counters at all is inconclusive, not a pass.
    Returns (failures, inconclusive, notes)."""
    import re
    success = failed = None
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        m = re.match(r"([a-zA-Z_:][a-zA-Z0-9_:]*)(\{[^}]*\})?\s+([0-9.eE+-]+)$", line.strip())
        if not m:
            continue
        name, labels, value = m.group(1), m.group(2) or "", float(m.group(3))
        if "poll" not in name:
            continue
        # Labelled single-counter form: {...,result="failed"} etc.
        result = re.search(r'result="([^"]+)"', labels)
        kind = result.group(1) if result else name
        if "fail" in kind:
            failed = (failed or 0) + value
        elif "success" in kind or "successful" in kind:
            success = (success or 0) + value
    if success is None and failed is None:
        return ["no poll counters found in the metrics scrape: nothing was proved"], True, []
    total = (success or 0) + (failed or 0)
    if total <= 0:
        return ["poll counters are all zero: nothing was proved"], True, []
    pct = 100.0 * (failed or 0) / total
    failures = []
    if pct > max_pct:
        failures.append(f"failed polls are {pct:.2f}% of {int(total)} polls, over the {max_pct}% bound (Paul: 1.8% during a non-validator sync)")
    return failures, False, [f"polls: {int(total)}, failed: {int(failed or 0)} ({pct:.2f}%, bound <= {max_pct}%)"]


def judge_summary_rate(stamps_ms):
    """E11: at most one summary log line per 10 s from a node behind its
    peers (Paul counted ~1.3M warnings in 2 h). Judged on every closed
    10 s window anchored at the first stamp: a window with 2+ lines fails.
    Fewer than 2 stamps over less than 10 s is inconclusive.
    Returns (failures, inconclusive, notes)."""
    stamps = sorted(stamps_ms)
    if len(stamps) < 2 or stamps[-1] - stamps[0] < 10_000:
        return ["the sample spans less than one 10 s window: nothing was proved about the summary log rate"], True, []
    failures = []
    start, count, window = stamps[0], 1, 1
    judged = 0
    for t in stamps[1:]:
        while t - start >= 10_000:
            judged += 1
            if count > 1:
                failures.append(f"window {window}: {count} summary log lines in 10 s (bound: <= 1 per 10 s)")
            start += 10_000
            window += 1
            count = 0
        count += 1
    notes = [f"summary log lines: {len(stamps)} over {(stamps[-1] - stamps[0]) / 1000:.0f} s; closed 10 s windows judged: {judged}"]
    return failures, judged == 0, notes


# ---------------------------------------------------------------- self-test


def self_test():
    failures = []

    def check(what, cond):
        if cond:
            print(f"self-test ok: {what}")
        else:
            print(f"self-test FAIL: {what}", file=sys.stderr)
            failures.append(what)

    # Keys and TaPoS.
    # The public initial_key committed in genesis.json, as a known answer: a
    # wrong checksum suffix would give a genesis the node refuses to parse.
    known = "03f2202fa469117f5a458498814a2ad8d51d2843391bffacbe82d2b4d4331c4a65"
    check("PUB_K1_ encoding matches genesis.json's initial_key",
          pub_k1(known) == "PUB_K1_8fsJkG5ka4o1G1wBhySUavHuGqstcjtXMrquxiRWVcYw8ZvZLX")
    check("a 32-byte key is refused", raises(lambda: pub_k1("11" * 32)))
    num, prefix = tapos(70000, "00" * 8 + "01020304" + "00" * 20)
    check("ref_block_num wraps at 16 bits", num == 70000 & 0xFFFF)
    check("ref_block_prefix is bytes 8..12 little-endian", prefix == 0x04030201)
    check("block timestamp text parses as UTC", ts_ms("1970-01-01T00:00:01.500") == 1500)

    # Heartbeat: synthetic idle chains.
    def chain(gaps, start=1_000_000):
        rows, t = [(100, start)], start
        for i, g in enumerate(gaps):
            t += g
            rows.append((101 + i, t))
        return rows

    _, f, _ = judge_heartbeat(500, chain([500] * 200), True, 1000)
    check("500 ms setting at 500 ms passes strict", not f)
    _, f, _ = judge_heartbeat(500, chain([500] * 30 + [5000] + [500] * 30), True, 1000)
    check("500 ms setting with one 5 s gap fails strict (the 'one block every five seconds' report)", bool(f))
    _, f, _ = judge_heartbeat(500, chain([5000] * 24), False, 1000)
    check("500 ms setting making a block every 5 s fails even the lenient bound", bool(f))
    _, f, _ = judge_heartbeat(5000, chain([5000, 5500] * 12), True, 1000)
    check("5 s setting within one slot passes strict", not f)
    _, f, _ = judge_heartbeat(5000, chain([5000] * 10 + [10000] + [5000] * 10), True, 1000)
    check("5 s setting with a 2x gap fails strict", bool(f))
    _, f, _ = judge_heartbeat(5000, chain([5000] * 10 + [10000] + [5000] * 10), False, 1000)
    check("5 s setting with a 2x gap is tolerated without STRICT_HEARTBEAT (known bug)", not f)
    _, f, _ = judge_heartbeat(5000, chain([5000] * 10 + [15500] + [5000] * 10), False, 1000)
    check("5 s setting with a 3x gap fails even the lenient bound", bool(f))
    _, f, _ = judge_heartbeat(2000, chain([500] * 100), True, 1000)
    check("2 s setting making blocks every 500 ms fails strict (faster than configured)", bool(f))
    row, f, inc = judge_heartbeat(5000, chain([5000] * 3), True, 1000)
    check("three gaps are inconclusive, not a pass", inc and bool(f))
    rows = chain([500] * 20)
    del rows[5]
    _, f, _ = judge_heartbeat(500, rows, True, 1000)
    check("a block missing from the record fails instead of reading as a long gap", any("not read" in x for x in f))
    row, _, _ = judge_heartbeat(2000, chain([2000] * 60), True, 1000)
    check("blocks/min is computed from timestamps", abs(row["blocks_per_min"] - 30.0) < 0.01)
    table = heartbeat_table([row])
    check("the table names the setting and the rate", "| 2000 | 30.0 |" in table)

    row, f, inc = judge_heartbeat_profile(500, chain([500] * 200))
    check("Paul 500 ms profile passes 120/min with 500 ms gaps", not f and not inc)
    _, f, _ = judge_heartbeat_profile(500, chain([500] * 20 + [5000] + [500] * 20))
    check("Paul 500 ms profile rejects a gap over 1 s", bool(f))
    row, f, inc = judge_heartbeat_profile(5000, chain([5000, 5500, 6500, 5500, 6500, 6000, 5000, 9500, 5000, 5000]))
    check("Paul 5 s profile accepts a 9.5 s maximum at over 9/min", not f and not inc and row["max_gap_ms"] == 9500)
    _, f, _ = judge_heartbeat_profile(5000, chain([5000] * 10 + [10000] + [5000] * 10))
    check("Paul 5 s profile rejects a gap reaching 10 s", bool(f))
    row, f, inc = judge_heartbeat_profile(60000, chain([60000, 60000, 121500, 60000, 60000, 60000]))
    check("Paul 60 s profile allows one measured 121.5 s gap", not f and not inc)
    _, f, _ = judge_heartbeat_profile(60000, chain([60000, 121500, 60000, 121500, 60000, 60000]))
    check("Paul 60 s profile rejects two gaps above 1.5x", bool(f))
    _, f, _ = judge_heartbeat_profile(60000, chain([60000, 122500, 60000, 60000, 60000, 60000]))
    check("Paul 60 s profile rejects a gap above 122 s", bool(f))
    row, f, inc = judge_heartbeat_profile("mixed", chain([5000, 14000, 12000, 13000, 14000, 12000]))
    check("Paul mixed profile accepts a 14 s maximum gap", not f and not inc and row["max_gap_ms"] == 14000)
    _, f, _ = judge_heartbeat_profile("mixed", chain([5000, 15001, 12000, 13000, 14000, 12000]))
    check("Paul mixed profile rejects a gap above 15 s", bool(f))

    # Status sequences. E = 100 s.
    E = 100_000
    seq = [(90_000, "admitted", None, None), (101_000, "admitted", None, None),
           (115_000, "included", 7, 95_000), (120_000, "included", 7, 95_000)]
    f, ex, _ = judge_status_sequence(E, seq)
    check("admitted past E, then included from a block stamped before E: pass and exercised", not f and ex)
    seq = [(90_000, "admitted", None, None), (101_000, "expired", None, None),
           (115_000, "included", 7, 95_000)]
    f, ex, _ = judge_status_sequence(E, seq)
    check("expired then included fails (Paul's case)", any("after poll" in x and "expired" in x for x in f))
    seq = [(99_000, "expired", None, None)]
    f, _, _ = judge_status_sequence(E, seq)
    check("expired before the expiration by wall clock fails", bool(f))
    seq = [(90_000, "admitted", None, None), (99_000, "included", 7, 95_000),
           (130_000, "included", 7, 95_000)]
    f, ex, _ = judge_status_sequence(E, seq)
    check("an inclusion seen before E passes but is not the slow-block case", not f and not ex)
    seq = [(90_000, "admitted", None, None), (101_000, "admitted", None, None),
           (130_000, "expired", None, None), (131_000, "expired", None, None)]
    f, ex, _ = judge_status_sequence(E, seq)
    check("never included, expired after E: pass, not exercised", not f and not ex)
    seq = [(90_000, "admitted", None, None), (110_000, "included", 7, 95_000),
           (130_000, "expired", None, None)]
    f, _, _ = judge_status_sequence(E, seq)
    check("included then expired fails (a final status changed)", bool(f))
    seq = [(90_000, "admitted", None, None), (110_000, "included", 7, 105_000)]
    f, _, _ = judge_status_sequence(E, seq)
    check("included in a block stamped after E fails (validation let it through)", bool(f))
    seq = [(90_000, "error", None, None), (101_000, "unknown", None, None),
           (115_000, "included", 7, 95_000)]
    f, ex, _ = judge_status_sequence_sync(E, seq)
    check("syncing node stays inconclusive after E, then sees a pre-E inclusion", not f and ex)
    seq = [(90_000, "error", None, None), (101_000, "error", None, None),
           (115_000, "included", 7, 95_000)]
    f, ex, _ = judge_status_sequence_sync(E, seq)
    check("syncing RPC unavailable after E, then sees a pre-E inclusion", not f and ex)
    seq = [(90_000, "error", None, None), (101_000, "expired", None, None),
           (115_000, "included", 7, 95_000)]
    f, ex, _ = judge_status_sequence_sync(E, seq)
    check("syncing node expired then included still fails", bool(f) and not ex)

    # Stall windows: three survivors sampled each second.
    def samples(per_second):
        return [(i * 1000, list(h)) for i, h in enumerate(per_second)]
    healthy = samples([(10 + i, 10 + i, 10 + i) for i in range(41)])
    f, judged, _ = judge_stall(healthy, 10, 1, 0)
    check("survivors making a block a second pass", not f and judged >= 3)
    stalled = samples([(10 + min(i, 12), 10 + min(i, 12), 10 + min(i, 12)) for i in range(41)])
    f, _, _ = judge_stall(stalled, 10, 1, 0)
    check("survivors stuck from 12 s on fail", bool(f))
    one_down = samples([(10 + i, 10 + i, 0 if i > 15 else 10 + i) for i in range(41)])
    f, _, _ = judge_stall(one_down, 10, 1, 0)
    check("a survivor that stops answering fails the window", bool(f))
    f, judged, _ = judge_stall(stalled, 10, 1, 60)
    check("all windows inside the grace period judge nothing", not f and judged == 0)
    f, _, _ = judge_stall(samples([(1, 1), (2,)]), 10, 1, 0)
    check("ragged samples are refused", bool(f))

    # Sidecar classification and damage, on a synthetic current file.
    records = b"".join(make_record(b, b * 88, 40, hashlib.sha256(bytes([b])).digest()) for b in range(1, 13))
    good = SIDECAR_HEADER + records
    info = inspect_sidecar(good)
    check("a clean current sidecar is current and on the grid", info["state"] == "current" and info["on_grid"] and not info["bad_records"])
    old = b"".join(make_record(b, b * 88, 40, b"\x07" * 32)[:52] for b in range(1, 4))
    check("a552c519's header-less file reads as old-format", inspect_sidecar(old)["state"] == "old-format")
    for kind, want in (("stray3", lambda i: i["state"] == "current" and i["tail"] == 3 and not i["bad_records"]),
                       ("torn", lambda i: i["state"] == "current" and i["tail"] == 43 and not i["bad_records"]),
                       ("flip-record", lambda i: i["state"] == "current" and i["bad_records"] == [8 + 11 * 60]),
                       ("bad-header", lambda i: i["state"] == "bad-header")):
        damaged, _ = damage_sidecar(good, kind)
        check(f"damage {kind} produces what the check claims", want(inspect_sidecar(damaged)))
    # 12 current records with a hit header is 728 bytes = 14 * 52: must not
    # read as the old format (the node has the same rule).
    hit = bytearray(good)
    hit[0] ^= 1
    check("a current file with a hit header is not taken for the old format", inspect_sidecar(bytes(hit))["state"] == "bad-header")
    check("damaging an already damaged file is refused", raises(lambda: damage_sidecar(good + b"\x00", "stray3")))

    # D18 upgrade summaries: exactly one PVMSUM02/03 warning per process,
    # old summary deleted, node serving.
    f, inc, _ = judge_upgrade_summaries([["node", "1", "warnings=1", "old_present=0", "serving=1"]])
    check("upgrade-summaries: one warning, old deleted, serving passes", not f and not inc)
    f, _, _ = judge_upgrade_summaries([["node", "1", "warnings=2", "old_present=0", "serving=1"]])
    check("upgrade-summaries: two warnings from one process fails", any("exactly 1" in x for x in f))
    f, _, _ = judge_upgrade_summaries([["node", "1", "warnings=0", "old_present=0", "serving=1"]])
    check("upgrade-summaries: no warning fails (the deletion must be said)", bool(f))
    f, _, _ = judge_upgrade_summaries([["node", "1", "warnings=1", "old_present=1", "serving=1"]])
    check("upgrade-summaries: a surviving old summary fails", any("still present" in x for x in f))
    f, _, _ = judge_upgrade_summaries([["node", "1", "warnings=1", "old_present=0", "serving=0"]])
    check("upgrade-summaries: a node that does not serve fails", any("does not serve" in x for x in f))
    f, inc, _ = judge_upgrade_summaries([])
    check("upgrade-summaries: no restarted process is inconclusive", inc and bool(f))

    # B19 previous build on v4-activated data must refuse, never serve.
    f, _, _ = judge_v4_refusal("error: protocol version 4 is not supported by this build; refusing to start")
    check("v4-refusal: an explicit refusal passes", not f)
    f, _, _ = judge_v4_refusal("protocol version 4 is not supported; refusing\nserving=1")
    check("v4-refusal: refusing and then serving fails", any("SERVED" in x for x in f))
    f, _, _ = judge_v4_refusal("started fine, head advancing")
    check("v4-refusal: no refusal line fails", any("no protocol-version refusal" in x for x in f))

    # E10 failed polls <= 2% (Paul: 1.8% during a non-validator sync).
    metrics = "# TYPE x counter\navalanche_C_snowman_polls_successful 982\navalanche_C_snowman_polls_failed 18\n"
    f, inc, _ = judge_failed_polls(metrics)
    check("failed-polls: Paul's 1.8% passes", not f and not inc)
    f, _, _ = judge_failed_polls("avalanche_C_snowman_polls_successful 900\navalanche_C_snowman_polls_failed 100\n")
    check("failed-polls: 10% failed polls fails", any("over the 2.0% bound" in x for x in f))
    f, inc, _ = judge_failed_polls("some_other_metric 5\n")
    check("failed-polls: no poll counters is inconclusive, not a pass", inc and bool(f))
    f, _, _ = judge_failed_polls('metal_polls{result="successful"} 980\nmetal_polls{result="failed"} 20\n')
    check("failed-polls: exactly 2% in labelled form passes (bound is <=)", not f)

    # E11 at most one summary log line per 10 s.
    f, inc, _ = judge_summary_rate([0, 11_000, 21_000, 31_000])
    check("summary-rate: one line per 10 s window passes", not f and not inc)
    f, _, _ = judge_summary_rate([0, 5_000, 11_000, 21_000])
    check("summary-rate: two lines in one 10 s window fails", any("per 10 s" in x for x in f))
    f, inc, _ = judge_summary_rate([0, 3_000])
    check("summary-rate: under one window is inconclusive, not a pass", inc and bool(f))
    f, _, _ = judge_summary_rate([i * 100 for i in range(300)])
    check("summary-rate: a warning flood (Paul's 1.3M/2h shape) fails", bool(f))

    if failures:
        print(f"self-test: {len(failures)} failure(s)", file=sys.stderr)
        return 1
    print("self-test passed")
    return 0


def raises(fn):
    try:
        fn()
    except (Usage, ValueError):
        return True
    return False


# ---------------------------------------------------------------- main


def env_flag(name):
    return os.environ.get(name, "") == "1"


def main(argv):
    if not argv:
        raise Usage(__doc__)
    cmd, args = argv[0], argv[1:]
    if cmd == "self-test":
        return self_test()
    if cmd == "pub-k1" and len(args) == 1:
        print(pub_k1(args[0]))
        return 0
    if cmd == "tapos" and len(args) == 2:
        print(*tapos(*args))
        return 0
    if cmd == "ts-ms" and len(args) == 1:
        print(ts_ms(args[0]))
        return 0
    if cmd == "sha256" and len(args) == 1:
        print(sha256_file(args[0]))
        return 0
    if cmd == "heartbeat" and len(args) in (2, 3):
        interval = int(args[0])
        rows = [(int(n), ts_ms(t)) for n, t in read_rows(args[1])]
        jitter = int(os.environ.get("HEARTBEAT_JITTER_MS", "1000"))
        row, failures, inconclusive = judge_heartbeat(interval, rows, env_flag("STRICT_HEARTBEAT"), jitter)
        if len(args) == 3:
            with open(args[2], "w") as f:
                json.dump(row, f)
        print(heartbeat_table([row]))
        for f in failures:
            print(f"heartbeat: {f}", file=sys.stderr)
        return 3 if inconclusive else (1 if failures else 0)
    if cmd == "heartbeat-profile" and len(args) in (2, 3):
        interval = args[0] if args[0] == "mixed" else int(args[0])
        rows = [(int(n), ts_ms(t)) for n, t in read_rows(args[1])]
        row, failures, inconclusive = judge_heartbeat_profile(interval, rows)
        if len(args) == 3:
            with open(args[2], "w") as f:
                json.dump(row, f)
        print(heartbeat_table([row]))
        for failure in failures:
            print(f"heartbeat: {failure}", file=sys.stderr)
        return 3 if inconclusive else (1 if failures else 0)
    if cmd == "heartbeat-table" and args:
        rows = []
        for path in args:
            with open(path) as f:
                rows.append(json.load(f))
        print(heartbeat_table(rows))
        return 1 if any(r["verdict"] != "ok" for r in rows) else 0
    if cmd == "status-sequence" and len(args) == 2:
        expiration = int(args[0])
        samples = []
        for parts in read_rows(args[1]):
            wall, status = int(parts[0]), parts[1]
            block = int(parts[2]) if len(parts) > 2 and parts[2] != "-" else None
            block_ts = int(parts[3]) if len(parts) > 3 and parts[3] != "-" else None
            samples.append((wall, status, block, block_ts))
        failures, exercised, notes = judge_status_sequence(expiration, samples)
        for n in notes:
            print(f"status-sequence: note: {n}")
        for f in failures:
            print(f"status-sequence: {f}", file=sys.stderr)
        if failures:
            return 1
        print("status-sequence: exercised" if exercised else "status-sequence: not exercised")
        return 0 if exercised else 3
    if cmd == "status-sequence-sync" and len(args) == 2:
        expiration = int(args[0])
        samples = []
        for parts in read_rows(args[1]):
            wall, status = int(parts[0]), parts[1]
            block = int(parts[2]) if len(parts) > 2 and parts[2] != "-" else None
            block_ts = int(parts[3]) if len(parts) > 3 and parts[3] != "-" else None
            samples.append((wall, status, block, block_ts))
        failures, exercised, notes = judge_status_sequence_sync(expiration, samples)
        for n in notes:
            print(f"status-sequence-sync: note: {n}")
        for f in failures:
            print(f"status-sequence-sync: {f}", file=sys.stderr)
        if failures:
            return 1
        print("status-sequence-sync: exercised" if exercised else "status-sequence-sync: not exercised")
        return 0 if exercised else 3
    if cmd == "stall" and len(args) == 4:
        samples = [(int(p[0]), [int(x) for x in p[1:]]) for p in read_rows(args[0])]
        failures, judged, lines = judge_stall(samples, float(args[1]), int(args[2]), float(args[3]))
        for line in lines:
            print(f"stall: {line}")
        for f in failures:
            print(f"stall: {f}", file=sys.stderr)
        if failures:
            return 1
        return 0 if judged else 3
    if cmd == "sidecar-inspect" and len(args) == 1:
        try:
            with open(args[0], "rb") as f:
                data = f.read()
        except FileNotFoundError:
            print(json.dumps({"state": "absent"}))
            return 0
        print(json.dumps(inspect_sidecar(data)))
        return 0
    if cmd == "sidecar-damage" and len(args) == 2:
        with open(args[0], "rb") as f:
            data = f.read()
        damaged, what = damage_sidecar(data, args[1])
        with open(args[0], "wb") as f:
            f.write(damaged)
        print(what)
        return 0
    if cmd == "upgrade-summaries" and len(args) == 1:
        failures, inconclusive, notes = judge_upgrade_summaries(read_rows(args[0]))
        for n in notes:
            print(f"upgrade-summaries: {n}")
        for f in failures:
            print(f"upgrade-summaries: FAIL: {f}", file=sys.stderr)
        return 3 if inconclusive else (1 if failures else 0)
    if cmd == "v4-refusal" and len(args) == 1:
        with open(args[0]) as fh:
            failures, inconclusive, notes = judge_v4_refusal(fh.read())
        for n in notes:
            print(f"v4-refusal: {n}")
        for f in failures:
            print(f"v4-refusal: FAIL: {f}", file=sys.stderr)
        return 3 if inconclusive else (1 if failures else 0)
    if cmd == "failed-polls" and len(args) in (1, 2):
        with open(args[0]) as fh:
            failures, inconclusive, notes = judge_failed_polls(fh.read(), float(args[1]) if len(args) == 2 else 2.0)
        for n in notes:
            print(f"failed-polls: {n}")
        for f in failures:
            print(f"failed-polls: FAIL: {f}", file=sys.stderr)
        return 3 if inconclusive else (1 if failures else 0)
    if cmd == "summary-rate" and len(args) == 1:
        stamps = [int(p[0]) for p in read_rows(args[0])]
        failures, inconclusive, notes = judge_summary_rate(stamps)
        for n in notes:
            print(f"summary-rate: {n}")
        for f in failures:
            print(f"summary-rate: FAIL: {f}", file=sys.stderr)
        return 3 if inconclusive else (1 if failures else 0)
    raise Usage(f"bad arguments for {cmd!r}\n\n{__doc__}")


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Usage as error:
        print(f"compat_judge: {error}", file=sys.stderr)
        sys.exit(2)
