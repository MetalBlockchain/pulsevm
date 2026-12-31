#!/usr/bin/env python3
"""Offline verdicts for the synthetic XPR checkpoint checks.

The network driver writes the comparator's report and complete stdout to disk;
this module applies the fixture-specific row-count and global-property gates.
It deliberately reports missing evidence as failure, never as a pass.
"""

import json
import pathlib
import sys


class GateError(Exception):
    pass


def judge_table_report(report, log):
    if not isinstance(report, dict) or not isinstance(report.get("tables"), dict):
        raise GateError("comparison report has no tables object")
    if report.get("passed") is not True:
        raise GateError("comparison report does not say passed: true")
    tables = report["tables"]
    minimum_rows = {
        "contract_index_double": 1,
        "contract_index_long_double": 1,
        "generated_transaction": 1,
    }
    for table, minimum in minimum_rows.items():
        entry = tables.get(table)
        if not isinstance(entry, dict) or not isinstance(entry.get("rows"), int):
            raise GateError(f"comparison report omits {table}")
        if entry["rows"] < minimum:
            raise GateError(f"{table} has {entry['rows']} rows; expected at least {minimum}")
    prop = tables.get("global_property")
    if not isinstance(prop, dict) or prop.get("rows") != 1:
        raise GateError("comparison report must contain exactly one global_property row")
    if "nodeos row 157 bytes" not in log:
        raise GateError("Leap global_property row is not the expected 157-byte shape")
    if "eleven WASM limits were compared and match" not in log:
        raise GateError("comparison did not confirm all eleven WASM configuration fields")
    if "21-table nodeos/Arena comparison passed" not in log:
        raise GateError("table comparator did not report a successful comparison")
    return {
        "passed": True,
        "checks": {
            **{table: tables[table]["rows"] for table in minimum_rows},
            "global_property_rows": prop["rows"],
            "global_property_bytes": 157,
            "wasm_configuration_fields": 11,
        },
    }


def parse_fingerprint(text):
    revision = None
    state_root = None
    tables = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == "revision":
            revision = int(parts[1])
        elif len(parts) == 2 and parts[0] == "state_root":
            state_root = parts[1].lower()
        elif len(parts) == 4 and parts[0] == "table":
            size = parts[2].removeprefix("bytes=")
            digest = parts[3].removeprefix("sha256=")
            if not size.isdigit() or len(digest) != 64:
                raise GateError(f"malformed fingerprint table line: {line!r}")
            tables[parts[1]] = (int(size), digest.lower())
    if revision is None or state_root is None or not tables:
        raise GateError("fingerprint output is incomplete")
    return {"revision": revision, "state_root": state_root, "tables": tables}


def judge_fingerprints(first_text, second_text, checkpoint_sha256, second_conversion_sha256):
    """A02/A15/A17: two restores of the checkpoint must fingerprint
    identically, and the checkpoint must be the second conversion's bytes
    (its sha256 is what run-handover recorded from the determinism leg)."""
    first = parse_fingerprint(first_text)
    second = parse_fingerprint(second_text)
    if first != second:
        differing = sorted(
            name for name in set(first["tables"]) | set(second["tables"])
            if first["tables"].get(name) != second["tables"].get(name))
        raise GateError(
            "checkpoint restores fingerprint differently "
            f"(revision {first['revision']} vs {second['revision']}, "
            f"state_root {first['state_root']} vs {second['state_root']}, "
            f"differing tables: {differing})")
    if not checkpoint_sha256 or checkpoint_sha256.lower() != (second_conversion_sha256 or "").lower():
        raise GateError("checkpoint sha256 does not match the second conversion")
    return {"passed": True, "checks": {
        "revision": first["revision"],
        "state_root": first["state_root"],
        "tables": len(first["tables"]),
        "second_conversion_sha256": checkpoint_sha256.lower(),
    }}


def judge_snapshot_dump(text):
    """A01: the pulsevm_snapshot dump of the exact-H Leap snapshot. The
    reader itself refuses trailing bytes per section (a non-zero exit the
    hook turns into a failure); here the iterated account count must equal
    the account_object section's declared row count — nodeos's own count —
    and the snapshot must be non-empty."""
    account_rows = None
    accounts = None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "eosio::chain::account_object":
            if not parts[-2].isdigit():
                raise GateError("snapshot dump account section row count is not numeric")
            account_rows = int(parts[-2])
        elif len(parts) >= 2 and parts[0] == "accounts" and parts[1].isdigit():
            accounts = int(parts[1])
    if account_rows is None:
        raise GateError("snapshot dump has no account_object section")
    if accounts is None:
        raise GateError("snapshot dump did not iterate the accounts")
    if accounts != account_rows:
        raise GateError(
            f"snapshot iterated {accounts} accounts but the section declares {account_rows}")
    if accounts == 0:
        raise GateError("snapshot contains no accounts")
    return {"passed": True, "checks": {"accounts": accounts}}


def self_test():
    baseline = {
        "passed": True,
        "tables": {
            "contract_index_double": {"rows": 21},
            "contract_index_long_double": {"rows": 1},
            "generated_transaction": {"rows": 1},
            "global_property": {"rows": 1},
        }
    }
    good_log = (
        "table global_property: equal field by field; the eleven WASM limits "
        "were compared and match; nodeos row 157 bytes\n"
        "21-table nodeos/Arena comparison passed\n"
    )
    checks = [("complete evidence passes", baseline, good_log, True)]
    bad = json.loads(json.dumps(baseline))
    bad["passed"] = False
    checks.append(("report written on comparison failure is rejected", bad, good_log, False))
    for table in ("contract_index_double", "contract_index_long_double", "generated_transaction"):
        bad = json.loads(json.dumps(baseline))
        bad["tables"][table]["rows"] = 0
        checks.append((f"zero {table} rows fail", bad, good_log, False))
    bad = json.loads(json.dumps(baseline))
    bad["tables"]["global_property"]["rows"] = 2
    checks.append(("duplicate global_property fails", bad, good_log, False))
    checks.append(("wrong global_property byte length fails", baseline,
                   good_log.replace("157 bytes", "145 bytes"), False))
    checks.append(("missing WASM comparison fails", baseline,
                   good_log.replace("the eleven WASM limits were compared and match; ", ""), False))
    for label, report, log, want_pass in checks:
        try:
            judge_table_report(report, log)
            actual_pass = True
        except GateError:
            actual_pass = False
        if actual_pass != want_pass:
            raise GateError(f"self-test regression: {label}")
        print(f"self-test ok: {label}")

    fp = ("revision 150\nstate_root " + "ab" * 32 + "\n"
          "table account bytes=123 sha256=" + "cd" * 32 + "\n"
          "table permission bytes=45 sha256=" + "ef" * 32 + "\n")
    sha = "12" * 32
    fp_checks = [
        ("identical fingerprints pass", fp, fp, sha, sha, True),
        ("differing state root fails", fp, fp.replace("ab" * 32, "ac" * 32), sha, sha, False),
        ("differing table bytes fail", fp, fp.replace("bytes=123", "bytes=124"), sha, sha, False),
        ("wrong second-conversion sha fails", fp, fp, sha, "34" * 32, False),
        ("incomplete fingerprint fails", fp, "revision 150\n", sha, sha, False),
    ]
    for label, first, second, digest, recorded, want_pass in fp_checks:
        try:
            judge_fingerprints(first, second, digest, recorded)
            actual_pass = True
        except GateError:
            actual_pass = False
        if actual_pass != want_pass:
            raise GateError(f"self-test regression: {label}")
        print(f"self-test ok: {label}")

    snap = ("chain snapshot version 6\n"
            "eosio::chain::account_object                               61           4096\n"
            "accounts 61 (5 with abi)\n")
    snap_checks = [
        ("matching snapshot account count passes", snap, True),
        ("snapshot account count mismatch fails", snap.replace("accounts 61", "accounts 60"), False),
        ("snapshot without accounts fails", snap.replace("61", "0"), False),
        ("snapshot dump without account section fails", "accounts 3 (0 with abi)\n", False),
    ]
    for label, text, want_pass in snap_checks:
        try:
            judge_snapshot_dump(text)
            actual_pass = True
        except GateError:
            actual_pass = False
        if actual_pass != want_pass:
            raise GateError(f"self-test regression: {label}")
        print(f"self-test ok: {label}")
    print("state gate self-test passed")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    usage = (f"usage: {pathlib.Path(sys.argv[0]).name} "
             "table-report REPORT.json COMPARATOR.log | "
             "fingerprints FIRST.txt SECOND.txt CHECKPOINT_SHA RECORDED_SHA | "
             "snapshot DUMP.txt | --self-test")
    try:
        if len(argv) == 3 and argv[0] == "table-report":
            report = json.loads(pathlib.Path(argv[1]).read_text())
            log = pathlib.Path(argv[2]).read_text()
            result = judge_table_report(report, log)
        elif len(argv) == 5 and argv[0] == "fingerprints":
            result = judge_fingerprints(
                pathlib.Path(argv[1]).read_text(), pathlib.Path(argv[2]).read_text(),
                argv[3], argv[4])
        elif len(argv) == 2 and argv[0] == "snapshot":
            result = judge_snapshot_dump(pathlib.Path(argv[1]).read_text())
        else:
            print(usage, file=sys.stderr)
            return 2
    except (OSError, ValueError, json.JSONDecodeError, GateError) as exc:
        print(f"state gate: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
