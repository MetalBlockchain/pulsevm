#!/usr/bin/env python3
"""Verify pinned XPR contract fixture artifacts against SOURCES.txt."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path


FIXTURE_DIR = Path(__file__).resolve().parents[3] / "docker/handover/fixtures/xpr/system"
EXPECTED_ARTIFACTS = {
    "eosio.system.wasm",
    "eosio.system.abi",
    "eosio.token.wasm",
    "eosio.token.abi",
    "eosio.msig.wasm",
    "eosio.msig.abi",
    "eosio.proton.wasm",
    "eosio.proton.abi",
}
CHECKSUM_LINE = re.compile(r"^\s+([0-9a-f]{64})  ([A-Za-z0-9_.-]+)$")


def main() -> int:
    manifest = (FIXTURE_DIR / "SOURCES.txt").read_text(encoding="utf-8")
    if "Source commit: 4315f5bf60b5aef1bbe0e550d4fece873e52250c" not in manifest:
        raise SystemExit("SOURCES.txt does not identify the pinned Proton source commit")

    checksums: dict[str, str] = {}
    in_checksum_section = False
    for line in manifest.splitlines():
        if line == "Committed fixture artifact checksums:":
            in_checksum_section = True
            continue
        if in_checksum_section:
            match = CHECKSUM_LINE.fullmatch(line)
            if match:
                digest, filename = match.groups()
                if filename in checksums:
                    raise SystemExit(f"duplicate checksum for {filename}")
                checksums[filename] = digest

    if set(checksums) != EXPECTED_ARTIFACTS:
        missing = sorted(EXPECTED_ARTIFACTS - set(checksums))
        unexpected = sorted(set(checksums) - EXPECTED_ARTIFACTS)
        raise SystemExit(f"SOURCES.txt checksum list mismatch; missing={missing}, unexpected={unexpected}")

    for filename in sorted(EXPECTED_ARTIFACTS):
        path = FIXTURE_DIR / filename
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        expected = checksums[filename]
        if actual != expected:
            raise SystemExit(f"checksum mismatch for {filename}: expected {expected}, got {actual}")
        print(f"ok {filename} {actual}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
