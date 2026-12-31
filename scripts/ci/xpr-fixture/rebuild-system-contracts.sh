#!/usr/bin/env bash
# Rebuild the pinned Proton system/token/msig fixture with EOSIO.CDT 1.7.0.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
source_dir="${1:?usage: rebuild-system-contracts.sh SOURCE_CHECKOUT}"
fixture_dir="$repo_root/docker/handover/fixtures/xpr/system"
source_commit=4315f5bf60b5aef1bbe0e550d4fece873e52250c
cdt_sha256=f3784dacbc4e0b7ffd144edaa8bc10bb02c86e5b912c015bd505a0b55305db90
cdt_url=https://github.com/EOSIO/eosio.cdt/releases/download/v1.7.0/eosio.cdt_1.7.0-1-ubuntu-18.04_amd64.deb

[[ -d "$source_dir/.git" ]] || { echo "source must be a git checkout" >&2; exit 2; }
[[ "$(git -C "$source_dir" rev-parse HEAD)" == "$source_commit" ]] || {
  echo "source checkout must be at $source_commit" >&2; exit 2;
}
[[ -z "$(git -C "$source_dir" status --porcelain --untracked-files=no)" ]] || {
  echo "source checkout has tracked modifications" >&2; exit 2;
}

tmp_dir="$(mktemp -d "${TMPDIR:-/tmp}/pulsevm-xpr-contract-build.XXXXXX")"
cleanup() {
  python3 - "$tmp_dir" <<'PY'
import pathlib
import shutil
import sys
shutil.rmtree(pathlib.Path(sys.argv[1]), ignore_errors=True)
PY
}
trap cleanup EXIT

deb="$tmp_dir/eosio.cdt.deb"
curl --fail --location --silent --show-error "$cdt_url" --output "$deb"
python3 - "$cdt_sha256" "$deb" <<'PY'
import hashlib
import pathlib
import sys
expected, path = sys.argv[1:]
actual = hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
if actual != expected:
    raise SystemExit("downloaded EOSIO.CDT package checksum mismatch")
PY
mkdir "$tmp_dir/output"

docker run --rm --platform linux/amd64 \
  -v "$source_dir:/src:ro" -v "$tmp_dir/output:/out" -v "$deb:/tmp/eosio.cdt.deb:ro" \
  ubuntu:18.04 bash -euo pipefail -c '
    dpkg -i /tmp/eosio.cdt.deb
    cdt=/usr/opt/eosio.cdt/1.7.0/bin/eosio-cpp
    system=/src/contracts/eosio.system
    token=/src/contracts/eosio.token
    msig=/src/contracts/eosio.msig
    "$cdt" --contract=eosio.system --abigen --abigen_output=/out/eosio.system.abi \
      -R"$system/ricardian" -I"$system/include" -I"$token/include" \
      -I/src/contracts/eosio.proton/include -o=/out/eosio.system.wasm \
      "$system/src/eosio.system.cpp" "$system/src/delegate_bandwidth.cpp" \
      "$system/src/exchange_state.cpp" "$system/src/native.cpp" \
      "$system/src/producer_pay.cpp" "$system/src/rex.cpp" "$system/src/voting.cpp"
    "$cdt" --contract=eosio.token --abigen --abigen_output=/out/eosio.token.abi \
      -R"$token/ricardian" -I"$token/include" -o=/out/eosio.token.wasm \
      "$token/src/eosio.token.cpp"
    "$cdt" --contract=eosio.msig --abigen --abigen_output=/out/eosio.msig.abi \
      -R"$msig/ricardian" -I"$msig/include" -o=/out/eosio.msig.wasm \
      "$msig/src/eosio.msig.cpp"
    proton=/src/contracts/eosio.proton
    "$cdt" --contract=eosio.proton --abigen --abigen_output=/out/eosio.proton.abi \
      -R"$proton/ricardian" -I"$proton/include" -I"$system/include" \
      -I"$token/include" -o=/out/eosio.proton.wasm \
      "$proton/src/eosio.proton.cpp"
  '

for artifact in eosio.system.wasm eosio.system.abi eosio.token.wasm eosio.token.abi eosio.msig.wasm eosio.msig.abi eosio.proton.wasm eosio.proton.abi; do
  cmp "$tmp_dir/output/$artifact" "$fixture_dir/$artifact" || {
    echo "rebuild differs from committed fixture: $artifact" >&2; exit 1;
  }
done
echo "Pinned contract rebuild matches the committed fixture."
python3 - "$tmp_dir/output" <<'PY'
import hashlib
import pathlib
import sys
for path in sorted(pathlib.Path(sys.argv[1]).iterdir()):
    print(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
PY
