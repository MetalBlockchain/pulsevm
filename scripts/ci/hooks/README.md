# Rehearsal hook points

`docker/handover/run-handover.sh start` runs every executable file in
`<phase>.d/` in lexical (`LC_ALL=C`) order. A missing or empty directory does
nothing. Hidden files and files that are not executable are skipped (this README
is never run). Only `run-handover.sh` decides when a phase runs. Packages add
scripts here and never edit the runner.

| Phase | When | Directory |
|---|---|---|
| `pre-halt` | Leap is in consensus, built-in boundary traffic is irreversible and the shadow is following. Nothing of the ceremony has happened yet | `pre-halt.d/` |
| `post-checkpoint` | export, both conversions, the determinism check, confirmation, attach and the offline verification are done. Nothing has booted | `post-checkpoint.d/` |
| `pre-boot` | every boot input is written (env, `$PULSEVM_UPGRADE_PATH`) and `run-local.sh` has not started | `pre-boot.d/` |
| `post-live` | the five-node network passed H, the equivalence check and the boundary audit. It is still up. This runs before the `handover: PASS` line | `post-live.d/` |

With `HANDOVER_FIXTURE=xpr`, `scripts/ci/xpr-fixture/populate.sh` runs as the
first `pre-halt` hook, under the id `hook:pre-halt/00-xpr-fixture-populate`.
It plants a source-chain deferred transaction only when
`HANDOVER_SIDECAR=1`: Leap's SHiP v0 row omits timing fields, so SHiP-only
handover runs cannot import that row honestly. The dedicated sidecar workflow
tests the pending source row; SHiP-only runs still create a post-cut deferred
row when exercising SHiP deltas.

Production cutovers must use the chainbase sidecar path as well. SHiP-only
exports omit source input-transaction rows needed to restore action sequence
counters, and can restart action counters at 1. SHiP-only rehearsal legs are
smoke coverage only; they do not prove action-sequence continuity. In sidecar
mode, the SHiP follower seeds its sequence check from the exported
`global_action_sequence` and rejects a gap or backstep at the import boundary
apart from the documented single onblock hole. Its evidence records whether
that source baseline was present.

## Verdict

Each hook is judged by `scripts/ci/known-failing.sh run hook:<phase>/<file-name>`:
- unlisted hook: exit 0 passes, anything else fails the run (`fail`, network torn down);
- a hook listed in `scripts/ci/known-failing.txt` that fails: the run continues and the log shows a `::warning`;
- a listed hook that passes **fails the run**. Delete its line.

A hook that runs several checks can apply the same rule to each one with
`"$KNOWN_FAILING" run <suite>:<case> -- <cmd>`. It then exits non-zero if any of
those verdicts is non-zero.

## Environment each hook receives

The working directory is the repository root and stdin is `/dev/null`. A
variable whose value is not known yet in a phase is empty.

| Variable | Meaning | First set in |
|---|---|---|
| `HOOK_PHASE`, `HOOK_NAME` | phase and file name | all |
| `HOOK_LOG` | the file stdout and stderr go to: `$HANDOVER_WORK_DIR/hooks/<phase>--<name>.log` | all |
| `HOOK_EVIDENCE_DIR`, `HOOK_EVIDENCE_PREFIX` | `$HANDOVER_WORK_DIR/hooks` and `…/hooks/<phase>--<name>`. Write evidence as `${HOOK_EVIDENCE_PREFIX}.<what>.json` or `.log` | all |
| `HOOK_ENV_OUT` | `KEY=VALUE` lines written here are exported to the later phases. Only `PULSEVM_*` and `HANDOVER_HOOK_*` names are allowed, with no whitespace in the value. Anything else fails the run. Names are logged, values are not | all |
| `HANDOVER_WORK_DIR`, `REPO_ROOT` | rehearsal work dir and repository root | all |
| `$HANDOVER_WORK_DIR/source-chain-id.txt` | mode-0600 Leap source chain id captured before rehearsal traffic, for B01 after the source network stops | `start` |
| `H`, `H_ID`, `P` | cut height, cut block id, agreed stop | `post-checkpoint` |
| `LEAP_API`, `LEAP_V1_API`, `LEAP_V2_API` | Leap producer and validator HTTP. Leap needs the header `Host: 0.0.0.0:8888`. The producer is stopped after the halt | all |
| `SHADOW_RPC` | replay shadow JSON-RPC (stopped after the halt) | all |
| `PULSEVM_RPC_URL` | five-node JSON-RPC (`pulsevm.*`) | `post-live` |
| `PULSEVM_V1_URL` | native `/v1` base (`PULSEVM_RPC_URL` without `/rpc`) | `post-live` |
| `PULSEVM_V1_URLS` | space-separated native `/v1` bases for every successor node that answers `pulsevm.getInfo`, discovered per node through its platform API at hook time. `PULSEVM_V1_URL` is always the first entry. Empty before the boot; a node that is down does not appear | `post-live` |
| `PULSEVM_CHAIN_ID` | the signing chain id `getInfo` reports | `post-live` |
| `PULSEVM_NETDIR` | the runner's network dir (`node1..5/logs`, `configs`) | `post-live` (empty before the boot) |
| `TRAFFIC_KEY_FILE` | `<wif> <pubkey-hex>` of the per-run traffic key | all |
| `LEAP_EOSIO_KEY_FILE` | mode-0600 file holding the Leap `eosio` key (the disposable localnet key, already in the repo) | all |
| `PROBE_BIN` | `make_probe_tx`, built | all |
| `EXPORT_DIR`, `STATE_HISTORY_LOG`, `SIDECAR_JSON` | export dir, its SHiP log, the sidecar (empty without `HANDOVER_SIDECAR=1`) | `post-checkpoint` |
| `CHECKPOINT`, `MANIFEST` | `migration.snapshot` and its manifest | `post-checkpoint` |
| `LEAP_SNAPSHOT` | the exact-H Leap snapshot | `post-checkpoint` |
| `PULSEVM_DEFERRED_MODE` | `expire` or `execute` | all |
| `HANDOVER_FIXTURE`, `HANDOVER_SIDECAR` | the switches | all |
| `XPR_FIXTURE_DIR` | `$HANDOVER_WORK_DIR/xpr-fixture`: what populate recorded (accounts, keys, the signed pre-cut transfer, and a deferred transaction when sidecar mode is enabled) | `pre-halt` |
| `KNOWN_FAILING` | path of `scripts/ci/known-failing.sh` | all |

In `pre-boot` the boot env (`PULSEVM_*`) is also inherited, since the runner has
exported it by then.

## Evidence

`$HANDOVER_WORK_DIR/hooks/results.tsv` lists `id, exit, verdict, seconds` per
hook, and `$HANDOVER_WORK_DIR/hook-results.json` is the same list as JSON. The
existing evidence step of cutover-e2e collects work-dir `*.log` files to depth 2
and top-level `*.json` files. Hook logs and `${HOOK_EVIDENCE_PREFIX}.*.log|json`
are therefore uploaded without changing that step.

For XPR invalid-transaction probes, `40-clients.sh` pushes each probe to every
discovered successor `/v1` endpoint and requires each push to be refused at
submission with the exact expected message (the #75 reasons, overdrawn balance,
or the linked-authority message). A contract assert is nodeos's
`eosio_assert_message_exception` (3050003); a refusal raised before execution
stays `transaction_exception` (3040000). The response evidence records the
per-endpoint push responses; this five-node rehearsal does not include a
separate API-only node.

## Rules

- No committed keys. Generate them per run (`"$PROBE_BIN" newkey`). Keep them
  under `$HANDOVER_WORK_DIR`, mode 0600, and never print them.
- Never name the customer.
- A hook that cannot judge (a missing input it needs) must fail. It must not pass silently.
