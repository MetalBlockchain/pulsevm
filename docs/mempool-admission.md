# Mempool admission and concurrency

This document describes PulseVM's local transaction-admission policy, mempool
lifetime rules, and the concurrency boundary between RPC ingress and block
execution. It is not consensus-critical: admission only decides whether a node
keeps and relays a transaction. A producer and every validator still execute
the transaction authoritatively before it can affect chain state.

## 1. Goals and non-goals

Admission rejects a transaction that cannot execute against this node's
current state, so a push failure is reported to the sender immediately rather
than as a non-final status later. It checks the transaction's structure,
expiration, referenced accounts and permissions, duplicate status, signatures,
payer resource window, and then executes the transaction speculatively with
every state effect rolled back.

A transaction that passed that preflight can still fail later because another
transaction changed the state it depends on. The block builder keeps it pooled
until its expiry and records the local failure only as advisory `last_error`,
so the reported status stays `admitted`; validation still repeats execution
against the candidate block's selected state.

This is a local policy. Two nodes may retain different subsets of valid
transactions without affecting consensus.

## 2. State ownership

```text
RpcService
  mempool: Arc<tokio::RwLock<Mempool>>
  admission_state: Arc<std::sync::RwLock<Option<MempoolAdmissionState>>>

MempoolAdmissionState
  database: Database clone
  chain_id: Id

Database clone
  ChainDatabase: Arc<Mutex<Db>>
```

The admission state is installed after controller initialization. It is a small
handle: cloning it does **not** copy chain state. `Database` clones share the
same live in-memory arena as the controller. The arena is persisted by the
database layer for node restart, but neither the mempool nor admission state is
a durable transaction queue.

The phrase “admission state view” means a read path over that shared database.
It does **not** mean a versioned snapshot, MVCC read transaction, or immutable
copy.

## 3. Admission path

For a new packed transaction, `RpcService::admit_transaction` performs:

1. Take the per-payer admission lock (one of 64 shards keyed by the first
   authorizer), so two concurrent pushes for the same payer cannot both read the
   same pre-insert queued usage and both pass. Distinct payers stay parallel,
   and the lock is only ever taken before the mempool/controller locks, so it
   cannot deadlock against block building or verification.
2. Take the mempool read lock, reject a known ID, and determine whether expiry
   pruning is necessary.
3. If expiry is due, briefly take the write lock and remove expired entries.
4. Clone the installed `MempoolAdmissionState` and run the cheap preflight on
   Tokio's blocking pool. This avoids holding an async runtime worker for
   signature recovery and database reads. Preflight checks shape, lifetime,
   referenced accounts and permissions, then — before signature recovery — that
   the first authorizer can afford the transaction: its available CPU must cover
   `min_transaction_cpu_usage` and its available NET must cover the same initial
   NET estimate execution bills (`check_payer_resource_window`). These are the
   objective limits execution enforces anyway; checking them here means a
   transaction that could never be included is refused to the sender instead of
   occupying a pool slot and a block builder's time. Unlimited accounts (`-1`)
   pass, as at execution.
5. Still on the blocking pool, take the controller write lock and execute the
   transaction speculatively against the node's current state, rolling back the
   arena session on both success and failure. If that direct attempt fails with
   a state-dependent error, dependency-matched transactions from the node's
   pool (including any currently detached build/verify batches, scanned
   newest-first up to `MAX_PREFLIGHT_POOL_SCAN = 2,048` and capped at
   `MAX_PREFLIGHT_POOL_REPLAY = 64` matched dependencies) are replayed ahead of
   it inside the same rolled-back session, so a transaction that depends on one
   already admitted is preflighted against the state it will actually see — as
   nodeos does with its pending block. Unrelated pooled traffic (and failing
   pushes with no matching dependencies) pay zero pool replays. Any remaining
   failure is refused to the sender with the nodeos exception type for that
   failure and never enters the mempool. A transaction that is valid but does
   not fit the pending block is admitted: it belongs in a later block.
6. Take the mempool write lock, prune if necessary, and atomically perform the
   final ID/capacity check and insertion. A full pool is an **error** to the
   sender (`mempool refused transaction: …`), not a silent "accepted": `issueTx`
   never answers with a tx id it will not build.

The final insertion is intentionally the deduplication point. Several identical
requests may complete preflight concurrently, but at most one becomes a pool
entry.

The payer's queued CPU reservation is the sum of the measured CPU of its pooled
transactions plus `min_transaction_cpu_usage` for every entry whose cost was
never measured (a deferred or block-full transaction re-queued without its
preflight cost), and never less than `min_transaction_cpu_usage` per queued
transaction (`PendingPayerUsage::queued_cpu_points`). A pool that mixes measured
and unmeasured entries therefore reserves `measured + min_cpu`, not just
`measured`. Deferral during block building and rollback of a rejected block both
restore the measured CPU, so a deferral does not shrink the reservation to the
floor.

### Submission and execution status

`pulsevm.issueTx` and the Nodeos-compatible `push_transaction` return an
`admitted` status and transaction ID after local mempool admission. A
transaction that fails the speculative preflight is refused at push and has no
transaction ID to poll. After admission, the status is `admitted` until it is
`included` or `expired` (or `unknown` when the bounded cache has no record);
`execution_failed` is never reported for an admitted transaction. Query
`pulsevm.getTransactionStatus` with that ID, or POST the same `tx_id` to
`/v1/chain/get_transaction_status`, to read the latest outcome known by this
node: `admitted`, `included`, `expired`, or `unknown`. The response also carries
an advisory `last_error` with the last local or peer-reported execution error;
it never changes `status` and is not final. A transaction that does not fit the
block being built, or that fails later against changed state, stays pooled until
its expiry: the builder returns it for the next block instead of dropping it, so
a burst larger than one block is included across consecutive blocks instead of
losing its tail. A transaction that failed against unchanged state is not
retried on the very next block: it backs off for a few blocks (doubling per
consecutive failure, capped) and the block timer does not wake the builder for
it, so one failing transaction cannot turn the chain into a block every slot for
its whole lifetime. This status is advisory and not part of a block. An accepted
inclusion overrides it, so confirm payments from the block or history.

`expired` is final: it is reported only once no block can include the
transaction any more, so a client may re-sign on it without paying twice.
Validation lets a block stamped T carry a transaction whose expiration E is at
or after T, and every block after the accepted head is stamped later than the
head. So `expired` is reported once this node has accepted a block stamped at
or after E without the transaction in it, and not before, whatever the wall
clock says. Until then the answer stays `admitted`, even after this node's pool
has dropped the transaction (at its expiry, or at the pool's 300 s TTL if that
comes first): a block built before E, by this or another producer, may still be
accepted later. Reading `expired` by wall clock let a slow block turn an
`expired` into `included`. On an idle chain the window closes with the first
empty block stamped at or after E, so normally within one or two
`empty_block_interval_ms` of E (plus the time to accept that block).

A state sync jumps the node past blocks it never accepts, so their inclusions
are never recorded here. When the sync installs, `admitted` entries are
forgotten (they read `unknown`, or `admitted` while still pooled): otherwise a
later accepted block could report `expired` for a transaction included in a
skipped block, and a client re-signing on that could pay twice. Any advisory
`last_error` on an admitted entry is cleared with it because sync changes the
state against which it was observed. `unknown` claims nothing either way. `included` and
`expired` remain because accepted blocks decided them; the accepted head moves to
the synced block. Untested: transactions gossiped to a node while it is still
syncing.

These outcomes are node-local and held in a bounded in-memory cache of the last
10,000 transactions (`MAX_TRACKED_TRANSACTION_STATUSES`), seeded at startup
from the accepted `block_log` tail so recent `included` statuses survive clean
restarts and `kill -9`.
`included` ages out like every other status: in the rehearsal an `included`
status read `unknown` 48 s later, during a ~220 tx/s flood, after ~10,500 later
transactions had displaced it. `included` means the node accepted a block
containing the transaction. For durable proof read the block (`get_block` at
the reported `block_num`, and find the id in it) or a history service fed by
this chain's state history (`get_transaction` there; this node does not serve
`/v1/history`); exchange-facing clients must confirm inclusion that way rather
than rely on `get_transaction_status` indefinitely.
`unknown` means this node has no record (it did not see the transaction, the
status aged out past the 10,000-entry window, or the node state-synced past it);
it is not "not executed" and not a reason to re-sign. The cache size is not raised here: a
larger one only moves the horizon (100,000 is about 7.5 minutes at the same
rate) and admission rescans the cache's order list on every new transaction, so
its cost grows with the size. A failed transaction has no block receipt, so
nothing in the accepted chain can verify an execution error: `last_error` is
advisory and may come from this node's build attempt or from a peer notice. A
peer notice never changes `status` and is not relayed, so an unauthenticated
peer cannot make an exchange see a final failure.

If a service has not installed admission state yet, the cheap checks fall back
to the controller read lock, measured separately. Speculative execution always
takes the controller write lock because transaction execution mutates the shared
arena undo stack.

## 4. Controller and database lock boundary

Block build and block verification retain the controller's exclusive lock:
they mutate controller fields, the live database, and the arena undo stack.
Admission's cheap checks use the installed state handle without that lock, but
its speculative execution takes the controller write lock because it opens and
undoes an arena session and executes actions.

```text
Block build / verify                         Admission
--------------------                         ---------
Controller write lock                        cheap copy checks (no lock)
  mutate pending state                       controller write lock
  manage undo sessions                         execute speculatively, undo
  execute actions                              insert into mempool
```

The shared arena has its own mutex. Individual database calls serialize on that
mutex, so the cheap checks avoid controller-lock queueing, not all state
contention. The mutex protects memory safety; it does not make the series of
reads in one admission atomic.

### Live-state semantics

Speculative preflight runs under the controller lock against the preferred
state, which may include an unaccepted pending block. For example, it may see an
account created in a pending block that is later rejected. In that case a
transaction referring to that account can be admitted and later fail
authoritative execution; it stays pooled with `last_error` until expiry. The
converse is also possible: a preflight may reject a transaction based on a live
state that subsequently changes.

This behavior is safe because admission is advisory. It must not be treated as
an inclusion guarantee or as a transactionally coherent state read.

During block production, action-execution failures are returned to the pool for
a later block and execution continues with later transactions. If every
transaction in a non-empty batch fails, the producer completes that wake-up
with a valid empty block instead of returning a block-build error. A direct
build against an already-empty pool remains gated; the timer only wakes block
production when the pool contains transactions.

Obtaining both concurrency and coherent reads requires a larger design:
versioned database snapshots/MVCC, or a separate producer execution pipeline
with an explicitly published state version.

## 5. Detached block batches

`build_block` and `verify_block` detach the live mempool before their expensive
execution phase. The detached `MempoolBatch` owns the prior queue while the
live pool accepts incoming transactions.

The live pool retains reservations for every detached transaction ID. A
reservation:

- counts toward the 10,000-transaction capacity;
- rejects re-gossip of an in-flight ID; and
- prevents newly admitted transactions from displacing deferred transactions
  when the batch is merged back.

On batch completion, reservations are released and transactions the controller
deferred are prepended ahead of transactions admitted during execution. The
original expiry deadline is retained; merging never extends a transaction's
local lifetime.

## 6. Expiry and capacity policy

The mempool hard cap is 10,000 transactions. An entry's effective local expiry
is the earlier of:

- its signed transaction expiration; and
- first-seen time plus the five-minute local TTL.

This bounds memory use even when a sender supplies an excessively long signed
expiration. Expiry is checked on admission, by the block timer, and while
building a block. It is local policy and does not alter a transaction's signed
expiration or consensus validity.

## 7. Observability and validation

`AdmissionMetrics` records state-backed versus fallback preflights and aggregate
and maximum waits for the controller fallback and mempool locks. `VirtualMachine::gather`
exports these counters and gauges through MetalGo's `/ext/metrics` endpoint as
`pulsevm_admission_state_preflights_total`,
`pulsevm_admission_fallback_controller_preflights_total`,
`pulsevm_admission_controller_lock_wait_nanoseconds_total`,
`pulsevm_admission_controller_lock_wait_max_nanoseconds`,
`pulsevm_admission_mempool_lock_wait_nanoseconds_total`, and
`pulsevm_admission_mempool_lock_wait_max_nanoseconds`.

The test suite covers:

- TTL pruning, capacity, reservations, and merge order;
- ingress during the actual build and verification handoff;
- exactly-once handling of concurrent duplicate submissions; and
- a five-node tmpnet soak that sends 128 signed requests with 32 concurrent
  clients and verifies every admitted transaction is eventually applied.

The soak records request latency, but it is not a hardware-independent
throughput claim. It includes local HTTP, MetalGo-to-VM transport, JSON-RPC,
signature recovery, database reads, and scheduling.

## 8. Current limitations and follow-up work

- The database mutex remains a contention point during execution.
- Admission preflight has no atomic snapshot and can see speculative state.
- Admission metrics still lack a database-mutex wait metric for full production
  lock attribution.
- A longer release-build load test, with before/after baselines and multiple
  ingress nodes, is needed before making sustained-throughput claims.
- The admission window check deducts the payer's outstanding node-local
  subjective bill (`#86`) before signature recovery, matching the budget
  execution enforces. There is no per-payer pending bound, and note that pushes
  refused by speculative preflight are rolled back before billing (`0` on-chain
  and `0` subjective bill): the subjective bill bounds transactions that passed
  preflight and failed later at block build, not pushes refused at preflight
  (see `docs/resource-model.md` §5.2).
