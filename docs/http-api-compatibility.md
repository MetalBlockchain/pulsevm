# HTTP API compatibility

PulseVM exposes its native JSON-RPC API at `/rpc` and a nodeos-compatible
Antelope API for wallet and application clients. On MetalGo, call the chain
through:

```text
http://<node>:9650/ext/bc/<blockchain-id>/v1/chain/<method>
```

Each method is registered as an exact route because MetalGo registers VM
handlers by exact path. Appending a method to a single `/v1/chain` route does
not work with the supported MetalGo router.

## Supported chain methods

Every route below is registered as an exact path. Served natively:

- `get_info`, `get_account`, `get_block`, `get_block_info`, `get_block_header`,
  `get_raw_block`
- `get_abi`, `get_raw_abi`, `get_code`, `get_raw_code_and_abi`, `get_code_hash`
- `get_table_rows`, `get_table_by_scope`, `get_currency_balance`,
  `get_currency_stats`
- `get_required_keys`, `get_transaction_id`, `get_transaction_status`
- `get_producers`, `get_producer_schedule`, `get_activated_protocol_features`,
  `get_consensus_parameters`
- `push_transaction`, `send_transaction`, `push_transactions`, `send_transaction2`
- `/v1/node/get_supported_apis`, which lists exactly the routes above (a test
  compares it with what the router actually serves)

Requests use JSON POST bodies. Submission routes accept the Antelope packed
transaction fields and go through PulseVM's admission path.

Routes nodeos 5 serves that PulseVM cannot answer, and what they return instead.
Each is registered so the answer is nodeos's JSON error and not the router's
plain-text `404 page not found`:

| Route | Answer | Why |
|---|---|---|
| `get_block_header_state` | 501 | PulseVM has no DPoS `block_header_state` |
| `get_scheduled_transactions` | 501 | the deferred-transaction table is not exposed over HTTP |
| `compute_transaction`, `send_read_only_transaction` | 501 | a transaction runs only when a block is built |
| `push_block` | 501 | blocks reach PulseVM only through MetalGo consensus; a pushed block is never applied |
| `get_accounts_by_authorizers` | 404 `Unknown Endpoint` | nodeos 5.0.3 does not serve it either |
| any other path | 404 `Unknown Endpoint` | as nodeos |

A path that was never registered with the MetalGo router still gets the
router's own plain-text 404: the node cannot answer a path it is not routed.

The 501 routes, like every route that takes parameters, first refuse an empty
body with nodeos's 400 (see Errors), so `push_block` with `{}` answers exactly
what nodeos 5.0.3 answers. nodeos itself answers any other `push_block` body
with 202 `{}` and drops a block it cannot apply without reporting it; PulseVM
says it does not take blocks this way instead of imitating that. A `push_block`
body over the 64 KiB query limit gets the 413 before the 501.

Notes on individual routes:

- `get_info.server_version_string` keeps the Leap-compatible `v5.0.3` prefix
  and appends this PulseVM build's id, so client diagnostics identify the
  running binary rather than reporting only the upstream compatibility target.
- `get_block` returns each packed transaction with its structurally decoded
  transaction and action objects (action data stays raw bytes; pollers use the
  chain's ABI). Blocks carry `header_extensions` (as `[[id, "hex"]]`) and
  `block_extensions`. `get_raw_block` is the block without the derived `id`,
  `block_num` and `ref_block_prefix`; `get_block_header` answers
  `{id, signed_block_header}` (plus `block_extensions` with
  `include_extensions`).
- `send_transaction2` answers 202 with `{transaction_id, processed}`. With
  `return_failure_trace: true` — the default when the field is absent — a
  failure raised while nodeos would execute the transaction (a transaction
  exception, expiration too far, unsatisfied authorization) is a 202 whose
  `processed.except` carries it; an explicit `false` answers the typed error
  instead. Expiry, a duplicate and an undecodable transaction stay errors, as
  in nodeos. Because PulseVM runs a transaction only when its block is built,
  `processed` has no receipt and no action traces: poll
  `get_transaction_status`. `retry_trx` is accepted and ignored.
- **cleos (Leap 5.0.3) prints `failed transaction` for a push that was
  admitted.** cleos's `print_result` starts from `status = "failed"` and only
  replaces it with `processed.receipt.status` when `receipt` is an object
  ([main.cpp L665-L711](https://github.com/AntelopeIO/leap/blob/v5.0.3/programs/cleos/main.cpp#L665-L711)).
  PulseVM sends `receipt: null` because at admission nothing has run, so cleos
  prints `failed transaction: <id>  <unknown> bytes  <unknown> us` and no
  exception. The exit code is still 0: `get_return_code` only fails when
  `processed.except` is an object
  ([L639-L663](https://github.com/AntelopeIO/leap/blob/v5.0.3/programs/cleos/main.cpp#L639-L663)).
  There is no honest receipt to send instead. Any receipt object makes cleos
  print its `status`, the action traces and "transaction executed locally,
  but may not be confirmed by the network yet", and it also reads
  `net_usage_words` and `cpu_usage_us`; none of that exists before the block
  is built, and an invented `executed` receipt would tell an operator a
  transaction ran that may still fail or expire. So the answer is unchanged.
  To check a push from cleos, use `cleos -j` (prints the JSON response, exit
  code from `processed.except`) or `--use-old-send-rpc` / `--use-old-rpc`
  (PulseVM's `send_transaction` / `push_transaction` answer
  `{transaction_id, status}` with no `processed`, which cleos prints as JSON),
  and confirm with `get_transaction_status`.
- `push_transaction` executes the transaction speculatively against current
  state before admitting it. A transaction that fails execution is refused with
  the nodeos transaction exception and its error detail, and is not admitted;
  there is no transaction id to poll. A transaction that passes is `admitted`
  and remains so until it is `included` or `expired`; `execution_failed` is
  never reported for an admitted transaction.
- `get_transaction_status` answers `{tx_id, status, block_num, last_error}` with
  `status` one of `admitted`, `included`, `expired` or `unknown`, as known to
  this node. `last_error` is advisory: it carries the last local or peer-reported
  execution error, never changes `status`, and is not final. A peer notice
  never changes a status and is not relayed. A transaction that does not fit
  the block being built, or that fails later against changed state, stays
  pooled for a later block until expiry, so a burst larger than one block is
  included across consecutive blocks instead of losing its tail.
  `expired` is final: it is reported only
  after this node has accepted a block stamped at or after the transaction's
  expiration that did not include it, since no later block may (validation
  allows a block stamped T only for expirations at or after T). It is not
  decided by wall clock, so a transaction past its expiration reads `admitted`
  while a block stamped before it could still be accepted, and a client that
  re-signs on `expired` cannot pay twice when this node observed the decisive
  blocks. A state sync is an exception to that guarantee: skipped blocks are
  never accepted by this node, so it cannot know what they included. Sync drops
  `admitted` entries and their advisory `last_error` (they then read `unknown`,
  or `admitted` while still in this node's pool) instead of later reading them
  `expired`. Treat either status after a sync as inconclusive and check trusted
  history before retrying. `included` and `expired` entries remain because
  accepted blocks decided them. Not tested: transactions gossiped into a node
  while it is still syncing. Details in
  [mempool admission](mempool-admission.md#submission-and-execution-status).
- `get_transaction_status` is a short-lived, node-local cache, not a record:
  it holds the last 10,000 transaction outcomes in memory. In the rehearsal an
  `included` status read `unknown` 48 s later, during a ~220 tx/s flood, after
  ~10,500 later transactions had pushed it out. `included` ages out like
  everything else, and a restart empties the store. A client that moves money
  (an exchange crediting or re-sending a withdrawal) must confirm inclusion
  from the block (`get_block` at the `block_num` the `included` status gave,
  and the transaction id in it) or from a history service fed by this chain's
  state history (`get_transaction` there; this node does not serve
  `/v1/history`), not by polling `get_transaction_status` indefinitely.
  `unknown` means "this node has no record", never "not executed", and is not
  a reason to re-sign.
- `push_transactions` takes an array and answers 202 with one entry per
  transaction; a failed one has an all-zero id and the failure as text in
  `processed.error`. An empty array answers `[]` (nodeos 5.0.3 fails with a
  C++ `out_of_range` there; that is not copied).
- `get_producers` reads the system contract's `producers` table through its
  votes index and lists `owner`, `producer_authority`, `url`, `total_votes`,
  `producer_key` for active producers. `json` is ignored (nodeos always decodes).
  `total_votes` is the contract's value; nodeos's own figure differed from the
  table value in the conformance run and the cause is not established, so
  treat the vote numbers as the contract's. As in nodeos, an empty object body
  is a 400 "A Request body is required". A chain without the system contract
  answers the table-query error below.
- `get_activated_protocol_features` lists PulseVM's own protocol upgrades by
  digest and activation block. They are not nodeos's built-in features, so
  `description_digest` is zeros and `dependencies` / `specification` are empty.
- `get_consensus_parameters` returns the live `chain_config` and the (constant)
  WASM limits; `max_call_depth` is 251 where nodeos reports 300.
- `get_producer_schedule` has no `pending` or `proposed`: a schedule change
  applies at once.
- `get_code` / `get_raw_code_and_abi` return the wasm as base64 (`code_as_wasm`
  is ignored); an account with no contract has empty `wasm`.
- `get_transaction_id` takes the un-exploded transaction (action data as hex).
- For an account with no contract, `get_abi` answers 200 with only
  `account_name` (no `abi` field) and `get_raw_abi` answers `abi: ""`, an
  all-zero `code_hash` and the `abi_hash` of the empty ABI bytes, sha256("") =
  `e3b0c442...b855`, as nodeos computes it over the stored bytes.
- `get_currency_balance` and `get_currency_stats` read a field the body omits
  as its default, as nodeos (fc) does: no `account` is the empty name, no
  `symbol` the empty symbol. The contract must exist (else 400
  `account_query_exception`) and its ABI must declare the `accounts` /
  `stat` table (else 500 `contract_table_query_exception`, "Table accounts is
  not specified in the ABI"); a contract that declares it but holds no rows
  answers `[]` / `{}`.
- `get_table_by_scope` treats `code` and `table` as filters: without them, or
  for a code that does not exist, it answers 200 with no rows, as nodeos does.

## Errors

Failures use nodeos's body (`code`, `message`, `error.code`, `error.name`,
`error.what`, `error.details`), with the HTTP status nodeos gives the same
failure and a body `code` equal to it:

| Failure | HTTP | `error.name` (code) |
|---|---|---|
| Body that does not parse into the route's parameters | 400 | `invalid_http_request` (3200006) |
| Empty body on a route that takes parameters (every route except `get_info`, `get_activated_protocol_features`, `get_consensus_parameters`, `get_producer_schedule`): nothing, or `{}` with only spaces or tabs inside, after trimming spaces. `get_transaction_id` and `get_transaction_status` count only a zero-length body | 400 | `invalid_http_request` (3200006), "A Request body is required" |
| Unknown account (`get_account`, `get_abi`, `get_raw_abi`, `get_code_hash`, a token or table contract) | 400 | `account_query_exception` (3060002) |
| Block not held by this node (below the first block it has, or in the future) | 400 | `unknown_block_exception` (3100002) |
| `get_block`, `get_block_header`, `get_raw_block`, `get_block_info`: numeric `block_num` / `block_num_or_id` past 2^32 or negative (wraps in fc to a block nobody has), or hex shorter than a block id | 400 | `unknown_block_exception` (3100002) |
| `get_block`, `get_block_header`, `get_raw_block`: `block_num_or_id` that is empty, longer than 64 characters, or neither a number nor hex | 500 | `block_id_type_exception` (3010008) |
| `get_block_info` with a `block_num` that is not a numeric integer (a block id or non-numeric text, say) | 400 | `invalid_http_request` (3200006) |
| Keys do not satisfy the declared authorization (`get_required_keys`) | 401 | `unsatisfied_authorization` (3090003) |
| Keys do not satisfy the declared authorization (a push route) | 500 | `unsatisfied_authorization` (3090003) |
| Contract `eosio_assert` failure | 500 | `eosio_assert_message_exception` (3050003) |
| Contract `eosio_assert_code` failure | 500 | `eosio_assert_code_exception` (3050004) |
| Missing required authority inside action execution (`require_auth` / `require_auth2`) | 500 | `missing_auth_exception` (3090004) |
| Account name already exists (`newaccount`) | 500 | `account_name_exists_exception` (3050001) |
| Transaction or account RAM limit exceeded | 500 | `ram_usage_exceeded` (3080001) |
| Transaction or account NET limit exceeded | 500 | `tx_net_usage_exceeded` (3080002) |
| Transaction or account CPU limit exceeded | 500 | `tx_cpu_usage_exceeded` (3080004) |
| Wall-clock transaction deadline exceeded | 500 | `deadline_exception` (3080006) |
| Transaction expired (see the note on idle chains below) | 500 | `expired_tx_exception` (3040005) |
| Expiration too far ahead | 500 | `tx_exp_too_far_exception` (3040006) |
| Duplicate of an already included transaction | 409 | `tx_duplicate` (3040008) |
| Malformed packed transaction or signature | 500 | `packed_transaction_type_exception` (3010010) |
| Any other rejected transaction (for example a missing contract account) | 500 | `transaction_exception` (3040000) |
| `get_table_rows` for a table not in the ABI, an unsupported secondary key type or a bad `index_position`; `get_currency_balance` / `get_currency_stats` on a contract whose ABI has no `accounts` / `stat` table | 500 | `contract_table_query_exception` (3060003) |
| `get_required_keys` with no `transaction` | 500 | `transaction_type_exception` (3010006) |
| `send_transaction2` with no `transaction` | 500 | `packed_transaction_type_exception` (3010010) |

Submitting a transaction that is still waiting in the mempool is a duplicate:
the route answers 409 `tx_duplicate` (3040008), as nodeos does. A duplicate of
an already included transaction answers the same.

**Head time on an idle chain is up to `empty_block_interval_ms` old.** A client
that sets expiration from a recent block's time (eosjs or `@proton/js` with
`blocksBehind: N`, or a hand-built `head_block_time + 30 s`) loses that age from
its margin, about `(N + 1) x interval` for `blocksBehind`, and gets
`expired_tx_exception` once it reaches the margin: the rehearsal at 60000
refused such 30 s transactions after an idle minute. Clients that anchor on LIB,
and WharfKit, were unaffected. Keep `(blocksBehind + 1) x interval` well under
the client's expiration; the default 5000 with `blocksBehind: 3` and 30 s uses
about 20 s of it. See [the operations guide](xpr-cutover-operations.md).

**TaPoS is not enforced.** `ref_block_num` and `ref_block_prefix` are accepted
as sent, so `invalid_ref_block_exception` (3040007) is never produced and a
transaction is not pinned to the fork whose block it names. Replay protection
comes from the expiration check and the duplicate-transaction check. A client
that branches on 3040007 to refresh its reference block will never see it, and
a stale or wrong reference is not a reason a submission fails.

Why it is not a quick addition: nodeos keeps the last 65,536 block ids in
chain state (`block_summary`), which makes the check the same on every node.
PulseVM has no such state. Reading the block log instead would not be
deterministic: a node restored from a checkpoint or state-synced has no blocks
before its starting height, so two nodes could disagree about a transaction that
names an older block, which is a consensus split. The real fix is a new state
table, which changes the state hash and snapshot format, needs the XPR export to
carry the source chain's `block_summary` rows, and needs its own protocol
version. It is a post-cutover design item, not part of this release.

`get_info.earliest_available_block_num` is the lowest block the node can serve.
`block_cpu_limit` is in PulseVM CPU points, not microseconds (a converted chain
scales it by 15000 against its source), and the `uint64` fields of `get_info`
above 2^32 are JSON strings, as in nodeos. K1 public keys in `get_account`,
`get_required_keys`, `get_producer_schedule` and in ABI-decoded `get_table_rows`
and `get_producers` rows are printed in the legacy `EOS...` spelling on this
route (the JSON-RPC route keeps `PUB_K1_`). Rows are decoded without type
information at that point, so a string field whose whole value is a valid
`PUB_K1_` key is respelled too; a string that merely contains one is not.

`get_account` decodes `total_resources`, `self_delegated_bandwidth`,
`refund_request`, `voter_info` and `rex_info` from the matching rows in the
configured system-contract ABI. A missing row is returned as `null`, matching
nodeos; present rows use the ABI's declared struct names.

`get_table_rows` secondary indexes: `i64`, `name` and `float64`. `i128`,
`float128`, `sha256` and `ripemd160` are stored by the database but have no
range reader yet, so they answer `contract_table_query_exception` with
"Unsupported secondary index type".

A `float128` field in a row decoded with `json: true` is printed as nodeos
prints it: `"0x"` and the 16 bytes in memory (little-endian) order, lowercase,
so `1.0` is `"0x0000000000000000000000000000ff3f"` (fc's `to_variant` for
`float128_t` in Leap 5.0.3's `database_utils.hpp`). It used to answer a 500.

## Browser clients

Successful `/rpc` and `/v1/chain/*` responses include CORS headers for public
browser clients. `OPTIONS` requests return a preflight response allowing `POST`
and the `Content-Type` header. Credentialed cross-origin requests are not
enabled; wallet authorization is carried by transaction signatures.

The API only provides chain behavior and state that exist on the selected
PulseVM chain. An Antelope-compatible route does not imply that a particular
token contract, account, table, or wallet is deployed there.
