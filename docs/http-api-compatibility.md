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

PulseVM currently registers these `/v1/chain` methods:

- `get_info`, `get_account`, `get_block`, `get_block_info`
- `get_abi`, `get_raw_abi`, `get_table_rows`, `get_table_by_scope`
- `get_currency_balance`, `get_currency_stats`, `get_code_hash`
- `get_required_keys`, `push_transaction`, and `send_transaction`

Requests use JSON POST bodies. `push_transaction` and `send_transaction`
accept the Antelope packed transaction fields and submit through PulseVM's
transaction admission path. Unsupported methods return an Antelope-shaped
404 response.

`get_block` returns each packed transaction together with its structurally
decoded transaction and action objects (account, action name, authorization,
and raw action data bytes). It does not ABI-decode action data into contract
fields; pollers use the chain's ABI for that step. Generated receipts that only
carry a transaction ID cannot return the original packed transaction.

## Errors

Failures use nodeos's body (`code`, `message`, `error.code`, `error.name`,
`error.what`, `error.details`), with the HTTP status nodeos gives the same
failure and a body `code` equal to it:

| Failure | HTTP | `error.name` (code) |
|---|---|---|
| Body that does not parse into the route's parameters | 400 | `invalid_http_request` (3200006) |
| Unknown account (`get_account`, `get_abi`, `get_raw_abi`, `get_code_hash`, a token or table contract) | 400 | `account_query_exception` (3060002) |
| Block not held by this node (below the first block it has, or in the future) | 400 | `unknown_block_exception` (3100002) |
| Keys do not satisfy the declared authorization | 401 | `unsatisfied_authorization` (3090003) |
| Transaction expired | 500 | `expired_tx_exception` (3040005) |
| Expiration too far ahead | 500 | `tx_exp_too_far_exception` (3040006) |
| Duplicate of an already included transaction | 409 | `tx_duplicate` (3040008) |
| Malformed packed transaction or signature | 500 | `packed_transaction_type_exception` (3010010) |
| Any other rejected transaction (for example a missing contract account) | 500 | `transaction_exception` (3040000) |

Submitting a transaction that is still waiting in the mempool is not an error:
the route answers 200 with the same transaction id. `invalid_ref_block_exception`
(3040007) is not produced because PulseVM does not check TaPoS.

`get_info.earliest_available_block_num` is the lowest block the node can serve.
`block_cpu_limit` is in PulseVM CPU points, not microseconds (a converted chain
scales it by 15000 against its source), and the `uint64` fields of `get_info`
above 2^32 are JSON strings, as in nodeos. K1 public keys in `get_account` and
`get_required_keys` are printed in the legacy `EOS...` spelling.

## Browser clients

Successful `/rpc` and `/v1/chain/*` responses include CORS headers for public
browser clients. `OPTIONS` requests return a preflight response allowing `POST`
and the `Content-Type` header. Credentialed cross-origin requests are not
enabled; wallet authorization is carried by transaction signatures.

The API only provides chain behavior and state that exist on the selected
PulseVM chain. An Antelope-compatible route does not imply that a particular
token contract, account, table, or wallet is deployed there.
