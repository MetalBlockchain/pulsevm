use jsonrpsee::types::ErrorObjectOwned;
use pulsevm_core::{
    Name,
    crypto::Signature,
    id::Id,
    transaction::TransactionCompression,
    utils::StringFlex,
};
use pulsevm_crypto::{
    AuthorityPublicKey,
    Bytes,
};
mod routes;

use pulsevm_grpc::http::{
    self,
    Element,
};
use serde::{
    Deserialize,
    Deserializer,
    de::Error as _,
};
use serde_json::{
    Value,
    json,
};
use tonic::{
    Response,
    Status,
};

use crate::{
    api::leap_error::{
        INVALID_HTTP_REQUEST,
        LeapError,
        NOT_IMPLEMENTED,
        PACKED_TRANSACTION_TYPE,
        TRANSACTION_EXCEPTION,
        TRANSACTION_TYPE,
        UNKNOWN_ENDPOINT,
        UNSATISFIED_AUTHORIZATION,
    },
    chain::RpcService,
};

/// Largest request body any route accepts: a pushed transaction, which is hex
/// of up to `MAX_UNCOMPRESSED_PACKED_TRX_SIZE` bytes (two characters per byte)
/// plus signatures and JSON framing. Everything else is a small query.
pub const MAX_SUBMIT_BODY_BYTES: usize =
    2 * pulsevm_constants::MAX_UNCOMPRESSED_PACKED_TRX_SIZE + 1024 * 1024;

/// Largest body for the read-only query routes. Their requests are a handful of
/// short fields, so a body past this is not a query; refuse it before parsing.
pub const MAX_QUERY_BODY_BYTES: usize = 64 * 1024;

/// The body-size ceiling for a request to `url`. Routes whose body is a
/// transaction (the nodeos-style push routes, `get_required_keys`, and the
/// `pulsevm.*` JSON-RPC route, whose method is only known after parsing) may be
/// large; every other nodeos route is a small query.
pub fn max_body_bytes(url: &str) -> usize {
    match extract_method(url).as_deref() {
        // get_required_keys is read-only but its body is a whole transaction.
        Some("push_transaction")
        | Some("push_transactions")
        | Some("send_transaction")
        | Some("send_transaction2")
        | Some("get_required_keys") => MAX_SUBMIT_BODY_BYTES,
        Some(_) => MAX_QUERY_BODY_BYTES,
        None => MAX_SUBMIT_BODY_BYTES,
    }
}

/// HTTP 413 in nodeos' error shape, for a body over [`max_body_bytes`].
pub fn body_too_large(limit: usize) -> Response<http::HandleSimpleHttpResponse> {
    let message = format!("request body exceeds the {limit} byte limit");
    let mut body = json!({
        "code": 413,
        "message": message,
        "error": {"code": 0, "name": "payload_too_large", "what": message, "details": []}
    })
    .to_string()
    .into_bytes();
    body.shrink_to_fit();
    Response::new(http::HandleSimpleHttpResponse {
        code: 413,
        headers: vec![Element {
            key: "Content-Type".to_string(),
            values: vec!["application/json".to_string()],
        }],
        body,
    })
}

/// MetalGo's HTTP router requires exact paths for VM handlers. Register every
/// supported Antelope chain endpoint so standard clients can call
/// `/v1/chain/{method}` directly.
///
/// A route listed here is not necessarily served: see [`NOT_IMPLEMENTED_METHODS`]
/// and [`UNSERVED_METHODS`]. They are registered anyway so a client gets nodeos's
/// JSON error instead of the router's plain-text `404 page not found`.
pub const CHAIN_HANDLER_METHODS: &[&str] = &[
    "get_info",
    "get_account",
    "get_block",
    "get_block_info",
    "get_block_header",
    "get_raw_block",
    "get_block_header_state",
    "get_abi",
    "get_raw_abi",
    "get_code",
    "get_raw_code_and_abi",
    "get_table_rows",
    "get_table_by_scope",
    "get_currency_balance",
    "get_currency_stats",
    "get_code_hash",
    "get_transaction_status",
    "get_transaction_id",
    "get_required_keys",
    "get_producers",
    "get_producer_schedule",
    "get_activated_protocol_features",
    "get_consensus_parameters",
    "get_scheduled_transactions",
    "get_accounts_by_authorizers",
    "push_transaction",
    "push_transactions",
    "send_transaction",
    "send_transaction2",
    "compute_transaction",
    "send_read_only_transaction",
    "push_block",
];

/// The `/v1/node` routes, registered the same way.
pub const NODE_HANDLER_METHODS: &[&str] = &["get_supported_apis"];

/// Routes nodeos 5 serves that this node cannot, with the reason clients are
/// told. They answer 501 in nodeos's error shape.
pub const NOT_IMPLEMENTED_METHODS: &[(&str, &str)] = &[
    (
        "get_block_header_state",
        "PulseVM has no DPoS block_header_state to report",
    ),
    (
        "get_scheduled_transactions",
        "PulseVM does not expose its deferred-transaction table over HTTP",
    ),
    (
        "compute_transaction",
        "PulseVM executes transactions only when a block is built",
    ),
    (
        "send_read_only_transaction",
        "PulseVM executes transactions only when a block is built",
    ),
    (
        "push_block",
        "blocks reach PulseVM only through MetalGo consensus",
    ),
];

/// The chain routes nodeos 5.0.3 registers as `no_params` or
/// `possible_no_params` (chain_api_plugin.cpp). Every other route it serves is
/// `params_required`, and its http_plugin refuses an empty body for those before
/// the route runs.
const OPTIONAL_BODY_METHODS: &[&str] = &[
    "get_info",
    "get_activated_protocol_features",
    "get_consensus_parameters",
    "get_producer_schedule",
];

/// nodeos's `is_empty_content` (http_plugin.hpp): spaces (only spaces) are
/// trimmed from both ends, and what is left is nothing, or a pair of braces with
/// only spaces and tabs between them.
fn is_empty_content(body: &str) -> bool {
    let trimmed = body.trim_matches(' ');
    if trimmed.is_empty() {
        return true;
    }
    trimmed.len() > 1
        && trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && trimmed[1..trimmed.len() - 1]
            .bytes()
            .all(|b| b == b' ' || b == b'\t')
}

/// Whether nodeos would refuse this body as missing for `method` before
/// running it. `get_transaction_id` and `get_transaction_status` have their own
/// parse_params in chain_api_plugin.cpp that only checks for a zero-length body.
fn body_is_missing(method: &str, body: &str) -> bool {
    if OPTIONAL_BODY_METHODS.contains(&method) || UNSERVED_METHODS.contains(&method) {
        return false;
    }
    if !CHAIN_HANDLER_METHODS.contains(&method) {
        return false;
    }
    match method {
        "get_transaction_id" | "get_transaction_status" => body.is_empty(),
        _ => is_empty_content(body),
    }
}

/// Routes nodeos 5.0.3 itself does not serve (they live in a later release or a
/// plugin), answered with its 404 `Unknown Endpoint` so a client sees the same
/// thing on both nodes.
pub const UNSERVED_METHODS: &[&str] = &["get_accounts_by_authorizers"];

/// Every API this node actually serves, as nodeos's `get_supported_apis` lists
/// them: sorted, `/v1/<namespace>/<method>`.
pub fn supported_apis() -> Vec<String> {
    let mut apis: Vec<String> = CHAIN_HANDLER_METHODS
        .iter()
        .filter(|method| {
            !NOT_IMPLEMENTED_METHODS.iter().any(|(m, _)| m == *method)
                && !UNSERVED_METHODS.contains(method)
        })
        .map(|method| format!("/v1/chain/{method}"))
        .collect();
    apis.extend(
        NODE_HANDLER_METHODS
            .iter()
            .map(|method| format!("/v1/node/{method}")),
    );
    apis.sort();
    apis
}

pub async fn handle_nodeos_request(
    rpc_service: &RpcService,
    url: &str,
    body: &str,
) -> Result<Response<http::HandleSimpleHttpResponse>, Status> {
    let route = extract_route(url).ok_or_else(|| Status::not_found("unknown chain endpoint"))?;

    let (code, body) = match route {
        (Namespace::Node, "get_supported_apis") => routes::handle_get_supported_apis(),
        (Namespace::Node, _) => unknown_endpoint(),
        (Namespace::Chain, method) if body_is_missing(method, body) => (
            INVALID_HTTP_REQUEST.http,
            INVALID_HTTP_REQUEST.body("A Request body is required"),
        ),
        (Namespace::Chain, method) => match method {
            "get_info" => handle_get_info(rpc_service).await,
            "get_account" => handle_get_account(rpc_service, body).await,
            "get_block" => handle_get_block(rpc_service, body).await,
            "get_block_info" => handle_get_block_info(rpc_service, body).await,
            "get_block_header" => routes::handle_get_block_header(rpc_service, body).await,
            "get_raw_block" => routes::handle_get_raw_block(rpc_service, body).await,
            "get_abi" => handle_get_abi(rpc_service, body).await,
            "get_raw_abi" => handle_get_raw_abi(rpc_service, body).await,
            "get_code" => routes::handle_get_code(rpc_service, body).await,
            "get_raw_code_and_abi" => routes::handle_get_raw_code_and_abi(rpc_service, body).await,
            "get_table_rows" => handle_get_table_rows(rpc_service, body).await,
            "get_table_by_scope" => handle_get_table_by_scope(rpc_service, body).await,
            "get_currency_balance" => handle_get_currency_balance(rpc_service, body).await,
            "get_currency_stats" => handle_get_currency_stats(rpc_service, body).await,
            "get_code_hash" => handle_get_code_hash(rpc_service, body).await,
            "get_transaction_status" => handle_get_transaction_status(rpc_service, body).await,
            "get_transaction_id" => routes::handle_get_transaction_id(body),
            "get_required_keys" => handle_get_required_keys(rpc_service, body).await,
            "get_producers" => routes::handle_get_producers(rpc_service, body).await,
            "get_producer_schedule" => routes::handle_get_producer_schedule(rpc_service).await,
            "get_activated_protocol_features" => {
                routes::handle_get_activated_protocol_features(rpc_service, body).await
            }
            "get_consensus_parameters" => {
                routes::handle_get_consensus_parameters(rpc_service).await
            }
            "push_transaction" | "send_transaction" => {
                handle_push_transaction(rpc_service, body).await
            }
            "push_transactions" => routes::handle_push_transactions(rpc_service, body).await,
            "send_transaction2" => routes::handle_send_transaction2(rpc_service, body).await,
            other => match NOT_IMPLEMENTED_METHODS.iter().find(|(m, _)| *m == other) {
                Some((_, reason)) => not_implemented(other, reason),
                None => unknown_endpoint(),
            },
        },
    };

    Ok(Response::new(http::HandleSimpleHttpResponse {
        code,
        headers: vec![
            Element {
                key: "Content-Type".to_string(),
                values: vec!["application/json".to_string()],
            },
            Element {
                key: "Access-Control-Allow-Origin".to_string(),
                values: vec!["*".to_string()],
            },
            Element {
                key: "Access-Control-Allow-Methods".to_string(),
                values: vec!["POST, OPTIONS".to_string()],
            },
            Element {
                key: "Access-Control-Allow-Headers".to_string(),
                values: vec!["Content-Type".to_string()],
            },
        ],
        body: body.into_bytes(),
    }))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Namespace {
    Chain,
    Node,
}

/// The namespace and method a request URL names, without any query string.
fn extract_route(url: &str) -> Option<(Namespace, &str)> {
    [
        ("/v1/chain/", Namespace::Chain),
        ("/v1/node/", Namespace::Node),
    ]
    .into_iter()
    .find_map(|(prefix, namespace)| {
        url.split(prefix)
            .nth(1)
            .and_then(|rest| rest.split('?').next())
            .map(|method| (namespace, method))
    })
}

fn extract_method(url: &str) -> Option<String> {
    extract_route(url).map(|(_, method)| method.to_string())
}

/// nodeos's 404 for a path it does not route.
fn unknown_endpoint() -> (i32, String) {
    (
        UNKNOWN_ENDPOINT.http,
        UNKNOWN_ENDPOINT.body("Unknown Endpoint"),
    )
}

/// 501 for a nodeos route this node cannot serve, in nodeos's error shape.
fn not_implemented(method: &str, reason: &str) -> (i32, String) {
    (
        NOT_IMPLEMENTED.http,
        NOT_IMPLEMENTED.body(&format!("{method} is not served by PulseVM: {reason}")),
    )
}

fn error_body(status: i32, message: &str, error_name: &str) -> String {
    json!({
        "code": status,
        "message": message,
        "error": {
            "code": 0,
            "name": error_name,
            "what": message,
            "details": [{
                "message": message,
                "file": "",
                "line_number": 0,
                "method": ""
            }]
        }
    })
    .to_string()
}

/// nodeos's answer to a body it cannot parse into the route's parameters:
/// 400, `invalid_http_request`. The old shape carried a body `code` of 500
/// next to an HTTP 400, which clients reading the body saw as a node fault.
fn invalid_request() -> (i32, String) {
    (
        INVALID_HTTP_REQUEST.http,
        INVALID_HTTP_REQUEST.body("Unable to parse valid input from POST body"),
    )
}

/// A service error as an HTTP answer: the typed nodeos exception it carries,
/// or a plain 500 for an untyped fault.
fn rpc_failure(e: &ErrorObjectOwned) -> (i32, String) {
    match LeapError::from_rpc(e) {
        Some(typed) => (typed.http, typed.body(e.message())),
        None => (500, error_body(500, e.message(), "internal_error")),
    }
}

/// Like [`rpc_failure`] for the transaction routes, where an untyped failure
/// is still a `transaction_exception` as far as a broadcaster is concerned.
fn transaction_failure(e: &ErrorObjectOwned) -> (i32, String) {
    match LeapError::from_rpc(e) {
        // nodeos answers a push whose signature does not satisfy the declared
        // authorization with HTTP 500, keeping the unsatisfied_authorization
        // code (3090003). `get_required_keys` answers 401 for the same
        // condition, so the status is overridden here rather than in the
        // shared type (Paul, 2026-12-16).
        Some(typed) if typed.code == UNSATISFIED_AUTHORIZATION.code => {
            (500, typed.body_with_http(500, e.message()))
        }
        Some(typed) => (typed.http, typed.body(e.message())),
        None => (
            TRANSACTION_EXCEPTION.http,
            TRANSACTION_EXCEPTION.body(e.message()),
        ),
    }
}

/// The `get_info` fields nodeos declares as `uint64_t`.
const FC_UINT64_INFO_FIELDS: &[&str] = &[
    "virtual_block_cpu_limit",
    "virtual_block_net_limit",
    "block_cpu_limit",
    "block_net_limit",
    "total_cpu_weight",
    "total_net_weight",
];

/// fc writes a uint64 above `u32::MAX` as a JSON string (so JavaScript clients
/// do not round it) and a smaller one as a number. Mirror that for `fields`, so
/// a client sees the same type nodeos would send. The JSON-RPC route keeps plain
/// numbers because its typed Rust client deserializes them as `u64`.
fn stringify_wide_uint64(value: &mut Value, fields: &[&str]) {
    for field in fields {
        if let Some(number) = value.get(*field).and_then(Value::as_u64)
            && number > u64::from(u32::MAX)
        {
            value[*field] = Value::String(number.to_string());
        }
    }
}

async fn handle_get_info(rpc_service: &RpcService) -> (i32, String) {
    match rpc_service.get_info_compat().await {
        Ok(info) => {
            let mut info = serde_json::to_value(info).unwrap();
            stringify_wide_uint64(&mut info, FC_UINT64_INFO_FIELDS);
            (200, info.to_string())
        }
        Err(e) => rpc_failure(&e),
    }
}

/// Rewrite the K1 keys in `permissions[].required_auth.keys[]` to the legacy
/// `EOS...` spelling nodeos prints. Done here, on the HTTP route only: the
/// database layer's output is pinned against frozen reference fixtures and the
/// JSON-RPC clients read the modern form.
fn legacy_permission_keys(account: &mut Value) {
    let Some(permissions) = account.get_mut("permissions").and_then(Value::as_array_mut) else {
        return;
    };
    for permission in permissions {
        let Some(keys) = permission
            .pointer_mut("/required_auth/keys")
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        for entry in keys {
            let legacy = entry
                .get("key")
                .and_then(Value::as_str)
                .and_then(|key| AuthorityPublicKey::from_string(key).ok())
                .map(|key| key.to_legacy_string());
            if let Some(legacy) = legacy {
                entry["key"] = Value::String(legacy);
            }
        }
    }
}

/// nodeos prints a K1 key as `EOS...` wherever its ABI type is `public_key`;
/// PulseVM's ABI decoder prints `PUB_K1_...`. The decoded rows carry no type
/// information at this point, so any string that is exactly a valid K1 key is
/// respelled. A string field that merely contains a key, or has the prefix but
/// is not a valid key, is left alone.
fn legacy_keys_in_place(value: &mut Value) {
    match value {
        Value::String(text) if text.starts_with("PUB_K1_") => {
            if let Ok(key) = AuthorityPublicKey::from_string(text) {
                *text = key.to_legacy_string();
            }
        }
        Value::Array(items) => items.iter_mut().for_each(legacy_keys_in_place),
        Value::Object(map) => map.values_mut().for_each(legacy_keys_in_place),
        _ => {}
    }
}

async fn handle_get_account(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: AccountRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    match rpc_service
        .get_account_compat(req.account_name, req.expected_core_symbol)
        .await
    {
        Ok(mut account_info) => {
            legacy_permission_keys(&mut account_info);
            (200, account_info.to_string())
        }
        Err(e) => rpc_failure(&e),
    }
}

async fn handle_get_block(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: BlockRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    match rpc_service.get_block_compat(req.block_num_or_id.0).await {
        Ok(block) => (200, block_value(&block).to_string()),
        Err(e) => rpc_failure(&e),
    }
}

/// An extension list as nodeos prints it: `[[id, "hex"], ...]`.
fn extensions_json(extensions: &[(u16, Vec<u8>)]) -> Value {
    Value::Array(
        extensions
            .iter()
            .map(|(id, data)| json!([id, hex::encode(data)]))
            .collect(),
    )
}

/// A block in the `get_block` shape, with the extension lists nodeos always
/// prints. The core serializer leaves them out because the JSON-RPC route's
/// typed clients do not read them.
fn block_value(block: &pulsevm_core::block::SignedBlock) -> Value {
    let mut value = serde_json::to_value(block).unwrap();
    value["header_extensions"] =
        extensions_json(&block.signed_block_header.header.header_extensions);
    value["block_extensions"] = extensions_json(&block.block_extensions);
    value
}

async fn handle_get_block_info(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: BlockInfoRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    let block = match req.block_num {
        Some(block_num) => match rpc_service.get_block_compat(block_num.to_string()).await {
            Ok(b) => b,
            Err(e) => return rpc_failure(&e),
        },
        None => {
            return rpc_failure(
                &crate::api::leap_error::UNKNOWN_BLOCK
                    .rpc_error(format!("Could not find block: {}", req.raw_block_num)),
            );
        }
    };

    let block_num = block.block_num();

    let block_id = match block.id() {
        Ok(id) => id,
        Err(_) => {
            return (
                500,
                error_body(500, "Failed to get block ID", "internal_error"),
            );
        }
    };

    let ref_block_prefix = match block.signed_block_header.header.ref_block_prefix() {
        Ok(prefix) => prefix,
        Err(_) => return (500, error_body(500, "Invalid block ID", "internal_error")),
    };

    let header = &block.signed_block_header.header;
    let producer = &header.producer;
    let transaction_mroot = &header.transaction_mroot;
    let action_mroot = &header.action_mroot;

    let block_info = json!({
        "block_num": block_num,
        "ref_block_num": (block_num & 0xffff) as u16,
        "id": block_id.to_string(),
        "timestamp": block.timestamp(),
        "producer": producer.to_string(),
        "confirmed": header.confirmed,
        "previous": block.previous_id().to_string(),
        "transaction_mroot": transaction_mroot.to_string(),
        "action_mroot": action_mroot.to_string(),
        "schedule_version": header.schedule_version,
        // Blocks carry the producer's real signature (the genesis block holds
        // the all-zero default, which still encodes as a valid SIG_K1_ string).
        // A hardcoded empty "SIG_K1_" fails WharfKit's checksum decode.
        "producer_signature": block.signed_block_header.signature.to_string(),
        "ref_block_prefix": ref_block_prefix,
        "header_extensions": extensions_json(&header.header_extensions),
        "new_producers": header.new_producers,
    });

    (200, block_info.to_string())
}

async fn handle_get_abi(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: AccountRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    let abi = match rpc_service.get_abi_compat(req.account_name).await {
        Ok(a) => a,
        Err(e) => return rpc_failure(&e),
    };

    let mut response = json!({ "account_name": req.account_name.to_string() });
    // An account with no ABI answers 200 without the field, as nodeos does.
    if let Some(abi) = abi {
        response["abi"] = json!(abi);
    }

    (200, response.to_string())
}

async fn handle_get_raw_abi(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: AccountRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    let raw_abi = match rpc_service.get_raw_abi_compat(req.account_name).await {
        Ok(a) => a,
        Err(e) => return rpc_failure(&e),
    };

    (200, serde_json::to_value(raw_abi).unwrap().to_string())
}

async fn handle_get_table_rows(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: TableRowsRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    let key_type = req.key_type.unwrap_or_default();

    let rows = match rpc_service
        .get_table_rows_compat(
            req.json.or(Some(true)),
            req.code,
            req.scope.0,
            req.table,
            req.table_key,
            req.lower_bound.filter(|s| !s.0.is_empty()),
            req.upper_bound.filter(|s| !s.0.is_empty()),
            req.limit.and_then(|l| {
                if l == 0 {
                    None
                } else {
                    Some(pulsevm_core::utils::I32Flex(l as i32))
                }
            }),
            key_type,
            req.index_position.filter(|s| !s.0.is_empty()),
            req.encode_type,
            req.reverse.or(Some(false)),
            req.show_payer.or(Some(false)),
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return rpc_failure(&e),
    };
    let mut rows = rows;
    legacy_keys_in_place(&mut rows);

    (200, rows.to_string())
}

async fn handle_get_table_by_scope(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: TableByScopeRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    let tables = match rpc_service
        .get_table_by_scope_compat(
            req.code.unwrap_or_default(),
            req.table.unwrap_or_default(),
            req.lower_bound.filter(|s| !s.0.is_empty()),
            req.upper_bound.filter(|s| !s.0.is_empty()),
            req.limit.and_then(|l| {
                if l == 0 {
                    None
                } else {
                    Some(pulsevm_core::utils::I32Flex(l as i32))
                }
            }),
            req.reverse.or(Some(false)),
        )
        .await
    {
        Ok(t) => t,
        Err(e) => return rpc_failure(&e),
    };

    (200, tables.to_string())
}

async fn handle_get_currency_balance(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: CurrencyBalanceRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    let balance = match rpc_service
        .get_currency_balance_compat(req.code, req.account, req.symbol)
        .await
    {
        Ok(b) => b,
        Err(e) => return rpc_failure(&e),
    };

    (200, balance.to_string())
}

async fn handle_get_currency_stats(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: CurrencyStatsRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    let stats = match rpc_service
        .get_currency_stats_compat(req.code, req.symbol)
        .await
    {
        Ok(s) => s,
        Err(e) => return rpc_failure(&e),
    };

    (200, stats.to_string())
}

async fn handle_get_code_hash(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: AccountRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    let code_hash = match rpc_service.get_code_hash_compat(req.account_name).await {
        Ok(c) => c,
        Err(e) => return rpc_failure(&e),
    };

    (200, serde_json::to_value(code_hash).unwrap().to_string())
}

/// eosjs always sends a transaction's expiration with milliseconds
/// (`"2026-11-28T08:00:00.000"`). nodeos reads the fraction and a
/// `time_point_sec` drops it; the strict `time_point_sec` parser the rest of the
/// node uses rejects it, so the fraction is cut off here, at the request
/// boundary, and nothing else about the parser loosens. A malformed fraction is
/// left alone and fails in that parser.
fn truncate_expiration_fraction(request: &mut Value) {
    let Some(Value::String(expiration)) = request.pointer_mut("/transaction/expiration") else {
        return;
    };
    let Some((whole, fraction)) = expiration.split_once('.') else {
        return;
    };
    let digits = fraction.strip_suffix('Z').unwrap_or(fraction);
    if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        *expiration = whole.to_owned();
    }
}

async fn handle_get_required_keys(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let mut request: Value = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };
    truncate_expiration_fraction(&mut request);
    // nodeos reports a body whose `transaction` is absent or null as an invalid
    // transaction (500), not as an unparsable request (400).
    if request.is_object() && request.get("transaction").is_none_or(Value::is_null) {
        return (
            TRANSACTION_TYPE.http,
            TRANSACTION_TYPE.body("Invalid transaction"),
        );
    }
    let req: RequiredKeysRequest = match serde_json::from_value(request) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    let keys = match rpc_service
        .get_required_keys_compat(req.transaction, req.available_keys)
        .await
    {
        Ok(k) => k,
        Err(e) => return rpc_failure(&e),
    };

    // nodeos prints K1 keys in the legacy EOS spelling; wallets and exchanges
    // compare these strings with the ones they hold, verbatim.
    let keys: Vec<String> = keys.iter().map(|key| key.to_legacy_string()).collect();
    let response = json!({
        "required_keys": keys
    });

    (200, response.to_string())
}

/// A signature that does not parse is a bad packed transaction (500
/// packed_transaction_type_exception in nodeos), not an unreadable request.
fn parse_signatures(texts: &[String]) -> Result<Vec<Signature>, (i32, String)> {
    texts
        .iter()
        .map(|text| {
            text.parse::<Signature>().map_err(|error| {
                (
                    PACKED_TRANSACTION_TYPE.http,
                    PACKED_TRANSACTION_TYPE.body(&error.to_string()),
                )
            })
        })
        .collect()
}

async fn handle_push_transaction(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: PushTransactionRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };

    let signatures = match parse_signatures(&req.signatures) {
        Ok(signatures) => signatures,
        Err(failure) => return failure,
    };

    let result = match rpc_service
        .issue_tx_compat(
            signatures,
            req.compression,
            req.packed_context_free_data,
            req.packed_trx,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return transaction_failure(&e),
    };

    let response = json!({
        "transaction_id": result.tx_id.to_string(),
        "status": result.status,
    });

    (200, response.to_string())
}

async fn handle_get_transaction_status(rpc_service: &RpcService, body: &str) -> (i32, String) {
    let req: TransactionStatusRequest = match serde_json::from_str(body) {
        Ok(r) => r,
        Err(_) => return invalid_request(),
    };
    match rpc_service.get_transaction_status_compat(req.tx_id).await {
        Ok(status) => (
            200,
            serde_json::to_string(&status).unwrap_or_else(|_| "{}".into()),
        ),
        Err(error) => rpc_failure(&error),
    }
}

// Request/Response types for nodeos compatibility

#[derive(serde::Deserialize)]
struct AccountRequest {
    account_name: Name,
    #[serde(default)]
    expected_core_symbol: Option<String>,
}

// nodeos parses request bodies through fc::variant, which converts scalars
// between JSON types: string fields also accept numbers, integer fields also
// accept numeric strings, and bool fields also accept "true"/"false" or an
// integer. eosjs sends `block_num_or_id` as a number and wharfkit sends
// `index_position` as a name such as "secondary", so the compat layer has to
// accept the same forms.

#[derive(serde::Deserialize)]
struct BlockRequest {
    block_num_or_id: StringFlex,
}

struct BlockInfoRequest {
    block_num: Option<u32>,
    raw_block_num: String,
}

impl<'de> serde::Deserialize<'de> for BlockInfoRequest {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Raw {
            block_num: Value,
        }
        let raw = Raw::deserialize(de)?;
        match raw.block_num {
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    if let Ok(num) = u32::try_from(u) {
                        return Ok(Self {
                            block_num: Some(num),
                            raw_block_num: u.to_string(),
                        });
                    }
                    // nodeos's fc::to_uint64 parses any integer and narrows to
                    // uint32 (or fails to find the huge wrapped height).
                    return Ok(Self {
                        block_num: None,
                        raw_block_num: u.to_string(),
                    });
                }
                if let Some(i) = n.as_i64() {
                    return Ok(Self {
                        block_num: None,
                        raw_block_num: i.to_string(),
                    });
                }
                Err(D::Error::custom("expected a uint32 block_num"))
            }
            Value::String(s) => {
                if let Ok(num) = s.parse::<u32>() {
                    return Ok(Self {
                        block_num: Some(num),
                        raw_block_num: s,
                    });
                }
                if s.parse::<i64>().is_ok() || s.parse::<u64>().is_ok() {
                    return Ok(Self {
                        block_num: None,
                        raw_block_num: s,
                    });
                }
                Err(D::Error::custom("expected a uint32 block_num"))
            }
            _ => Err(D::Error::custom("expected a uint32 block_num")),
        }
    }
}

#[derive(serde::Deserialize)]
struct TransactionStatusRequest {
    // nodeos's trx_finality_status API names this `id`; PulseVM's own docs and
    // responses say `tx_id`. Clients written for nodeos send `id`, so take both.
    #[serde(alias = "id")]
    tx_id: Id,
}

#[derive(serde::Deserialize)]
struct TableRowsRequest {
    #[serde(default, deserialize_with = "opt_bool_flex")]
    json: Option<bool>,
    code: Name,
    scope: StringFlex,
    table: Name,
    #[serde(default)]
    table_key: Option<String>,
    #[serde(default)]
    lower_bound: Option<StringFlex>,
    #[serde(default)]
    upper_bound: Option<StringFlex>,
    #[serde(default, deserialize_with = "opt_u32_flex")]
    limit: Option<u32>,
    #[serde(default)]
    key_type: Option<String>,
    /// A position ("2") or a name ("secondary"); resolved like nodeos's
    /// get_table_index_name by the table reader.
    #[serde(default)]
    index_position: Option<StringFlex>,
    #[serde(default)]
    encode_type: Option<String>,
    #[serde(default, deserialize_with = "opt_bool_flex")]
    reverse: Option<bool>,
    #[serde(default, deserialize_with = "opt_bool_flex")]
    show_payer: Option<bool>,
}

#[derive(serde::Deserialize)]
struct TableByScopeRequest {
    // nodeos treats both as optional filters: an omitted `code` or `table`
    // matches nothing in particular and the answer is an (often empty) page.
    #[serde(default)]
    code: Option<Name>,
    #[serde(default)]
    table: Option<Name>,
    #[serde(default)]
    lower_bound: Option<StringFlex>,
    #[serde(default)]
    upper_bound: Option<StringFlex>,
    #[serde(default, deserialize_with = "opt_u32_flex")]
    limit: Option<u32>,
    #[serde(default, deserialize_with = "opt_bool_flex")]
    reverse: Option<bool>,
}

#[derive(serde::Deserialize)]
struct CurrencyBalanceRequest {
    code: Name,
    // fc leaves an omitted field at its default, so nodeos runs the query for
    // the empty name instead of refusing the body.
    #[serde(default)]
    account: Name,
    #[serde(default)]
    symbol: Option<String>,
}

#[derive(serde::Deserialize)]
struct CurrencyStatsRequest {
    code: Name,
    // As `account` above: an omitted symbol is the empty one.
    #[serde(default)]
    symbol: String,
}

#[derive(serde::Deserialize)]
struct RequiredKeysRequest {
    transaction: pulsevm_core::transaction::Transaction,
    #[serde(rename = "available_keys")]
    available_keys: std::collections::BTreeSet<AuthorityPublicKey>,
}

#[derive(serde::Deserialize, Clone)]
struct PushTransactionRequest {
    /// Kept as text so a malformed signature can be reported as nodeos does.
    signatures: Vec<String>,
    #[serde(default = "default_compression")]
    compression: TransactionCompression,
    #[serde(default)]
    packed_context_free_data: Bytes,
    packed_trx: Bytes,
}

fn default_compression() -> TransactionCompression {
    TransactionCompression::None
}

fn opt_u32_flex<'de, D: Deserializer<'de>>(de: D) -> Result<Option<u32>, D::Error> {
    let value = match Option::<Value>::deserialize(de)? {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Number(n)) => n.as_u64().and_then(|n| u32::try_from(n).ok()),
        Some(Value::String(s)) => s.parse::<u32>().ok(),
        Some(_) => None,
    };
    value
        .map(Some)
        .ok_or_else(|| D::Error::custom("expected a uint32 as a number or a numeric string"))
}

fn opt_bool_flex<'de, D: Deserializer<'de>>(de: D) -> Result<Option<bool>, D::Error> {
    match Option::<Value>::deserialize(de)? {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(b)),
        Some(Value::String(s)) if s == "true" => Ok(Some(true)),
        Some(Value::String(s)) if s == "false" => Ok(Some(false)),
        Some(Value::Number(n)) => Ok(Some(n.as_f64() != Some(0.0))),
        Some(_) => Err(D::Error::custom(
            r#"expected a bool, "true"/"false", or a number"#,
        )),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn get_transaction_status_takes_nodeos_id_and_the_native_tx_id() {
        let hex = "e1d1cb7e53b3d18e6407e01eae3ac3754f0c6c27994e13c5ebfadcad11fbbaba";
        for field in ["id", "tx_id"] {
            let body = format!(r#"{{"{field}":"{hex}"}}"#);
            let parsed: Result<super::TransactionStatusRequest, _> = serde_json::from_str(&body);
            assert!(parsed.is_ok(), "{field}: {:?}", parsed.err());
        }
        assert!(serde_json::from_str::<super::TransactionStatusRequest>("{}").is_err());
    }

    #[test]
    fn query_routes_get_a_small_body_limit_and_submission_a_large_one() {
        use super::{
            MAX_QUERY_BODY_BYTES,
            MAX_SUBMIT_BODY_BYTES,
            max_body_bytes,
        };
        for method in [
            "get_info",
            "get_account",
            "get_table_rows",
            "get_block",
            "get_abi",
        ] {
            assert_eq!(
                max_body_bytes(&format!("/ext/bc/x/v1/chain/{method}")),
                MAX_QUERY_BODY_BYTES,
                "{method}"
            );
        }
        // get_required_keys carries the whole transaction (cleos calls it with
        // the full setcode payload before every deploy), so it is a submit-sized
        // route even though it only reads.
        for method in [
            "push_transaction",
            "send_transaction",
            "send_transaction2",
            "get_required_keys",
        ] {
            assert_eq!(
                max_body_bytes(&format!("/v1/chain/{method}")),
                MAX_SUBMIT_BODY_BYTES,
                "{method}"
            );
        }
        // A query string does not change the route, and the JSON-RPC route
        // (method known only after parsing) keeps the submission ceiling.
        assert_eq!(
            max_body_bytes("/v1/chain/get_info?x=1"),
            MAX_QUERY_BODY_BYTES
        );
        assert_eq!(max_body_bytes("/rpc"), MAX_SUBMIT_BODY_BYTES);
        // A maximal legitimate transaction must fit under the submission limit.
        assert!(MAX_SUBMIT_BODY_BYTES > 2 * pulsevm_constants::MAX_UNCOMPRESSED_PACKED_TRX_SIZE);
        assert!(MAX_QUERY_BODY_BYTES < MAX_SUBMIT_BODY_BYTES);
    }

    #[test]
    fn wide_uint64_info_fields_become_strings_like_fc_and_small_ones_stay_numbers() {
        let mut info = json!({
            "total_cpu_weight": 10_000_000_002_005u64,
            "total_net_weight": u64::from(u32::MAX),
            "block_cpu_limit": 3_000_000_000u64,
            "block_net_limit": 4_294_967_296u64,
            "virtual_block_cpu_limit": 200_000_000u64,
            "head_block_num": 5_000_000_000u64,
        });

        stringify_wide_uint64(&mut info, FC_UINT64_INFO_FIELDS);

        assert_eq!(info["total_cpu_weight"], "10000000002005");
        assert_eq!(info["block_net_limit"], "4294967296");
        // 3e9 is below 2^32: nodeos sends it as a number.
        assert_eq!(info["block_cpu_limit"], 3_000_000_000u64);
        assert_eq!(info["total_net_weight"], u64::from(u32::MAX));
        assert_eq!(info["virtual_block_cpu_limit"], 200_000_000u64);
        // Only the declared uint64 fields are touched.
        assert_eq!(info["head_block_num"], 5_000_000_000u64);
    }

    #[test]
    fn an_oversized_body_is_answered_with_413_in_the_nodeos_error_shape() {
        let response = super::body_too_large(65_536).into_inner();
        assert_eq!(response.code, 413);
        let body: serde_json::Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["code"], 413);
        assert_eq!(body["error"]["name"], "payload_too_large");
    }

    use super::*;

    #[test]
    fn decoded_rows_print_k1_keys_in_the_legacy_spelling_and_leave_other_strings_alone() {
        let legacy = "EOS5XPRJt1zUiLH98rtDLj9TnPi52DLQ7gTZbkRvBGJXLv6ak6Cdq";
        let modern = AuthorityPublicKey::from_string(legacy).unwrap().to_string();
        let lookalike = "PUB_K1_notakey";
        let mut rows = json!({"rows": [{
            "producer_key": modern,
            "keys": [{"key": modern, "weight": 1}],
            "url": format!("see {modern}"),
            "memo": lookalike,
            "owner": "alice",
            "votes": "1.00000000000000000",
        }]});

        legacy_keys_in_place(&mut rows);

        let row = &rows["rows"][0];
        assert_eq!(row["producer_key"], legacy);
        assert_eq!(row["keys"][0]["key"], legacy);
        // A string that only contains a key, or fails the key checksum, is data.
        assert_eq!(row["url"], format!("see {modern}"));
        assert_eq!(row["memo"], lookalike);
        assert_eq!(row["owner"], "alice");
    }

    fn parse<T: serde::de::DeserializeOwned>(body: &str) -> Result<T, serde_json::Error> {
        serde_json::from_str(body)
    }

    #[test]
    fn block_num_or_id_accepts_number_string_and_id() {
        for (body, expected) in [
            (r#"{"block_num_or_id":1}"#, "1"),
            (r#"{"block_num_or_id":"1"}"#, "1"),
            (
                r#"{"block_num_or_id":"0000000164b0f0ba1d6e7c3a35b2b3c62e5f1bdc6e8b8c06a0d3cab5a0f1e6d1"}"#,
                "0000000164b0f0ba1d6e7c3a35b2b3c62e5f1bdc6e8b8c06a0d3cab5a0f1e6d1",
            ),
        ] {
            let req: BlockRequest = parse(body).unwrap();
            assert_eq!(req.block_num_or_id.0, expected, "{body}");
        }
    }

    #[test]
    fn block_info_block_num_accepts_number_and_numeric_string() {
        for body in [r#"{"block_num":403625033}"#, r#"{"block_num":"403625033"}"#] {
            let req: BlockInfoRequest = parse(body).unwrap();
            assert_eq!(req.block_num, Some(403_625_033), "{body}");
        }
        // Negative or out-of-range integers wrap in fc::to_uint64 and miss
        // any block (400 unknown_block_exception on nodeos).
        for (body, raw) in [
            (r#"{"block_num":-1}"#, "-1"),
            (r#"{"block_num":"-1"}"#, "-1"),
            (r#"{"block_num":4294967296}"#, "4294967296"),
        ] {
            let req: BlockInfoRequest = parse(body).unwrap();
            assert_eq!(req.block_num, None, "{body}");
            assert_eq!(req.raw_block_num, raw, "{body}");
        }
        // Non-numeric strings (such as block ids) or missing fields are still
        // invalid_http_request.
        for body in [
            r#"{"block_num":"0000000164b0f0ba1d6e7c3a35b2b3c62e5f1bdc6e8b8c06a0d3cab5a0f1e6d1"}"#,
            r#"{"block_num":"abc"}"#,
            r#"{}"#,
        ] {
            assert!(parse::<BlockInfoRequest>(body).is_err(), "{body}");
        }
    }

    #[test]
    fn table_rows_accepts_nodeos_scalar_forms() {
        let req: TableRowsRequest = parse(
            r#"{
                "json":"true",
                "code":"eosio.token",
                "scope":1234,
                "table":"accounts",
                "lower_bound":5,
                "upper_bound":"18446744073709551615",
                "limit":"100",
                "key_type":"name",
                "index_position":"secondary",
                "reverse":"false",
                "show_payer":1,
                "time_limit_ms":10
            }"#,
        )
        .unwrap();
        assert_eq!(req.json, Some(true));
        assert_eq!(req.scope.0, "1234");
        assert_eq!(req.lower_bound.unwrap().0, "5");
        assert_eq!(req.upper_bound.unwrap().0, "18446744073709551615");
        assert_eq!(req.limit, Some(100));
        assert_eq!(req.key_type.as_deref(), Some("name"));
        assert_eq!(req.index_position.unwrap().0, "secondary");
        assert_eq!(req.reverse, Some(false));
        assert_eq!(req.show_payer, Some(true));

        let req: TableRowsRequest = parse(
            r#"{"json":false,"code":"eosio","scope":"eosio","table":"global","limit":1,"index_position":2,"reverse":true}"#,
        )
        .unwrap();
        assert_eq!(req.json, Some(false));
        assert_eq!(req.limit, Some(1));
        assert_eq!(req.index_position.unwrap().0, "2");
        assert_eq!(req.reverse, Some(true));

        for position in [
            "primary",
            "secondary",
            "tertiary",
            "fourth",
            "fifth",
            "sixth",
            "seventh",
            "eighth",
            "ninth",
            "tenth",
        ] {
            let body = format!(
                r#"{{"code":"eosio","scope":"eosio","table":"global","index_position":"{position}"}}"#
            );
            let req: TableRowsRequest = parse(&body).unwrap();
            assert_eq!(req.index_position.unwrap().0, position);
        }

        for body in [
            r#"{"code":"eosio","scope":"eosio","table":"global","json":"yes"}"#,
            r#"{"code":"eosio","scope":"eosio","table":"global","limit":"ten"}"#,
            r#"{"code":"eosio","scope":"eosio","table":"global","limit":-1}"#,
        ] {
            assert!(parse::<TableRowsRequest>(body).is_err(), "{body}");
        }
    }

    #[test]
    fn table_by_scope_accepts_nodeos_scalar_forms() {
        let req: TableByScopeRequest = parse(
            r#"{"code":"eosio.token","table":"accounts","lower_bound":0,"upper_bound":"","limit":"25","reverse":"true"}"#,
        )
        .unwrap();
        assert_eq!(req.lower_bound.unwrap().0, "0");
        assert_eq!(req.upper_bound.unwrap().0, "");
        assert_eq!(req.limit, Some(25));
        assert_eq!(req.reverse, Some(true));
    }

    #[test]
    fn required_keys_expiration_fraction_is_truncated_only_when_well_formed() {
        let expiration = |text: &str| {
            let mut request = json!({"transaction": {"expiration": text}});
            truncate_expiration_fraction(&mut request);
            request["transaction"]["expiration"].clone()
        };
        for (sent, expected) in [
            ("2026-11-28T08:00:00.000", "2026-11-28T08:00:00"),
            ("2026-11-28T08:00:00.999Z", "2026-11-28T08:00:00"),
            ("2026-11-28T08:00:00.5", "2026-11-28T08:00:00"),
            // Whole seconds and malformed fractions are left for the strict
            // parser to accept or reject.
            ("2026-11-28T08:00:00", "2026-11-28T08:00:00"),
            ("2026-11-28T08:00:00Z", "2026-11-28T08:00:00Z"),
            ("2026-11-28T08:00:00.", "2026-11-28T08:00:00."),
            ("2026-11-28T08:00:00.x", "2026-11-28T08:00:00.x"),
        ] {
            assert_eq!(expiration(sent), expected, "{sent}");
        }
        // A missing or non-string expiration is not this function's business.
        let mut absent = json!({"transaction": {}});
        truncate_expiration_fraction(&mut absent);
        assert_eq!(absent, json!({"transaction": {}}));
        let mut numeric = json!({"transaction": {"expiration": 5}});
        truncate_expiration_fraction(&mut numeric);
        assert_eq!(numeric, json!({"transaction": {"expiration": 5}}));
    }

    #[test]
    fn required_keys_accepts_client_defaults_and_preserves_tapos() {
        let req: RequiredKeysRequest = parse(
            r#"{
            "transaction": {
                "expiration":"2026-11-27T00:00:00",
                "ref_block_num":42,"ref_block_prefix":12345,
                "actions":[]
            },
            "available_keys":[]
        }"#,
        )
        .unwrap();
        assert_eq!(req.transaction.header.ref_block_num, 42);
        assert_eq!(req.transaction.header.ref_block_prefix, 12345);
        assert_eq!(req.transaction.header.max_cpu_usage, 0);
        assert_eq!(req.transaction.header.delay_sec.0, 0);
    }

    #[test]
    fn required_keys_accepts_legacy_and_modern_key_spellings() {
        let legacy = "EOS5XPRJt1zUiLH98rtDLj9TnPi52DLQ7gTZbkRvBGJXLv6ak6Cdq";
        let modern = AuthorityPublicKey::from_string(legacy).unwrap().to_string();
        assert!(modern.starts_with("PUB_K1_"));
        let body = format!(
            r#"{{
                "transaction": {{
                    "expiration":"2023-01-01T00:00:00",
                    "ref_block_num":0,
                    "ref_block_prefix":0,
                    "max_net_usage_words":0,
                    "max_cpu_usage_ms":0,
                    "delay_sec":0,
                    "context_free_actions":[],
                    "actions":[],
                    "transaction_extensions":[]
                }},
                "available_keys":["{legacy}","{modern}"]
            }}"#
        );
        let req: RequiredKeysRequest = parse(&body).unwrap();
        // Both spellings name the same key.
        assert_eq!(req.available_keys.len(), 1);
        assert_eq!(
            req.available_keys.iter().next().unwrap().to_string(),
            modern
        );
    }
}
