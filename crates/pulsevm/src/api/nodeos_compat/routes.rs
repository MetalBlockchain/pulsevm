//! The `/v1/chain` and `/v1/node` routes beyond the core query set: block
//! headers and raw blocks, contract code, producers, protocol features,
//! consensus parameters, and the `send_transaction2` / `push_transactions`
//! submission routes. Each answers in nodeos 5.0.3's shape, built from what
//! PulseVM actually holds; the cases where it holds nothing are listed in
//! `docs/http-api-compatibility.md`.

use pulsevm_core::{
    abi::AbiDefinition,
    transaction::Transaction,
    utils::{
        Base64Bytes,
        StringFlex,
    },
};
use pulsevm_serialization::Read;
use serde::Deserialize;
use serde_json::{
    Value,
    json,
};

use super::{
    AccountRequest,
    BlockRequest,
    LeapError,
    PACKED_TRANSACTION_TYPE,
    PushTransactionRequest,
    TRANSACTION_EXCEPTION,
    block_value,
    extensions_json,
    invalid_request,
    legacy_keys_in_place,
    opt_bool_flex,
    opt_u32_flex,
    parse_signatures,
    rpc_failure,
    transaction_failure,
    truncate_expiration_fraction,
};
use crate::{
    api::leap_error::{
        ACCOUNT_NAME_EXISTS,
        DEADLINE_EXCEPTION,
        EOSIO_ASSERT_CODE,
        EOSIO_ASSERT_MESSAGE,
        INVALID_REF_BLOCK,
        MISSING_AUTH,
        RAM_USAGE_EXCEEDED,
        TX_CPU_USAGE_EXCEEDED,
        TX_EXP_TOO_FAR,
        TX_NET_USAGE_EXCEEDED,
        UNSATISFIED_AUTHORIZATION,
    },
    chain::RpcService,
};

/// nodeos's `get_supported_apis`.
pub(super) fn handle_get_supported_apis() -> (i32, String) {
    (200, json!({ "apis": super::supported_apis() }).to_string())
}

#[derive(Deserialize)]
struct BlockHeaderRequest {
    block_num_or_id: StringFlex,
    #[serde(default, deserialize_with = "opt_bool_flex")]
    include_extensions: Option<bool>,
}

pub(super) async fn handle_get_block_header(rpc: &RpcService, body: &str) -> (i32, String) {
    let Ok(req) = serde_json::from_str::<BlockHeaderRequest>(body) else {
        return invalid_request();
    };
    let block = match rpc.get_block_compat(req.block_num_or_id.0).await {
        Ok(block) => block,
        Err(e) => return rpc_failure(&e),
    };
    let full = block_value(&block);
    let mut header = serde_json::Map::new();
    for field in [
        "timestamp",
        "producer",
        "confirmed",
        "previous",
        "transaction_mroot",
        "action_mroot",
        "schedule_version",
        "new_producers",
        "header_extensions",
        "producer_signature",
    ] {
        header.insert(field.to_string(), full[field].clone());
    }
    let mut response = json!({ "id": full["id"], "signed_block_header": header });
    if req.include_extensions == Some(true) {
        response["block_extensions"] = extensions_json(&block.block_extensions);
    }
    (200, response.to_string())
}

/// nodeos's `get_raw_block` is the `signed_block` itself: no `id`, `block_num`
/// or `ref_block_prefix`, which `get_block` adds on top.
pub(super) async fn handle_get_raw_block(rpc: &RpcService, body: &str) -> (i32, String) {
    let Ok(req) = serde_json::from_str::<BlockRequest>(body) else {
        return invalid_request();
    };
    match rpc.get_block_compat(req.block_num_or_id.0).await {
        Ok(block) => {
            let mut value = block_value(&block);
            if let Some(map) = value.as_object_mut() {
                for derived in ["id", "block_num", "ref_block_prefix"] {
                    map.remove(derived);
                }
            }
            (200, value.to_string())
        }
        Err(e) => rpc_failure(&e),
    }
}

pub(super) async fn handle_get_code(rpc: &RpcService, body: &str) -> (i32, String) {
    let Ok(req) = serde_json::from_str::<AccountRequest>(body) else {
        return invalid_request();
    };
    let (code_hash, wasm, abi) = match rpc.get_code_and_abi_compat(req.account_name, "code").await {
        Ok(parts) => parts,
        Err(e) => return rpc_failure(&e),
    };
    let mut response = json!({
        "account_name": req.account_name.to_string(),
        "code_hash": code_hash.to_string(),
        "wast": "",
        "wasm": serde_json::to_value(Base64Bytes::new(wasm)).unwrap(),
    });
    // As in nodeos, an account with no ABI has no `abi` field.
    if !abi.is_empty() {
        match AbiDefinition::read(abi.as_slice(), &mut 0) {
            Ok(abi) => response["abi"] = json!(abi),
            Err(error) => {
                return (
                    500,
                    super::error_body(500, &format!("failed to read ABI: {error}"), "abi_error"),
                );
            }
        }
    }
    (200, response.to_string())
}

pub(super) async fn handle_get_raw_code_and_abi(rpc: &RpcService, body: &str) -> (i32, String) {
    let Ok(req) = serde_json::from_str::<AccountRequest>(body) else {
        return invalid_request();
    };
    match rpc
        .get_code_and_abi_compat(req.account_name, "code/abi")
        .await
    {
        Ok((_, wasm, abi)) => (
            200,
            json!({
                "account_name": req.account_name.to_string(),
                "wasm": serde_json::to_value(Base64Bytes::new(wasm)).unwrap(),
                "abi": serde_json::to_value(Base64Bytes::new(abi)).unwrap(),
            })
            .to_string(),
        ),
        Err(e) => rpc_failure(&e),
    }
}

/// nodeos only takes the transaction in its un-exploded form (action data as
/// hex), the same one `get_required_keys` reads; the id is the hash of its
/// packed bytes.
pub(super) fn handle_get_transaction_id(body: &str) -> (i32, String) {
    let Ok(transaction) = serde_json::from_str::<Value>(body) else {
        return invalid_request();
    };
    let mut wrapped = json!({ "transaction": transaction });
    truncate_expiration_fraction(&mut wrapped);
    let Ok(transaction) = serde_json::from_value::<Transaction>(wrapped["transaction"].take())
    else {
        return invalid_request();
    };
    match transaction.id() {
        Ok(id) => (200, Value::String(id.to_string()).to_string()),
        Err(_) => invalid_request(),
    }
}

/// The key for a `get_producer_schedule` authority: `[0, {threshold, keys}]`
/// is nodeos's `block_signing_authority_v0` variant.
fn single_key_authority(legacy_key: &str) -> Value {
    json!([0, {"threshold": 1, "keys": [{"key": legacy_key, "weight": 1}]}])
}

pub(super) async fn handle_get_producer_schedule(rpc: &RpcService) -> (i32, String) {
    let encode = |(version, producers): (u32, Vec<(pulsevm_core::Name, String)>)| {
        let producers: Vec<Value> = producers
            .into_iter()
            .map(|(name, key)| {
                let mut authority = single_key_authority(&key);
                legacy_keys_in_place(&mut authority);
                json!({ "producer_name": name.to_string(), "authority": authority })
            })
            .collect();
        json!({ "version": version, "producers": producers })
    };
    let (active, pending) = rpc.get_producer_schedule_compat().await;
    (
        200,
        json!({
            "active": encode(active),
            "pending": pending.map(encode),
            "proposed": null,
        })
        .to_string(),
    )
}

pub(super) async fn handle_get_consensus_parameters(rpc: &RpcService) -> (i32, String) {
    match rpc.get_consensus_parameters_compat().await {
        Ok(parameters) => (200, parameters.to_string()),
        Err(e) => rpc_failure(&e),
    }
}

#[derive(Deserialize, Default)]
struct ProtocolFeaturesRequest {
    #[serde(default, deserialize_with = "opt_u32_flex")]
    lower_bound: Option<u32>,
    #[serde(default, deserialize_with = "opt_u32_flex")]
    upper_bound: Option<u32>,
    #[serde(default, deserialize_with = "opt_u32_flex")]
    limit: Option<u32>,
    #[serde(default, deserialize_with = "opt_bool_flex")]
    search_by_block_num: Option<bool>,
    #[serde(default, deserialize_with = "opt_bool_flex")]
    reverse: Option<bool>,
}

/// The protocol upgrades PulseVM has activated. They are PulseVM's own digests,
/// not nodeos's built-in feature digests, and they carry no description digest,
/// dependencies or specification, so those fields are empty.
pub(super) async fn handle_get_activated_protocol_features(
    rpc: &RpcService,
    body: &str,
) -> (i32, String) {
    let req = if body.trim().is_empty() {
        ProtocolFeaturesRequest::default()
    } else {
        match serde_json::from_str(body) {
            Ok(req) => req,
            Err(_) => return invalid_request(),
        }
    };
    let records = match rpc.get_activated_protocol_features_compat().await {
        Ok(records) => records,
        Err(e) => return rpc_failure(&e),
    };
    let by_block = req.search_by_block_num == Some(true);
    let lower = req.lower_bound.unwrap_or(0);
    let upper = req.upper_bound.unwrap_or(u32::MAX);
    let mut selected: Vec<(u32, [u8; 32], u32)> = records
        .into_iter()
        .enumerate()
        .map(|(ordinal, (digest, block))| (ordinal as u32, digest, block))
        .filter(|(ordinal, _, block)| {
            let key = if by_block { *block } else { *ordinal };
            key >= lower && key <= upper
        })
        .collect();
    if req.reverse == Some(true) {
        selected.reverse();
    }
    let limit = req.limit.filter(|l| *l > 0).unwrap_or(10) as usize;
    let more = (selected.len() > limit).then(|| selected[limit].0);
    selected.truncate(limit);
    let features: Vec<Value> = selected
        .into_iter()
        .map(|(ordinal, digest, block)| {
            json!({
                "feature_digest": hex::encode(digest),
                "activation_ordinal": ordinal,
                "activation_block_num": block,
                "description_digest": hex::encode([0u8; 32]),
                "dependencies": [],
                "protocol_feature_type": "builtin",
                "specification": [],
            })
        })
        .collect();
    let mut response = json!({ "activated_protocol_features": features });
    if let Some(more) = more {
        response["more"] = json!(more);
    }
    (200, response.to_string())
}

#[derive(Deserialize)]
struct ProducersRequest {
    #[serde(default)]
    lower_bound: Option<String>,
    #[serde(default, deserialize_with = "opt_u32_flex")]
    limit: Option<u32>,
}

/// Turn the system contract's decoded `producers` rows into the rows nodeos's
/// `get_producers` prints: `owner`, `producer_authority`, `url`, `total_votes`
/// and the legacy `producer_key`. Inactive (unregistered) producers are left
/// out. `json: false` is not honoured because nodeos 5 always decodes here.
/// Returns the rows and the vote total over the rows listed.
fn producer_rows(table: &Value, lower_bound: &str, limit: usize) -> (Vec<Value>, f64, String) {
    let rows = table["rows"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    let mut listed = Vec::new();
    let mut total = 0.0;
    let mut more = String::new();
    let mut started = lower_bound.is_empty();
    for row in rows {
        let owner = row["owner"].as_str().unwrap_or_default();
        if !started {
            if owner != lower_bound {
                continue;
            }
            started = true;
        }
        let active = row
            .get("is_active")
            .is_none_or(|a| a != &json!(0) && a != &json!(false));
        if !active {
            continue;
        }
        if listed.len() == limit {
            more = owner.to_string();
            break;
        }
        let mut out = serde_json::Map::new();
        out.insert("owner".into(), row["owner"].clone());
        let key = row.get("producer_key").cloned();
        match (row.get("producer_authority"), &key) {
            (Some(authority), _) => {
                out.insert("producer_authority".into(), authority.clone());
            }
            (None, Some(Value::String(key))) => {
                out.insert("producer_authority".into(), single_key_authority(key));
            }
            _ => {}
        }
        out.insert("url".into(), row["url"].clone());
        out.insert("total_votes".into(), row["total_votes"].clone());
        if let Some(key) = key {
            out.insert("producer_key".into(), key);
        }
        total += row["total_votes"]
            .as_str()
            .and_then(|votes| votes.parse::<f64>().ok())
            .or_else(|| row["total_votes"].as_f64())
            .unwrap_or(0.0);
        let mut out = Value::Object(out);
        legacy_keys_in_place(&mut out);
        listed.push(out);
    }
    (listed, total, more)
}

pub(super) async fn handle_get_producers(rpc: &RpcService, body: &str) -> (i32, String) {
    // An empty body or `{}` never gets here: handle_nodeos_request refuses it
    // as a missing body, as nodeos does for every params_required route.
    let Ok(req) = serde_json::from_str::<ProducersRequest>(body) else {
        return invalid_request();
    };
    let table = match rpc.get_producers_table_compat().await {
        Ok(table) => table,
        Err(e) => return rpc_failure(&e),
    };
    let limit = req.limit.filter(|l| *l > 0).unwrap_or(50) as usize;
    let (rows, total, more) =
        producer_rows(&table, req.lower_bound.as_deref().unwrap_or(""), limit);
    (
        200,
        json!({
            "rows": rows,
            "total_producer_vote_weight": format!("{total:.17}"),
            "more": more,
        })
        .to_string(),
    )
}

/// The `processed` object nodeos prints for a transaction. PulseVM executes a
/// transaction only when a block is built, so at submission there is no receipt
/// and no action traces; `block_num` is the block the transaction would join.
fn processed_trace(id: &str, block_num: u32, block_time: &str, except: Option<Value>) -> Value {
    json!({
        "id": id,
        "block_num": block_num,
        "block_time": block_time,
        "producer_block_id": null,
        "receipt": null,
        "elapsed": 0,
        "net_usage": 0,
        "scheduled": false,
        "action_traces": [],
        "account_ram_delta": null,
        "except": except,
        "error_code": null,
    })
}

/// One accepted transaction's `{transaction_id, processed}` entry.
fn accepted_entry(id: &str, block_num: u32, block_time: &str, except: Option<Value>) -> Value {
    json!({
        "transaction_id": id,
        "processed": processed_trace(id, block_num, block_time, except),
    })
}

/// nodeos's `fc::exception` as the `except` of a failed trace.
fn except_value(error: &LeapError, detail: &str) -> Value {
    json!({
        "code": error.code,
        "name": error.name,
        "message": error.what,
        "stack": [{
            "context": {
                "level": "error",
                "file": "",
                "line": 0,
                "method": "",
                "hostname": "",
                "thread_name": "",
                "timestamp": "1970-01-01T00:00:00.000",
            },
            "format": detail,
            "data": {},
        }],
    })
}

/// The block the next transaction would land in, and the time to stamp it with.
async fn pending_block(rpc: &RpcService) -> (u32, String) {
    match rpc.get_info_compat().await {
        Ok(info) => {
            let info = serde_json::to_value(info).unwrap_or(Value::Null);
            (
                info["head_block_num"].as_u64().unwrap_or(0) as u32 + 1,
                info["server_time"].as_str().unwrap_or_default().to_string(),
            )
        }
        Err(_) => (0, String::new()),
    }
}

/// Failures nodeos reports inside a trace: the ones raised while it executes
/// the transaction. Expiry, a duplicate and an undecodable transaction are
/// decided before execution and stay errors.
fn raised_during_execution(error: &LeapError) -> bool {
    [
        &TRANSACTION_EXCEPTION,
        &ACCOUNT_NAME_EXISTS,
        &EOSIO_ASSERT_MESSAGE,
        &EOSIO_ASSERT_CODE,
        &MISSING_AUTH,
        &RAM_USAGE_EXCEEDED,
        &TX_NET_USAGE_EXCEEDED,
        &TX_CPU_USAGE_EXCEEDED,
        &DEADLINE_EXCEPTION,
        &TX_EXP_TOO_FAR,
        &INVALID_REF_BLOCK,
        &UNSATISFIED_AUTHORIZATION,
    ]
    .iter()
    .any(|candidate| candidate.code == error.code)
}

/// Refusals decided by PulseVM's local admission gate before execution (a full
/// mempool, an objective payer resource-window check, or an unrecoverable
/// signature payload) never executed and must stay errors rather than answering
/// 202 with a synthetic execution failure trace.
fn pre_execution_admission_refusal(error: &LeapError, detail: &str) -> bool {
    let stripped = detail.strip_prefix("transaction error: ").unwrap_or(detail);
    (error.code == TRANSACTION_EXCEPTION.code
        && (detail.starts_with("mempool refused transaction:")
            || detail.starts_with("migration chain is sealed at height ")
            || crate::chain::is_unrecoverable_signature_message(stripped)))
        || ((error.code == TX_CPU_USAGE_EXCEEDED.code || error.code == TX_NET_USAGE_EXCEEDED.code)
            && detail.contains("cannot afford the transaction:"))
}

#[derive(Deserialize)]
struct SendTransaction2Request {
    // nodeos defaults this to true when the field is absent: a push with no
    // `return_failure_trace` answers 202 with the failure trace, while an
    // explicit `false` answers the typed error (Paul, 2026-12-16; the
    // conformance corpus records Leap's explicit-false answer as 500).
    #[serde(default, deserialize_with = "opt_bool_flex")]
    return_failure_trace: Option<bool>,
    // Accepted and ignored: PulseVM gossips an admitted transaction to every
    // producer and `get_transaction_status` reports its fate, so there is no
    // separate retry loop to switch on.
    #[serde(default, deserialize_with = "opt_bool_flex")]
    #[allow(dead_code)]
    retry_trx: Option<bool>,
    transaction: PushTransactionRequest,
}

pub(super) async fn handle_send_transaction2(rpc: &RpcService, body: &str) -> (i32, String) {
    let Ok(request) = serde_json::from_str::<Value>(body) else {
        return invalid_request();
    };
    // nodeos cannot read a packed transaction out of a body without one.
    if !request.get("transaction").is_some_and(Value::is_object) {
        return (
            PACKED_TRANSACTION_TYPE.http,
            PACKED_TRANSACTION_TYPE.body("Invalid packed transaction"),
        );
    }
    let Ok(req) = serde_json::from_value::<SendTransaction2Request>(request) else {
        return invalid_request();
    };
    let signatures = match parse_signatures(&req.transaction.signatures) {
        Ok(signatures) => signatures,
        Err(failure) => return failure,
    };
    let packed = match RpcService::pack_tx_compat(
        signatures,
        req.transaction.compression,
        req.transaction.packed_context_free_data,
        req.transaction.packed_trx,
    ) {
        Ok(packed) => packed,
        Err(e) => return transaction_failure(&e),
    };
    let id = packed.id().to_string();
    match rpc.issue_packed_tx_compat(packed).await {
        Ok(_) => {
            let (block_num, block_time) = pending_block(rpc).await;
            (
                202,
                accepted_entry(&id, block_num, &block_time, None).to_string(),
            )
        }
        Err(e) => {
            let typed = LeapError::from_rpc(&e).unwrap_or(&TRANSACTION_EXCEPTION);
            // nodeos answers 202 with the failure trace for a transaction it
            // executed and rejected when `return_failure_trace` is true, which
            // is the default when the field is absent. An explicit `false`
            // answers the typed error instead (Paul, 2026-12-16).
            let wants_trace = req.return_failure_trace.unwrap_or(true);
            if wants_trace
                && raised_during_execution(typed)
                && !pre_execution_admission_refusal(typed, e.message())
            {
                let (block_num, block_time) = pending_block(rpc).await;
                let except = except_value(typed, e.message());
                return (
                    202,
                    accepted_entry(&id, block_num, &block_time, Some(except)).to_string(),
                );
            }
            transaction_failure(&e)
        }
    }
}

/// `push_transactions` takes an array and answers 202 with one entry per
/// transaction; a transaction that fails gets an all-zero id and the failure as
/// text under `processed.error`, as nodeos writes it.
pub(super) async fn handle_push_transactions(rpc: &RpcService, body: &str) -> (i32, String) {
    let Ok(requests) = serde_json::from_str::<Vec<PushTransactionRequest>>(body) else {
        return invalid_request();
    };
    let mut results = Vec::with_capacity(requests.len());
    for request in requests {
        let outcome = async {
            let signatures = parse_signatures(&request.signatures).map_err(|(_, body)| body)?;
            let packed = RpcService::pack_tx_compat(
                signatures,
                request.compression,
                request.packed_context_free_data,
                request.packed_trx,
            )
            .map_err(|e| failure_text(&e))?;
            let id = packed.id().to_string();
            rpc.issue_packed_tx_compat(packed)
                .await
                .map_err(|e| failure_text(&e))?;
            Ok::<String, String>(id)
        }
        .await;
        results.push(match outcome {
            Ok(id) => {
                let (block_num, block_time) = pending_block(rpc).await;
                accepted_entry(&id, block_num, &block_time, None)
            }
            Err(text) => json!({
                "transaction_id": "0".repeat(64),
                "processed": { "error": text },
            }),
        });
    }
    (202, Value::Array(results).to_string())
}

/// `<code> <name>: <what>\n<detail>`, nodeos's `to_detail_string` head.
fn failure_text(error: &jsonrpsee::types::ErrorObjectOwned) -> String {
    let typed = LeapError::from_rpc(error).unwrap_or(&TRANSACTION_EXCEPTION);
    format!(
        "{} {}: {}\n{}",
        typed.code,
        typed.name,
        typed.what,
        error.message()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn producer_rows_follow_the_nodeos_shape_and_skip_inactive_producers() {
        let key = "PUB_K1_6zBp8vQZ36AjTbvNbYskQ7Mzucu9mMMw1woQuJyv1i89YeiGgw";
        let table = json!({"rows": [
            {"owner": "alice", "total_votes": "2.50000000000000000", "producer_key": key,
             "is_active": 1, "url": "a.io", "unpaid_blocks": 7, "last_claim_time": 0, "location": 0},
            {"owner": "gone", "total_votes": "9.00000000000000000", "producer_key": key,
             "is_active": 0, "url": "", "unpaid_blocks": 0, "last_claim_time": 0, "location": 0},
            {"owner": "bob", "total_votes": "1.00000000000000000", "producer_key": key,
             "is_active": 1, "url": "", "unpaid_blocks": 0, "last_claim_time": 0, "location": 0},
        ]});

        let (rows, total, more) = producer_rows(&table, "", 10);

        assert_eq!(rows.len(), 2);
        assert_eq!(more, "");
        assert!((total - 3.5).abs() < 1e-12);
        let legacy = "EOS6zBp8vQZ36AjTbvNbYskQ7Mzucu9mMMw1woQuJyv1i89XbYhKr";
        assert_eq!(rows[0]["producer_key"], legacy);
        assert_eq!(rows[0]["producer_authority"][0], 0);
        assert_eq!(rows[0]["producer_authority"][1]["keys"][0]["key"], legacy);
        assert_eq!(rows[0]["url"], "a.io");
        // Only nodeos's five fields, not the contract's bookkeeping columns.
        let mut names: Vec<&str> = rows[0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "owner",
                "producer_authority",
                "producer_key",
                "total_votes",
                "url"
            ]
        );
    }

    #[test]
    fn producer_rows_page_with_a_lower_bound_and_a_more_marker() {
        let table = json!({"rows": [
            {"owner": "a", "total_votes": "3", "producer_key": "x"},
            {"owner": "b", "total_votes": "2", "producer_key": "x"},
            {"owner": "c", "total_votes": "1", "producer_key": "x"},
        ]});

        let (rows, _, more) = producer_rows(&table, "b", 1);

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["owner"], "b");
        assert_eq!(more, "c");
    }

    #[test]
    fn an_accepted_transaction_has_nodeos_trace_fields_and_no_exception() {
        let entry = accepted_entry("ab", 7, "2026-11-30T00:00:00.500", None);

        assert_eq!(entry["transaction_id"], "ab");
        let mut keys: Vec<&str> = entry["processed"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "account_ram_delta",
                "action_traces",
                "block_num",
                "block_time",
                "elapsed",
                "error_code",
                "except",
                "id",
                "net_usage",
                "producer_block_id",
                "receipt",
                "scheduled"
            ]
        );
        assert!(entry["processed"]["except"].is_null());
        assert_eq!(entry["processed"]["block_num"], 7);
    }

    #[test]
    fn only_execution_time_failures_become_a_failure_trace() {
        assert!(raised_during_execution(&TRANSACTION_EXCEPTION));
        assert!(raised_during_execution(&TX_EXP_TOO_FAR));
        assert!(raised_during_execution(&UNSATISFIED_AUTHORIZATION));
        assert!(!raised_during_execution(
            &crate::api::leap_error::EXPIRED_TX
        ));
        assert!(!raised_during_execution(
            &crate::api::leap_error::PACKED_TRANSACTION_TYPE
        ));
        assert!(!raised_during_execution(
            &crate::api::leap_error::TX_DUPLICATE
        ));
    }

    #[test]
    fn failure_text_is_the_code_name_what_and_detail() {
        let error = TX_EXP_TOO_FAR.rpc_error("too far");
        assert_eq!(
            failure_text(&error),
            "3040006 tx_exp_too_far_exception: Transaction Expiration Too Far\ntoo far"
        );
    }
}
