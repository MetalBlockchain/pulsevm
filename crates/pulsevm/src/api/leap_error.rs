//! nodeos's typed error responses for the `/v1/chain` routes.
//!
//! Clients branch on `error.code` / `error.name` (re-sign on an expired
//! transaction, refresh TaPoS on a bad reference block, treat a duplicate as
//! already sent), so the node answers with the same HTTP status, top-level
//! `message` and fc exception code nodeos 5.0.3 uses for the same failure.
//!
//! The service layer reports a typed failure by building an `ErrorObjectOwned`
//! whose JSON-RPC code is the fc exception code ([`LeapError::rpc_error`]); the
//! HTTP layer maps that code back here with [`LeapError::from_rpc`]. Codes that
//! are not in [`ALL`] (the `-32000` of an untyped `ChainError`, say) fall
//! through to the generic 500 shape.

use jsonrpsee::types::ErrorObjectOwned;
use serde_json::json;

/// One nodeos exception type and the HTTP answer nodeos gives for it.
#[derive(Debug, PartialEq, Eq)]
pub struct LeapError {
    /// HTTP status, also repeated in the body's top-level `code`.
    pub http: i32,
    /// nodeos's short HTTP reason, the body's top-level `message`.
    pub message: &'static str,
    /// fc exception code (`error.code`).
    pub code: i32,
    /// fc exception name (`error.name`).
    pub name: &'static str,
    /// fc exception's fixed description (`error.what`).
    pub what: &'static str,
}

pub const TRANSACTION_EXCEPTION: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_040_000,
    name: "transaction_exception",
    what: "Transaction exception",
};
pub const ACCOUNT_NAME_EXISTS: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_050_001,
    name: "account_name_exists_exception",
    what: "Account name already exists",
};
/// A contract's `eosio_assert` failed. nodeos reports this as its own type, and
/// clients branch on 3050003 to tell "the contract refused" from "the node
/// refused", so a blanket `transaction_exception` is not interchangeable.
pub const EOSIO_ASSERT_MESSAGE: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_050_003,
    name: "eosio_assert_message_exception",
    what: "eosio_assert_message assertion failure",
};
pub const EOSIO_ASSERT_CODE: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_050_004,
    name: "eosio_assert_code_exception",
    what: "eosio_assert_code assertion failure",
};
/// The transaction's declared authorization is not satisfied by the keys it
/// carries. Distinct from [`UNSATISFIED_AUTHORIZATION`], which is the
/// signature-level refusal nodeos answers with 401.
pub const MISSING_AUTH: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_090_004,
    name: "missing_auth_exception",
    what: "Missing required authority",
};
pub const RAM_USAGE_EXCEEDED: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_080_001,
    name: "ram_usage_exceeded",
    what: "Account using more than allotted RAM usage",
};
/// The transaction's NET usage exceeds the transaction or account NET limit.
pub const TX_NET_USAGE_EXCEEDED: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_080_002,
    name: "tx_net_usage_exceeded",
    what: "Transaction exceeded the current network usage limit imposed on the transaction",
};
/// The transaction's CPU usage exceeds the transaction or account CPU limit.
pub const TX_CPU_USAGE_EXCEEDED: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_080_004,
    name: "tx_cpu_usage_exceeded",
    what: "Transaction exceeded the current CPU usage limit imposed on the transaction",
};
pub const DEADLINE_EXCEPTION: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_080_006,
    name: "deadline_exception",
    what: "Transaction took too long",
};
pub const EXPIRED_TX: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_040_005,
    name: "expired_tx_exception",
    what: "Expired Transaction",
};
pub const TX_EXP_TOO_FAR: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_040_006,
    name: "tx_exp_too_far_exception",
    what: "Transaction Expiration Too Far",
};
pub const INVALID_REF_BLOCK: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_040_007,
    name: "invalid_ref_block_exception",
    what: "Invalid Reference Block",
};
pub const TX_DUPLICATE: LeapError = LeapError {
    http: 409,
    message: "Conflict",
    code: 3_040_008,
    name: "tx_duplicate",
    what: "Duplicate transaction",
};
pub const PACKED_TRANSACTION_TYPE: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_010_010,
    name: "packed_transaction_type_exception",
    what: "Invalid packed transaction",
};
/// A `block_num_or_id` that is neither a number nor a block id. nodeos's
/// http_plugin has no case for it, so it is the generic 500.
pub const BLOCK_ID_TYPE: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_010_008,
    name: "block_id_type_exception",
    what: "Invalid block ID",
};
pub const UNSATISFIED_AUTHORIZATION: LeapError = LeapError {
    http: 401,
    message: "UnAuthorized",
    code: 3_090_003,
    name: "unsatisfied_authorization",
    what: "Provided keys, permissions, and delays do not satisfy declared authorizations",
};
pub const ACCOUNT_QUERY: LeapError = LeapError {
    http: 400,
    message: "Account lookup",
    code: 3_060_002,
    name: "account_query_exception",
    what: "Account Query Exception",
};
pub const UNKNOWN_BLOCK: LeapError = LeapError {
    http: 400,
    message: "Unknown Block",
    code: 3_100_002,
    name: "unknown_block_exception",
    what: "Unknown block",
};
pub const INVALID_HTTP_REQUEST: LeapError = LeapError {
    http: 400,
    message: "Invalid Request",
    code: 3_200_006,
    name: "invalid_http_request",
    what: "invalid http request",
};

pub const CONTRACT_TABLE_QUERY: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_060_003,
    name: "contract_table_query_exception",
    what: "Contract Table Query Exception",
};
pub const TRANSACTION_TYPE: LeapError = LeapError {
    http: 500,
    message: "Internal Service Error",
    code: 3_010_006,
    name: "transaction_type_exception",
    what: "Invalid transaction",
};

/// nodeos's answer for a path it does not route. It is a plain `fc::exception`,
/// so `error.code` is 0 and the name is the generic `exception`. These two are
/// produced by the HTTP layer, never by the service, so they stay out of [`ALL`].
pub const UNKNOWN_ENDPOINT: LeapError = LeapError {
    http: 404,
    message: "Not Found",
    code: 0,
    name: "exception",
    what: "unspecified",
};
/// A route nodeos serves that this node does not. Same generic exception shape
/// as [`UNKNOWN_ENDPOINT`] so clients that already parse nodeos errors can read
/// it; 501 tells them the route exists in the protocol but not on this chain.
pub const NOT_IMPLEMENTED: LeapError = LeapError {
    http: 501,
    message: "Not Implemented",
    code: 0,
    name: "exception",
    what: "unspecified",
};

const ALL: &[&LeapError] = &[
    &TRANSACTION_EXCEPTION,
    &ACCOUNT_NAME_EXISTS,
    &EOSIO_ASSERT_MESSAGE,
    &EOSIO_ASSERT_CODE,
    &MISSING_AUTH,
    &RAM_USAGE_EXCEEDED,
    &TX_NET_USAGE_EXCEEDED,
    &TX_CPU_USAGE_EXCEEDED,
    &DEADLINE_EXCEPTION,
    &EXPIRED_TX,
    &TX_EXP_TOO_FAR,
    &INVALID_REF_BLOCK,
    &TX_DUPLICATE,
    &PACKED_TRANSACTION_TYPE,
    &BLOCK_ID_TYPE,
    &UNSATISFIED_AUTHORIZATION,
    &ACCOUNT_QUERY,
    &UNKNOWN_BLOCK,
    &INVALID_HTTP_REQUEST,
    &CONTRACT_TABLE_QUERY,
    &TRANSACTION_TYPE,
];

impl LeapError {
    /// A service-layer error that the HTTP layer renders as this exception.
    /// `detail` becomes `error.details[0].message`.
    pub fn rpc_error(&self, detail: impl Into<String>) -> ErrorObjectOwned {
        ErrorObjectOwned::owned(self.code, detail.into(), None::<()>)
    }

    /// The typed exception a service error carries, if any.
    pub fn from_rpc(error: &ErrorObjectOwned) -> Option<&'static LeapError> {
        ALL.iter().copied().find(|e| e.code == error.code())
    }

    /// The response body, in nodeos's `error_results` shape.
    pub fn body(&self, detail: &str) -> String {
        self.body_with_http(self.http, detail)
    }

    /// The same body with a different HTTP status. nodeos answers a push whose
    /// signature does not satisfy the authorization with HTTP 500 but keeps the
    /// `unsatisfied_authorization` code (3090003); `get_required_keys` answers
    /// 401 for the same condition (Paul, 2026-12-16).
    pub fn body_with_http(&self, http: i32, detail: &str) -> String {
        json!({
            "code": http,
            "message": self.message,
            "error": {
                "code": self.code,
                "name": self.name,
                "what": self.what,
                "details": [{
                    "message": detail,
                    "file": "",
                    "line_number": 0,
                    "method": ""
                }]
            }
        })
        .to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_typed_error_round_trips_through_its_rpc_code() {
        for error in ALL {
            let rpc = error.rpc_error("detail");
            assert_eq!(LeapError::from_rpc(&rpc), Some(*error), "{}", error.name);
        }
    }

    #[test]
    fn exception_codes_are_unique() {
        let mut codes: Vec<i32> = ALL.iter().map(|e| e.code).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), ALL.len());
    }

    #[test]
    fn untyped_service_errors_are_not_classified() {
        let untyped = ErrorObjectOwned::owned(-32000, "boom", None::<()>);
        assert_eq!(LeapError::from_rpc(&untyped), None);
    }

    #[test]
    fn body_repeats_the_http_status_and_nodeos_error_fields() {
        let body: serde_json::Value =
            serde_json::from_str(&UNSATISFIED_AUTHORIZATION.body("no key")).unwrap();
        assert_eq!(body["code"], 401);
        assert_eq!(body["message"], "UnAuthorized");
        assert_eq!(body["error"]["code"], 3_090_003);
        assert_eq!(body["error"]["name"], "unsatisfied_authorization");
        assert_eq!(body["error"]["details"][0]["message"], "no key");
    }
}
