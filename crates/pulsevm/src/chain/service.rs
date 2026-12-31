use std::{
    collections::{
        BTreeSet,
        HashMap,
        VecDeque,
    },
    str::FromStr,
    sync::{
        Arc,
        RwLock as StdRwLock,
        atomic::{
            AtomicU64,
            Ordering,
        },
    },
    time::Instant,
};

use jsonrpsee::{
    proc_macros::rpc,
    types::ErrorObjectOwned,
};
use pulsevm_core::{
    ChainError,
    abi::AbiDefinition,
    authorization_manager::AuthorizationManager,
    block::SignedBlock,
    controller::{
        Controller,
        MempoolAdmissionState,
    },
    crypto::Signature,
    id::Id,
    mempool::Mempool,
    name::Name,
    protocol_features::PROTOCOL_VERSION,
    time::{
        TimePoint,
        seconds,
    },
    transaction::{
        PackedTransaction,
        Transaction,
        TransactionCompression,
    },
    utils::{
        Base64Bytes,
        I32Flex,
        StringFlex,
    },
};
use pulsevm_crypto::{
    AuthorityPublicKey,
    Bytes,
    Digest,
};
use pulsevm_serialization::Read;
use serde_json::Value;
use tokio::sync::RwLock;
use tonic::async_trait;

use crate::{
    api::{
        GetCodeHashResponse,
        GetInfoResponse,
        GetProducersResponse,
        GetRawABIResponse,
        GetTransactionStatusResponse,
        IssueTxResponse,
        TransactionStatus,
        leap_error::{
            ACCOUNT_NAME_EXISTS,
            ACCOUNT_QUERY,
            BLOCK_ID_TYPE,
            CONTRACT_TABLE_QUERY,
            DEADLINE_EXCEPTION,
            EOSIO_ASSERT_CODE,
            EOSIO_ASSERT_MESSAGE,
            EXPIRED_TX,
            MISSING_AUTH,
            PACKED_TRANSACTION_TYPE,
            RAM_USAGE_EXCEEDED,
            TRANSACTION_EXCEPTION,
            TX_CPU_USAGE_EXCEEDED,
            TX_DUPLICATE,
            TX_EXP_TOO_FAR,
            TX_NET_USAGE_EXCEEDED,
            UNKNOWN_BLOCK,
            UNSATISFIED_AUTHORIZATION,
        },
    },
    chain::{
        GossipType,
        Gossipable,
        NetworkManager,
    },
};

#[rpc(server)]
pub trait Rpc {
    #[method(name = "pulsevm.getTransactionStatus")]
    async fn get_transaction_status(
        &self,
        tx_id: Id,
    ) -> Result<GetTransactionStatusResponse, ErrorObjectOwned>;

    #[method(name = "pulsevm.issueTx")]
    async fn issue_tx(
        &self,
        signatures: Vec<Signature>,
        compression: TransactionCompression,
        packed_context_free_data: Bytes,
        packed_trx: Bytes,
    ) -> Result<IssueTxResponse, ErrorObjectOwned>;

    #[method(name = "pulsevm.getABI")]
    async fn get_abi(&self, account_name: Name) -> Result<AbiDefinition, ErrorObjectOwned>;

    #[method(name = "pulsevm.getAccount")]
    async fn get_account(
        &self,
        account_name: Name,
        expected_core_symbol: Option<String>,
    ) -> Result<Value, ErrorObjectOwned>;

    #[method(name = "pulsevm.getBlock")]
    async fn get_block(&self, block_num_or_id: String) -> Result<SignedBlock, ErrorObjectOwned>;

    #[method(name = "pulsevm.getCodeHash")]
    async fn get_code_hash(
        &self,
        account_name: Name,
    ) -> Result<GetCodeHashResponse, ErrorObjectOwned>;

    #[method(name = "pulsevm.getCurrencyBalance")]
    async fn get_currency_balance(
        &self,
        code: Name,
        account: Name,
        symbol: Option<String>,
    ) -> Result<Value, ErrorObjectOwned>;

    #[method(name = "pulsevm.getCurrencyStats")]
    async fn get_currency_stats(
        &self,
        code: Name,
        symbol: String,
    ) -> Result<Value, ErrorObjectOwned>;

    #[method(name = "pulsevm.getInfo")]
    async fn get_info(&self) -> Result<GetInfoResponse, ErrorObjectOwned>;

    #[method(name = "pulsevm.getProducers")]
    async fn get_producers(&self) -> Result<GetProducersResponse, ErrorObjectOwned>;

    #[method(name = "pulsevm.getRawABI")]
    async fn get_raw_abi(&self, account_name: Name) -> Result<GetRawABIResponse, ErrorObjectOwned>;

    #[method(name = "pulsevm.getRawBlock")]
    async fn get_raw_block(&self, block_num_or_id: String)
    -> Result<SignedBlock, ErrorObjectOwned>;

    #[method(name = "pulsevm.getRequiredKeys")]
    async fn get_required_keys(
        &self,
        trx: Transaction,
        candidate_keys: BTreeSet<AuthorityPublicKey>,
    ) -> Result<BTreeSet<AuthorityPublicKey>, ErrorObjectOwned>;

    #[method(name = "pulsevm.getTableByScope")]
    async fn get_table_by_scope(
        &self,
        code: Name,
        table: Name,
        lower_bound: Option<StringFlex>,
        upper_bound: Option<StringFlex>,
        limit: Option<I32Flex>,
        reverse: Option<bool>,
    ) -> Result<Value, ErrorObjectOwned>;

    #[method(name = "pulsevm.getTableRows")]
    async fn get_table_rows(
        &self,
        json: Option<bool>,
        code: Name,
        scope: String,
        table: Name,
        table_key: Option<String>,
        lower_bound: Option<StringFlex>,
        upper_bound: Option<StringFlex>,
        limit: Option<I32Flex>,
        key_type: String,
        index_position: Option<StringFlex>,
        encode_type: Option<String>, //dec, hex , default=dec
        reverse: Option<bool>,
        show_payer: Option<bool>,
    ) -> Result<Value, ErrorObjectOwned>;
}

/// Show the node-local CPU bill in `getAccount`'s `subjective_cpu_bill_limit`.
/// The database layer builds that field without the controller's ledger, so it
/// is always zero there; without this overlay a payer refused for a bill it
/// cannot see has no way to find out why.
fn overlay_subjective_cpu_bill(account_info: &mut Value, bill: u64) {
    let bill = i64::try_from(bill).unwrap_or(i64::MAX);
    if let Some(limit) = account_info
        .get_mut("subjective_cpu_bill_limit")
        .and_then(Value::as_object_mut)
    {
        limit.insert("used".to_owned(), Value::from(bill));
        limit.insert("current_used".to_owned(), Value::from(bill));
    }
}

#[derive(Clone)]
pub struct RpcService {
    mempool: Arc<RwLock<Mempool>>,
    controller: Arc<RwLock<Controller>>,
    admission_state: Arc<StdRwLock<Option<MempoolAdmissionState>>>,
    admission_metrics: Arc<AdmissionMetrics>,
    network_manager: Arc<RwLock<NetworkManager>>,
    transaction_statuses: Arc<StdRwLock<TransactionStatusStore>>,
    /// Per-payer admission locks, sharded by `payer % PAYER_ADMISSION_SHARDS`.
    ///
    /// Admission reads the payer's queued usage, preflights, and only then
    /// inserts. Two concurrent pushes for the same payer could both read the
    /// same pre-insert usage and both pass, overfilling a window that only fits
    /// one. Serializing admission per payer closes that window while leaving
    /// distinct payers fully parallel. The lock is only ever taken before the
    /// mempool/controller locks, never after, so it cannot deadlock against
    /// block building or verification.
    payer_admission_locks: Arc<Vec<tokio::sync::Mutex<()>>>,
}

/// Shards for [`RpcService::payer_admission_locks`]. A power of two so the
/// modulo is a mask; 64 keeps unrelated payers from colliding in practice.
const PAYER_ADMISSION_SHARDS: usize = 64;

/// Mix an Antelope `Name` `u64` before masking to [`PAYER_ADMISSION_SHARDS`].
/// Names shorter than 12 characters encode with zero low bits, so raw `payer % 64`
/// collapses nearly all accounts into shard 0.
#[inline]
fn payer_admission_shard(payer: u64) -> usize {
    let mut x = payer.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    (x as usize) & (PAYER_ADMISSION_SHARDS - 1)
}

/// Give a transaction-path failure the nodeos exception type clients branch
/// on. Anything unclassified stays an untyped error rather than being reported
/// as the client's fault.
pub(crate) fn admission_error(error: ChainError) -> ErrorObjectOwned {
    let typed = match &error {
        ChainError::AuthorizationError(_) => Some(&UNSATISFIED_AUTHORIZATION),
        ChainError::MissingAuthError(_) => Some(&MISSING_AUTH),
        ChainError::SerializationError(_) => Some(&PACKED_TRANSACTION_TYPE),
        ChainError::ExpiredTransaction(_) => Some(&EXPIRED_TX),
        ChainError::TxExpTooFar(_) => Some(&TX_EXP_TOO_FAR),
        ChainError::AccountNameExists(_) => Some(&ACCOUNT_NAME_EXISTS),
        // A contract's own assertion is its own nodeos type: clients branch on
        // 3050003 to tell "the contract refused" from "the node refused", and a
        // blanket transaction_exception is not interchangeable (Paul,
        // 2026-12-16).
        ChainError::EosioAssertMessage(_) => Some(&EOSIO_ASSERT_MESSAGE),
        ChainError::EosioAssertCode(_) => Some(&EOSIO_ASSERT_CODE),
        ChainError::RamUsageExceeded(_) => Some(&RAM_USAGE_EXCEEDED),
        ChainError::TxNetUsageExceeded(_) => Some(&TX_NET_USAGE_EXCEEDED),
        ChainError::TxCpuUsageExceeded(_) => Some(&TX_CPU_USAGE_EXCEEDED),
        ChainError::DeadlineError(_) => Some(&DEADLINE_EXCEPTION),
        ChainError::DuplicateTransaction(_) => Some(&TX_DUPLICATE),
        // The block's remaining budget, not the transaction's own limit.
        ChainError::BlockResourceExhausted(message)
            if message.contains("NET") || message.contains("space left in block") =>
        {
            Some(&TX_NET_USAGE_EXCEEDED)
        }
        ChainError::BlockResourceExhausted(message) if message.contains("CPU") => {
            Some(&TX_CPU_USAGE_EXCEEDED)
        }
        ChainError::TransactionError(_)
        | ChainError::SignatureRecoverError(_)
        | ChainError::MempoolFull(_)
        | ChainError::ApplyError(_)
        | ChainError::WasmRuntimeError(_)
        | ChainError::ActionValidationError(_)
        | ChainError::BlockResourceExhausted(_) => Some(&TRANSACTION_EXCEPTION),
        _ => None,
    };
    match typed {
        Some(typed) => typed.rpc_error(error.to_string()),
        None => error.into(),
    }
}

/// Whether a direct preflight failure could plausibly succeed if replayed on
/// top of earlier pooled transactions (e.g. an account/balance/stake created
/// by a still-unbuilt transaction in the mempool). Static failures (expiry,
/// duplicate, malformed encoding, deadline), resource exhaustion, existing-name
/// collisions, and signature/authority failures that have no authority change in
/// the pool must not trigger pool scans or replays.
fn is_pool_recoverable_error(error: &ChainError) -> bool {
    match error {
        ChainError::ExpiredTransaction(_)
        | ChainError::TxExpTooFar(_)
        | ChainError::DuplicateTransaction(_)
        | ChainError::SerializationError(_)
        | ChainError::DeadlineError(_)
        | ChainError::BlockError(_)
        | ChainError::InternalError(_)
        | ChainError::FatalConsistency(_)
        | ChainError::MempoolFull(_)
        | ChainError::TxCpuUsageExceeded(_)
        | ChainError::TxNetUsageExceeded(_)
        | ChainError::AccountNameExists(_)
        | ChainError::ActionValidationError(_)
        // A signature that cannot be recovered is a property of the bytes the
        // sender supplied, not of the state a pooled transaction could create:
        // replaying the pool can never make it recover. Replaying it anyway
        // costs a full pool scan and re-execution for every malformed push.
        | ChainError::SignatureRecoverError(_) => false,
        ChainError::TransactionError(message) => {
            !message.starts_with("context-free actions cannot have authorizations")
                && !message.starts_with("transaction must have at least one authorization")
                && !message.starts_with("delay larger than 0 not supported")
                && !message.starts_with("packed_transaction is too big")
                && !message.starts_with("cannot bill CPU time less than the minimum")
                && !is_unrecoverable_signature_message(message)
        }
        _ => true,
    }
}

/// The `ChainError::TransactionError` messages that signature recovery, the
/// signature-count limit, and duplicate-key detection produce. They come from
/// `SignedTransaction::recovered_authority_keys` and
/// `Signature::recover_authority_key`, which wrap the `pulsevm_crypto` K1, R1
/// and WebAuthn errors verbatim, so the prefixes below cover every one of them.
/// A transaction carrying one of these can never be admitted by replaying the
/// pool, so it must not trigger a pool scan.
const UNRECOVERABLE_SIGNATURE_MESSAGE_PREFIXES: &[&str] = &[
    // `SignedTransaction::check_signature_count` / `duplicate_signature_key`.
    "transaction has ",
    "transaction includes more than one signature signed using the same key",
    // `Signature::from_str` parse failures.
    "failed to parse K1 signature: ",
    "failed to parse R1 signature: ",
    "failed to parse WebAuthn signature: ",
    "unsupported signature type",
    // `Signature::recover_public_key` on a non-K1 signature.
    "R1/WebAuthn signatures are not valid for this K1-only intrinsic",
    // `K1Error` (`pulsevm_crypto::k1`).
    "invalid key prefix",
    "invalid base58 data",
    "invalid data length",
    "checksum mismatch",
    "unexpected key type tag",
    "signature header ",
    "signature is not canonical",
    "secp256k1 error: ",
    // `R1Error` (`pulsevm_crypto::r1`).
    "invalid R1 compact-signature header",
    "invalid R1 compact-signature recovery id",
    "invalid R1 compact signature",
    "non-canonical high-S R1 signature",
    "failed to recover R1 public key",
    "recovered R1 public key has invalid length",
    "invalid R1 packed signature length",
    "unexpected packed signature type",
    "invalid R1 signature prefix",
    "invalid R1 signature: ",
    // `WebAuthnError` (`pulsevm_crypto::webauthn`).
    "failed to parse WebAuthn client-data JSON",
    "WebAuthn client data is not an object",
    "WebAuthn client data has no string challenge",
    "WebAuthn client data has no string origin",
    "WebAuthn client data has no string type",
    "WebAuthn signature type is not an assertion",
    "invalid WebAuthn challenge encoding",
    "wrong WebAuthn challenge",
    "WebAuthn origin must begin with https://",
    "WebAuthn RP ID cannot be empty",
    "WebAuthn authenticator data is shorter than 37 bytes",
    "WebAuthn RP-ID hash does not match origin",
    "trailing bytes in WebAuthn signature",
    "WebAuthn client-data is not UTF-8",
    "WebAuthn varuint ",
    "truncated WebAuthn signature",
    "invalid WebAuthn signature prefix",
    "invalid WebAuthn base58 data",
    "WebAuthn base58 data is too short",
    "WebAuthn signature checksum mismatch",
    "trailing WebAuthn signature bytes",
];

pub(crate) fn is_unrecoverable_signature_message(message: &str) -> bool {
    UNRECOVERABLE_SIGNATURE_MESSAGE_PREFIXES
        .iter()
        .any(|prefix| message.starts_with(prefix))
}

/// Returns `true` when `error` is an objective pre-execution authorization,
/// missing-account, or missing-permission failure whose affected actor/account
/// could be created or updated by a pooled `newaccount` / authority mutation.
fn is_pre_execution_auth_or_account_error(error: &ChainError) -> bool {
    match error {
        ChainError::AuthorizationError(_) | ChainError::MissingAuthError(_) => true,
        ChainError::TransactionError(message) => {
            message.contains("references non-existent account")
                || message.contains("authorizing actor")
                || message.contains("non-existent permission")
        }
        _ => false,
    }
}

/// Extract the specific actor/account `Name` (`u64`) referenced by a
/// pre-execution authorization, missing-account, or missing-permission error,
/// when the error message names it. Used to prevent an unrelated pooled
/// `newaccount` / `updateauth` from triggering up to 64 pool replays on a
/// wrong-signature push for an already-existing account.
fn pre_execution_error_target_account(error: &ChainError) -> Option<u64> {
    let parse_name = |raw: &str| Name::from_str(raw.trim()).ok().map(|n| n.as_u64());
    match error {
        ChainError::AuthorizationError(message) => {
            // "transaction declares authority 'actor@perm' but does not have signatures for it"
            if let Some(rest) = message.strip_prefix("transaction declares authority '")
                && let Some((perm_level, _)) = rest.split_once('\'')
                && let Some((actor, _)) = perm_level.split_once('@')
            {
                return parse_name(actor);
            }
            None
        }
        ChainError::MissingAuthError(message) => {
            // "missing authority of actor"
            message
                .strip_prefix("missing authority of ")
                .and_then(parse_name)
        }
        ChainError::TransactionError(message) => {
            if let Some((_, name)) = message.rsplit_once("references non-existent account ") {
                return parse_name(name);
            }
            if let Some(rest) = message.strip_prefix("action's authorizing actor '")
                && let Some((actor, _)) = rest.split_once('\'')
            {
                return parse_name(actor);
            }
            if let Some((_, perm_level)) =
                message.rsplit_once("include a non-existent permission: ")
                && let Some((actor, _)) = perm_level.split_once('@')
            {
                return parse_name(actor);
            }
            None
        }
        _ => None,
    }
}

/// A `get_table_rows` failure as nodeos reports it: a request that names a
/// table, index or key the chain cannot serve is a `contract_table_query_exception`,
/// anything else keeps the generic fault shape.
fn table_query_error(error: ChainError) -> ErrorObjectOwned {
    match error {
        ChainError::TableQuery(message) => CONTRACT_TABLE_QUERY.rpc_error(message),
        other => other.into(),
    }
}

/// A lookup against an account that does not exist. nodeos answers these with a
/// 400 account_query_exception; an untyped error is a 500 that wallets and
/// exchanges read as a node fault.
fn require_account(db: &pulsevm_core::Database, account: Name) -> Result<(), ErrorObjectOwned> {
    if db.is_account(account.as_u64())? {
        Ok(())
    } else {
        Err(ACCOUNT_QUERY.rpc_error(format!("Fail to retrieve account for {account}")))
    }
}

/// nodeos's token queries look the table up in the contract's ABI before
/// reading it (`get_table_type` in chain_plugin.cpp), so a contract that does
/// not declare `table` (or has no ABI) is a contract_table_query_exception, not
/// an empty answer that reads like "no balance".
fn require_abi_table(
    db: &pulsevm_core::Database,
    code: Name,
    table: &str,
) -> Result<(), ErrorObjectOwned> {
    let declared = db
        .arena_account_abi_bytes(code.as_u64())
        .filter(|bytes| !bytes.is_empty())
        .and_then(|bytes| AbiDefinition::read(bytes.as_slice(), &mut 0).ok())
        .is_some_and(|abi| abi.tables.iter().any(|t| t.name.to_string() == table));
    if declared {
        Ok(())
    } else {
        Err(CONTRACT_TABLE_QUERY.rpc_error(format!("Table {table} is not specified in the ABI")))
    }
}

const MAX_TRACKED_TRANSACTION_STATUSES: usize = 10_000;
const MAX_TRACKED_TRANSACTION_ERROR_BYTES: usize = 1_024;

fn bounded_transaction_error(mut error: String) -> String {
    if error.len() > MAX_TRACKED_TRANSACTION_ERROR_BYTES {
        let mut boundary = MAX_TRACKED_TRANSACTION_ERROR_BYTES;
        while !error.is_char_boundary(boundary) {
            boundary -= 1;
        }
        error.truncate(boundary);
        error.push('…');
    }
    error
}

#[cfg(test)]
mod transaction_status_store_tests {
    use super::*;

    #[test]
    fn transaction_error_cache_is_bounded_on_utf8_boundaries() {
        let error = "é".repeat(MAX_TRACKED_TRANSACTION_ERROR_BYTES);
        let bounded = bounded_transaction_error(error);

        assert!(bounded.len() <= MAX_TRACKED_TRANSACTION_ERROR_BYTES + '…'.len_utf8());
        assert!(bounded.ends_with('…'));
        assert!(bounded.is_char_boundary(bounded.len()));
    }
}

#[derive(Default)]
struct TransactionStatusStore {
    order: VecDeque<Id>,
    entries: HashMap<Id, GetTransactionStatusResponse>,
    // Header expiration of each transaction still recorded as `Admitted`. The
    // pool forgets a transaction it drops, so this is what lets a later lookup
    // say "expired" rather than "never seen". It is the header's expiration and
    // not the pool's shorter TTL, because block validation only checks the
    // former: another producer may still include what this pool let go.
    admitted_expiry: HashMap<Id, TimePoint>,
    // Timestamp of the last block this node accepted. Updated under the same
    // lock as that block's inclusions, so a lookup never sees the head move
    // past an expiration without also seeing what the block included.
    accepted_head_time: Option<TimePoint>,
}

impl TransactionStatusStore {
    /// Whether `id` is already recorded as included in a block.
    fn is_included(&self, id: &Id) -> bool {
        self.entries
            .get(id)
            .is_some_and(|status| status.status == TransactionStatus::Included)
    }

    fn insert(&mut self, status: GetTransactionStatusResponse) {
        let id = status.tx_id.clone();
        // A transaction that made it into a block stays included. A second
        // copy of it (a resubmission that was admitted before the first was
        // accepted) fails later as a duplicate, and recording that failure
        // told the sender their transaction had not executed when it had. A
        // new inclusion still replaces an old one, as when a reorg moves it.
        if status.status != TransactionStatus::Included && self.is_included(&id) {
            return;
        }
        if !self.entries.contains_key(&id) {
            self.order.push_back(id.clone());
        }
        self.admitted_expiry.remove(&id);
        self.entries.insert(id, status);
        self.evict_oldest();
    }

    /// Record a local execution failure as advisory detail on an admitted
    /// transaction. The reported status stays `admitted`: this node will keep
    /// the transaction pooled until it is included or expires.
    fn note_execution_failure(&mut self, id: &Id, error: String) {
        if let Some(entry) = self.entries.get_mut(id) {
            if entry.status == TransactionStatus::Admitted {
                entry.last_error = Some(bounded_transaction_error(error));
            }
        }
    }

    /// Apply a peer's execution-failure hint only as advisory detail on
    /// transactions this node already admitted. It never changes a status and
    /// is never relayed: an unauthenticated peer must not be able to decide
    /// what an exchange sees.
    fn note_peer_execution_failures(&mut self, ids: impl Iterator<Item = Id>) {
        for id in ids {
            let Some(entry) = self.entries.get_mut(&id) else {
                continue;
            };
            if entry.status == TransactionStatus::Admitted && entry.last_error.is_none() {
                entry.last_error = Some("a peer reported that transaction execution failed".into());
            }
        }
    }

    fn admit(&mut self, tx_id: Id, expiration: TimePoint) {
        // An included transaction stays included: a late duplicate must not
        // rewrite history. Failed and expired ones may be resubmitted.
        let should_refresh = self.entries.get(&tx_id).is_none_or(|status| {
            !matches!(
                status.status,
                TransactionStatus::Admitted | TransactionStatus::Included
            )
        });
        if should_refresh {
            self.admitted_expiry.insert(tx_id.clone(), expiration);
            self.order.retain(|id| id != &tx_id);
            self.order.push_back(tx_id.clone());
            self.entries.insert(
                tx_id.clone(),
                GetTransactionStatusResponse {
                    tx_id,
                    status: TransactionStatus::Admitted,
                    block_num: None,
                    last_error: None,
                },
            );
        }
        self.evict_oldest();
    }

    fn evict_oldest(&mut self) {
        while self.entries.len() > MAX_TRACKED_TRANSACTION_STATUSES {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            self.entries.remove(&oldest);
            self.admitted_expiry.remove(&oldest);
        }
    }

    /// Record the inclusions of a block this node accepted, then move the
    /// accepted head to its timestamp. Both happen under one lock.
    fn note_accepted_block(
        &mut self,
        block_num: u32,
        included: impl Iterator<Item = Id>,
        timestamp: TimePoint,
    ) {
        for tx_id in included {
            self.insert(GetTransactionStatusResponse {
                tx_id,
                status: TransactionStatus::Included,
                block_num: Some(block_num),
                last_error: None,
            });
        }
        if self.accepted_head_time.is_none_or(|head| head < timestamp) {
            self.accepted_head_time = Some(timestamp);
        }
    }

    /// A state sync jumped the node to `block_num` without accepting the
    /// blocks in between, so their inclusions were never recorded. An
    /// `Admitted` entry may have been included in one of them; keeping it
    /// would let the next accepted block past its expiration report `expired`
    /// for a transaction that executed, and a client that re-signs on
    /// `expired` pays twice. So those entries are forgotten and read `unknown`
    /// (or `admitted` while still pooled), which claims nothing. Any advisory
    /// `last_error` on an admitted entry goes with it because the state
    /// against which it was observed did not survive the sync. `Included` and
    /// `Expired` entries remain valid decisions from blocks this node accepted.
    /// The synced block itself is recorded as accepted.
    fn note_state_synced(
        &mut self,
        block_num: u32,
        included: impl Iterator<Item = Id>,
        timestamp: TimePoint,
    ) {
        let entries = &mut self.entries;
        entries.retain(|_, status| status.status != TransactionStatus::Admitted);
        self.order.retain(|id| entries.contains_key(id));
        self.admitted_expiry.clear();
        self.note_accepted_block(block_num, included, timestamp);
    }

    /// Record and return `Expired` once `tx_id`, still `Admitted`, can no
    /// longer be included by any block. Validation accepts a transaction in a
    /// block stamped T only while its expiration E >= T, and every block after
    /// the accepted head is stamped later than the head. So once the accepted
    /// head has reached E without including it, nothing ever can. Reporting
    /// earlier, by wall clock, is what let a slow block stamped before E turn
    /// an `expired` into `included`, and a client that re-signs on `expired`
    /// pays twice. Only an `Admitted` entry is ever rewritten.
    fn expire_if_window_closed(&mut self, tx_id: &Id) -> Option<GetTransactionStatusResponse> {
        let head = self.accepted_head_time?;
        let still_admitted = self
            .entries
            .get(tx_id)
            .is_some_and(|status| status.status == TransactionStatus::Admitted);
        let expiration = *self.admitted_expiry.get(tx_id)?;
        if !still_admitted || head < expiration {
            return None;
        }
        let last_error = self
            .entries
            .get(tx_id)
            .and_then(|entry| entry.last_error.clone());
        let expired = GetTransactionStatusResponse {
            tx_id: tx_id.clone(),
            status: TransactionStatus::Expired,
            block_num: None,
            last_error,
        };
        self.insert(expired.clone());
        Some(expired)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdmissionMetricsSnapshot {
    pub state_preflights: u64,
    pub fallback_controller_preflights: u64,
    pub controller_lock_wait_nanos: u64,
    pub max_controller_lock_wait_nanos: u64,
    pub mempool_lock_wait_nanos: u64,
    pub max_mempool_lock_wait_nanos: u64,
    /// Pool replays actually executed for a failing push. A push that is
    /// refused without replaying leaves this unchanged, which is what the
    /// targeted-replay tests assert on.
    pub pool_replays: u64,
}

#[derive(Default)]
struct AdmissionMetrics {
    state_preflights: AtomicU64,
    fallback_controller_preflights: AtomicU64,
    controller_lock_wait_nanos: AtomicU64,
    max_controller_lock_wait_nanos: AtomicU64,
    mempool_lock_wait_nanos: AtomicU64,
    max_mempool_lock_wait_nanos: AtomicU64,
    pool_replays: AtomicU64,
}

impl AdmissionMetrics {
    fn record_mempool_wait(&self, started: Instant) {
        let waited = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.mempool_lock_wait_nanos
            .fetch_add(waited, Ordering::Relaxed);
        self.max_mempool_lock_wait_nanos
            .fetch_max(waited, Ordering::Relaxed);
    }

    fn snapshot(&self) -> AdmissionMetricsSnapshot {
        AdmissionMetricsSnapshot {
            state_preflights: self.state_preflights.load(Ordering::Relaxed),
            fallback_controller_preflights: self
                .fallback_controller_preflights
                .load(Ordering::Relaxed),
            controller_lock_wait_nanos: self.controller_lock_wait_nanos.load(Ordering::Relaxed),
            max_controller_lock_wait_nanos: self
                .max_controller_lock_wait_nanos
                .load(Ordering::Relaxed),
            mempool_lock_wait_nanos: self.mempool_lock_wait_nanos.load(Ordering::Relaxed),
            max_mempool_lock_wait_nanos: self.max_mempool_lock_wait_nanos.load(Ordering::Relaxed),
            pool_replays: self.pool_replays.load(Ordering::Relaxed),
        }
    }
}

impl RpcService {
    pub fn new(
        mempool: Arc<RwLock<Mempool>>,
        controller: Arc<RwLock<Controller>>,
        network_manager: Arc<RwLock<NetworkManager>>,
    ) -> Self {
        RpcService {
            mempool,
            controller,
            admission_state: Arc::new(StdRwLock::new(None)),
            admission_metrics: Arc::new(AdmissionMetrics::default()),
            network_manager,
            transaction_statuses: Arc::new(StdRwLock::new(TransactionStatusStore::default())),
            payer_admission_locks: Arc::new(
                (0..PAYER_ADMISSION_SHARDS)
                    .map(|_| tokio::sync::Mutex::new(()))
                    .collect(),
            ),
        }
    }

    /// Install the current controller-backed preflight view after controller
    /// initialization. Its database handle is internally synchronized, so
    /// admission no longer waits for the controller's exclusive block lock.
    pub fn set_admission_state(&self, state: MempoolAdmissionState) {
        *self
            .admission_state
            .write()
            .expect("admission state lock poisoned") = Some(state);
    }

    pub fn admission_metrics(&self) -> AdmissionMetricsSnapshot {
        self.admission_metrics.snapshot()
    }

    fn remember_transaction_failure(&self, tx_id: Id, error: String) {
        self.transaction_statuses
            .write()
            .expect("transaction status lock poisoned")
            .note_execution_failure(&tx_id, error);
    }

    /// Apply peer-reported execution-failure hints as advisory detail only.
    /// They never change a reported status and are not relayed.
    pub fn note_peer_transaction_failures(&self, ids: &[Id]) {
        self.transaction_statuses
            .write()
            .expect("transaction status lock poisoned")
            .note_peer_execution_failures(ids.iter().cloned());
    }

    /// Record transactions from a block accepted by this node. Status is
    /// deliberately best-effort and local; the accepted block remains the
    /// authoritative source of inclusion.
    pub fn note_accepted_block(&self, block: &SignedBlock) {
        self.transaction_statuses
            .write()
            .expect("transaction status lock poisoned")
            .note_accepted_block(
                block.block_num(),
                block
                    .transactions
                    .iter()
                    .map(|receipt| receipt.transaction_id().clone()),
                block.timestamp().to_time_point(),
            );
    }

    /// Call once a state sync has installed `block` as the new head. See
    /// `TransactionStatusStore::note_state_synced`.
    pub fn note_state_synced(&self, block: &SignedBlock) {
        self.transaction_statuses
            .write()
            .expect("transaction status lock poisoned")
            .note_state_synced(
                block.block_num(),
                block
                    .transactions
                    .iter()
                    .map(|receipt| receipt.transaction_id().clone()),
                block.timestamp().to_time_point(),
            );
    }

    /// Seed up to `MAX_TRACKED_TRANSACTION_STATUSES` recent `included` statuses
    /// from the accepted `block_log` tail at startup so recent transaction
    /// outcomes survive clean restarts and `kill -9` while preserving ageing.
    pub fn seed_statuses_from_controller(&self, controller: &Controller) {
        let (head_time, blocks) =
            controller.recent_block_tx_statuses(MAX_TRACKED_TRANSACTION_STATUSES);
        let mut statuses = self
            .transaction_statuses
            .write()
            .expect("transaction status lock poisoned");
        for (block_num, timestamp, tx_ids) in blocks {
            statuses.note_accepted_block(block_num, tx_ids.into_iter(), timestamp);
        }
        if let Some(head_time) = head_time
            && statuses
                .accepted_head_time
                .is_none_or(|head| head < head_time)
        {
            statuses.accepted_head_time = Some(head_time);
        }
    }

    pub async fn handle_api_request(
        &self,
        request_body: &str,
    ) -> Result<String, serde_json::Error> {
        // Make sure `RpcService` implements your API trait
        let module = self.clone().into_rpc();

        // Run the request and return the response
        let (resp, mut _stream) = module.raw_json_request(request_body, 1).await?;
        //let resp: ResponseSuccess<u64> =
        // serde_json::from_str::<Response<u64>>(&resp).unwrap().try_into().unwrap();

        Ok(resp.get().to_owned())
    }

    /// Status lookup. `expired` is decided by the accepted chain, never by
    /// this node's clock (see `TransactionStatusStore::expire_if_window_closed`).
    async fn transaction_status(
        &self,
        tx_id: Id,
    ) -> Result<GetTransactionStatusResponse, ErrorObjectOwned> {
        let admitted = GetTransactionStatusResponse {
            tx_id: tx_id.clone(),
            status: TransactionStatus::Admitted,
            block_num: None,
            last_error: None,
        };
        {
            let mut statuses = self
                .transaction_statuses
                .write()
                .expect("transaction status lock poisoned");
            if let Some(expired) = statuses.expire_if_window_closed(&tx_id) {
                return Ok(expired);
            }
            if let Some(status) = statuses.entries.get(&tx_id) {
                // An admitted transaction this pool has already let go of is
                // still undecided until the window closes: a block stamped
                // before its expiration, from any producer, may yet carry it.
                return Ok(status.clone());
            }
        }
        // Not tracked (aged out of the bounded cache) but still pooled.
        if self.mempool.read().await.contains(&tx_id) {
            return Ok(admitted);
        }
        Ok(GetTransactionStatusResponse {
            tx_id,
            status: TransactionStatus::Unknown,
            block_num: None,
            last_error: None,
        })
    }

    pub async fn get_transaction_status_compat(
        &self,
        tx_id: Id,
    ) -> Result<GetTransactionStatusResponse, ErrorObjectOwned> {
        <Self as RpcServer>::get_transaction_status(self, tx_id).await
    }

    /// Validate a packed transaction and admit it to the mempool. Returns
    /// `Ok(true)` if it was newly added, `Ok(false)` if it was already known,
    /// and `Err` if it failed validation — or if the pool refused it — and must
    /// not be propagated. Shared by the RPC issue path and the peer-gossip path
    /// so both apply the same admission rules. Admission validates transaction
    /// shape, lifetime, referenced accounts, authorization, and that the first
    /// `Ok(true)` if it was newly added, `Ok(false)` if it was already known,
    /// and `Err` if it failed validation — or if the pool refused it — and must
    /// not be propagated. Shared by the RPC issue path and the peer-gossip path
    /// so both apply the same admission rules. Admission validates transaction
    /// shape, lifetime, referenced accounts, authorization, and that billed
    /// authorizers can afford the transaction's minimum CPU and its NET, but
    /// defers action execution to block production. The newly-added flag lets
    /// the caller relay exactly once, which stops gossip from looping.
    pub async fn admit_transaction(
        &self,
        packed_trx: PackedTransaction,
    ) -> Result<bool, ChainError> {
        // Read the admission view once: it carries the chain's
        // ONLY_BILL_FIRST_AUTHORIZER state, which decides whether pending usage
        // is reserved for every authorizer or only the first (Paul, 2026-12-30,
        // 2.6).
        let admission_state = self
            .admission_state
            .read()
            .expect("admission state lock poisoned")
            .clone();
        let only_bill_first = admission_state
            .as_ref()
            .is_some_and(|state| state.only_bill_first_authorizer());

        // Serialize admission per billed payer shard. Only the authorizers that
        // will actually be billed need a lock: with ONLY_BILL_FIRST_AUTHORIZER
        // active that is just the first authorizer, so a transaction with many
        // authorizers no longer locks most of the shard table (Paul, 2026-12-30,
        // 2.6). Distinct shards are acquired in ascending order so concurrent
        // multi-authorizer pushes cannot race on queued usage or deadlock on
        // reversed shard order. The lock is taken before any mempool/controller
        // lock and released when this function returns, so unrelated payers stay
        // parallel and block building/verification (which never takes it) cannot
        // deadlock.
        let mut payer_shards = Vec::new();
        let transaction = packed_trx.get_transaction();
        if only_bill_first {
            if let Some(first) = transaction.first_authorizer() {
                payer_shards.push(payer_admission_shard(first));
            }
        } else {
            for action in &transaction.actions {
                for auth in action.authorization() {
                    let shard = payer_admission_shard(auth.actor());
                    if !payer_shards.contains(&shard) {
                        payer_shards.push(shard);
                    }
                }
            }
        }
        payer_shards.sort_unstable();
        let mut payer_guards = Vec::with_capacity(payer_shards.len());
        for shard in payer_shards {
            payer_guards.push(self.payer_admission_locks[shard].lock().await);
        }

        // Expired transactions must not occupy a bounded mempool or make a
        // re-gossiped transaction look like a duplicate. Do this before the
        // membership check so a newly arrived transaction can reclaim stale
        // capacity immediately.
        let now = TimePoint::now();
        let (expires_present, pending_payer_usages) = {
            let lock_started = Instant::now();
            let mempool = self.mempool.read().await;
            self.admission_metrics.record_mempool_wait(lock_started);

            // Fast path: a transaction we already hold has been validated and
            // relayed once already, so skip preflight and report it as not newly
            // added. This is what absorbs re-gossip of a transaction already in
            // flight.
            if mempool.contains(packed_trx.id()) {
                return Ok(false);
            }
            let pending_usages = mempool
                .pending_usages_for_transaction(packed_trx.get_transaction(), only_bill_first);
            (mempool.has_expired(&now), pending_usages)
        };
        if expires_present {
            let lock_started = Instant::now();
            let mut mempool = self.mempool.write().await;
            self.admission_metrics.record_mempool_wait(lock_started);
            mempool.prune_expired(&now);
            if mempool.contains(packed_trx.id()) {
                return Ok(false);
            }
        }

        // Preflight is synchronous, performs database reads and signature
        // recovery, and has no await points. Run it on the blocking pool rather
        // than holding an async read lock on a runtime worker. Do not clone the
        // mempool on this fast path: the pool is consulted only if the direct
        // attempt fails with a state-dependent error.
        let controller = self.controller.clone();
        let metrics = self.admission_metrics.clone();
        let trx_for_exec = packed_trx.clone();
        let usages_for_direct = pending_payer_usages.clone();
        let direct_execution = tokio::task::spawn_blocking(move || {
            let pending_block_timestamp = TimePoint::now().into();
            match admission_state {
                Some(state) => {
                    metrics.state_preflights.fetch_add(1, Ordering::Relaxed);
                    state.validate_transaction_with_pending(
                        &trx_for_exec,
                        &pending_block_timestamp,
                        Some(&usages_for_direct),
                    )?;
                }
                // Tests and callers that construct RpcService before controller
                // initialization retain the safe, serialized fallback until the
                // controller installs its read-only admission state.
                None => {
                    metrics
                        .fallback_controller_preflights
                        .fetch_add(1, Ordering::Relaxed);
                    let lock_started = Instant::now();
                    let controller_guard = controller.blocking_read();
                    let waited = lock_started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
                    metrics
                        .controller_lock_wait_nanos
                        .fetch_add(waited, Ordering::Relaxed);
                    metrics
                        .max_controller_lock_wait_nanos
                        .fetch_max(waited, Ordering::Relaxed);
                    controller_guard
                        .mempool_admission_state()
                        .validate_transaction_with_pending(
                            &trx_for_exec,
                            &pending_block_timestamp,
                            Some(&usages_for_direct),
                        )?;
                }
            }
            // Like nodeos, execute the transaction speculatively against this
            // node's current state before admitting it. A transaction that is
            // valid but does not fit the pending block is admitted: it belongs
            // in a later block.
            let mut controller = controller.blocking_write();
            match controller.preflight_direct_for_mempool_with_usage(
                &trx_for_exec,
                &pending_block_timestamp,
                Some(&usages_for_direct),
            ) {
                Ok(cpu) => Ok(cpu),
                Err(error) if error.is_block_resource_exhausted() => Ok(0),
                Err(error) => Err(error),
            }
        })
        .await
        .map_err(|e| {
            ChainError::InternalError(format!("transaction execution task failed: {e}"))
        })?;
        let preflight_cpu_points = match direct_execution {
            Ok(cpu) => cpu,
            Err(error) if error.is_fatal_consistency() => {
                crate::abort_on_fatal_consistency("transaction admission", &error)
            }
            Err(direct_error) if !is_pool_recoverable_error(&direct_error) => {
                return Err(direct_error);
            }
            Err(direct_error) => {
                // A signature that does not satisfy the declared authorization
                // is a property of the bytes the sender supplied. No pooled
                // transaction can make it verify, so replaying the pool only
                // costs work: refuse immediately (Paul, 2026-12-30, 2.5).
                if matches!(direct_error, ChainError::AuthorizationError(_)) {
                    return Err(direct_error);
                }
                let auth_or_account_failure = is_pre_execution_auth_or_account_error(&direct_error);
                let target_account = if auth_or_account_failure {
                    pre_execution_error_target_account(&direct_error)
                } else {
                    None
                };
                // Only inspect matching pooled dependencies (including any
                // detached build/verify batches) if the direct check failed in
                // a way earlier pooled transactions could resolve. Unrelated
                // failing pushes (and wrong-signature pushes unless a pooled
                // transaction actually creates/mutates the failing account's
                // authority) pay zero pool replays.
                let matching_pool = {
                    let lock_started = Instant::now();
                    let mempool = self.mempool.read().await;
                    self.admission_metrics.record_mempool_wait(lock_started);
                    if auth_or_account_failure && !mempool.has_account_or_auth_mutations() {
                        Vec::new()
                    } else {
                        mempool.matching_pending_for_preflight(
                            &packed_trx,
                            pulsevm_core::controller::MAX_PREFLIGHT_POOL_SCAN,
                            pulsevm_core::controller::MAX_PREFLIGHT_POOL_REPLAY,
                        )
                    }
                };
                // A pre-execution auth/account failure is only worth replaying
                // when a pooled mutation targets the specific account the error
                // names. When the error text does not name one (`target_account`
                // is `None`), replaying would treat *any* pooled mutation as
                // relevant — a validly signed no-op naming a busy creator then
                // replayed 64 unrelated `newaccount`s (Paul, 2026-12-30,
                // finding 2.5). Refuse instead.
                let system_account = self
                    .admission_state
                    .read()
                    .expect("admission state lock poisoned")
                    .as_ref()
                    .map(|state| state.system_account())
                    .unwrap_or(pulsevm_core::mempool::DEFAULT_SYSTEM_ACCOUNTS[1]);
                let has_relevant_mutation = target_account.is_some_and(|target| {
                    matching_pool.iter().any(|tx| {
                        pulsevm_core::mempool::transaction_mutates_account_or_auth_for(
                            tx,
                            Some(target),
                            system_account,
                        )
                    })
                });
                if matching_pool.is_empty() || (auth_or_account_failure && !has_relevant_mutation) {
                    return Err(direct_error);
                }
                self.admission_metrics
                    .pool_replays
                    .fetch_add(1, Ordering::Relaxed);
                let controller = self.controller.clone();
                let trx_for_exec = packed_trx.clone();
                let pool_execution = tokio::task::spawn_blocking(move || {
                    let pending_block_timestamp = TimePoint::now().into();
                    let mut controller = controller.blocking_write();
                    match controller.preflight_with_pending_for_mempool_with_usage(
                        &trx_for_exec,
                        &pending_block_timestamp,
                        &matching_pool,
                        Some(&pending_payer_usages),
                    ) {
                        Ok(cpu) => Ok(cpu),
                        Err(error) if error.is_block_resource_exhausted() => Ok(0),
                        Err(_) => Err(direct_error),
                    }
                })
                .await
                .map_err(|e| {
                    ChainError::InternalError(format!("transaction execution task failed: {e}"))
                })?;
                match pool_execution {
                    Ok(cpu) => cpu,
                    Err(error) if error.is_fatal_consistency() => {
                        crate::abort_on_fatal_consistency("transaction admission", &error)
                    }
                    Err(error) => return Err(error),
                }
            }
        };

        let lock_started = Instant::now();
        let mut mempool = self.mempool.write().await;
        self.admission_metrics.record_mempool_wait(lock_started);
        let now = TimePoint::now();
        if mempool.has_expired(&now) {
            mempool.prune_expired(&now);
        }
        // A full pool is an error to the sender, not a silent "accepted":
        // `issueTx` used to answer it with a tx id it would never build.
        let tx_id = packed_trx.id().clone();
        let expiration: TimePoint = packed_trx.get_transaction().header.expiration().into();
        let newly_added = mempool
            .try_add_transaction_with_cpu(packed_trx, preflight_cpu_points, only_bill_first)
            .map_err(|e| ChainError::MempoolFull(e.to_string()))?;
        if newly_added {
            self.transaction_statuses
                .write()
                .expect("transaction status lock poisoned")
                .admit(tx_id, expiration);
        }
        Ok(newly_added)
    }

    /// Build a candidate from a detached mempool batch. Keeping this orchestration
    /// beside admission makes the lock boundary explicit: controller execution is
    /// exclusive, but the live pool is available again before that execution
    /// starts.
    pub async fn build_block(&self) -> Result<SignedBlock, ChainError> {
        let batch = {
            let mut mempool = self.mempool.write().await;
            mempool.take_all()
        };
        // The guard restores the batch on every exit path, including a future
        // cancelled while the controller lock is awaited.
        let mut guard = BatchGuard::new(self.mempool.clone(), batch);
        // The pool is detached first, as ever, so ingress stays live whatever the
        // controller is busy with. The slot is then waited for with the batch in
        // hand and the controller write lock not yet taken: the wait is up to six
        // slots (3 seconds), and the controller must not be held for it. The batch goes back
        // on every path, including a build that is refused for being too early.
        //
        // Synchronous controller execution (WASM/DB/fault hooks) runs on Tokio's
        // blocking thread pool so a slow build cannot starve gRPC/HTTP2 keepalive
        // pings (#128§2).
        let result = match self.wait_for_block_slot().await {
            Ok(()) => {
                let controller = self.controller.clone();
                let (returned_guard, build_result) = tokio::task::spawn_blocking(move || {
                    let mut guard = guard;
                    let res = {
                        let mut controller = controller.blocking_write();
                        // Empty unless built with the test-only `ci-fault-hooks` feature
                        // (fleet-faults D25).
                        super::fault_hooks::build_delay();
                        controller.build_block_with_outcomes_sync(guard.batch_mut())
                    };
                    // Register the built block on the guard *before* returning
                    // from `spawn_blocking` so cancelling `build_block` while
                    // the blocking task is executing still discards the
                    // unpublished block and restores its included transactions.
                    if let Ok(outcome) = &res
                        && let Ok(block_id) = outcome.block.id()
                    {
                        guard.set_unpublished_block(controller, block_id);
                    }
                    (guard, res)
                })
                .await
                .map_err(|error| {
                    ChainError::InternalError(format!("build_block task failed: {error}"))
                })?;
                guard = returned_guard;
                build_result
            }
            Err(error) => Err(error),
        };
        self.restore_batch(&mut guard).await;
        match result {
            Ok(outcome) => {
                // Failures are advisory detail on the still-admitted
                // transaction. The builder keeps the transaction pooled, so its
                // status stays `admitted` until inclusion or expiry.
                for failure in outcome.failed_transactions {
                    self.remember_transaction_failure(failure.id, failure.error);
                }
                Ok(outcome.block)
            }
            Err(error) => Err(error),
        }
    }

    /// Hold off building until the clock reaches the next block's slot.
    ///
    /// Blocks asked for faster than one per slot would each be stamped a slot
    /// further ahead of the clock (a block takes the later of the clock and one
    /// slot past its parent), and verifiers refuse blocks too far ahead of theirs,
    /// which split a loaded network. A near slot is waited for, up to three seconds
    /// (six slots): that also absorbs a clock that runs a second or two behind the
    /// node that built the parent, well inside the twenty slots verifiers allow. A slot already
    /// further ahead than that means the chain has drifted; it is answered with an
    /// error rather than a long sleep, and the block timer asks again every
    /// half second while there are transactions, so the clock catches up.
    async fn wait_for_block_slot(&self) -> Result<(), ChainError> {
        const MAX_WAIT_SLOTS: u32 = 6;
        let next_slot = self.controller.read().await.next_block_slot()?;
        let now = pulsevm_core::time::TimePoint::now()
            .time_since_epoch()
            .count();
        match pulsevm_core::controller::pace_block_build(next_slot, now, MAX_WAIT_SLOTS) {
            pulsevm_core::controller::SlotPacing::Ready => Ok(()),
            pulsevm_core::controller::SlotPacing::Wait(wait) => {
                tokio::time::sleep(wait).await;
                Ok(())
            }
            pulsevm_core::controller::SlotPacing::TooFarAhead { slots_ahead } => {
                Err(ChainError::BlockError(format!(
                    "not building yet: the next block's slot is {slots_ahead} slots ahead of this node's clock; waiting for the clock instead of stamping blocks further into the future"
                )))
            }
        }
    }

    /// Verify a candidate using the same detached-batch policy as production.
    /// Transactions that arrived while verification ran remain in the live pool;
    /// deferred older entries are restored when the batch finishes.
    pub async fn verify_block(&self, block: &SignedBlock) -> Result<(), ChainError> {
        let batch = {
            let mut mempool = self.mempool.write().await;
            mempool.take_all()
        };
        let guard = BatchGuard::new(self.mempool.clone(), batch);
        let controller = self.controller.clone();
        let block = block.clone();
        let (mut guard, result) = tokio::task::spawn_blocking(move || {
            let mut guard = guard;
            let res = {
                let mut controller = controller.blocking_write();
                controller.verify_block_sync(&block, guard.batch_mut())
            };
            (guard, res)
        })
        .await
        .map_err(|error| ChainError::InternalError(format!("verify_block task failed: {error}")))?;
        self.restore_batch(&mut guard).await;
        result
    }

    /// Put a detached batch back into the live pool. The mempool lock is
    /// acquired before taking ownership out of `guard`, so a future cancelled
    /// while waiting on the lock still restores the batch (and discards any
    /// unpublished built block) via `Drop`.
    async fn restore_batch(&self, guard: &mut BatchGuard) {
        let mut mempool = self.mempool.write().await;
        guard.disarm_unpublished_block();
        mempool.finish_batch(guard.take());
    }
}

/// Restores a detached mempool batch when dropped, and discards any
/// unpublished built block whose caller was cancelled before returning it.
///
/// A build or verify future can be cancelled at any await point. The batch owns
/// the transactions and the live pool holds their reservations, so dropping it
/// instead of finishing it leaks those reservations and leaves the transactions
/// outside the pool: `has_transactions()` then reads false, the block timer
/// stops waking the builder, and the pool never drains again. That is what
/// happened after a sustained overload (Paul, 2026-12-16: 4,478 admitted
/// transactions sat until expiry while the chain made only empty heartbeat
/// blocks). The guard makes every exit path — including cancellation — restore
/// the batch (and any built-but-unpublished block's included transactions,
/// after clearing batch reservations) in a single ordered step.
struct BatchGuard {
    mempool: Arc<RwLock<Mempool>>,
    batch: Option<pulsevm_core::mempool::MempoolBatch>,
    unpublished_block: Option<(Arc<RwLock<Controller>>, Id)>,
}

impl BatchGuard {
    fn new(mempool: Arc<RwLock<Mempool>>, batch: pulsevm_core::mempool::MempoolBatch) -> Self {
        Self {
            mempool,
            batch: Some(batch),
            unpublished_block: None,
        }
    }

    fn set_unpublished_block(&mut self, controller: Arc<RwLock<Controller>>, block_id: Id) {
        self.unpublished_block = Some((controller, block_id));
    }

    fn disarm_unpublished_block(&mut self) {
        self.unpublished_block = None;
    }

    /// Take the batch back for the normal, non-cancelled path.
    fn take(&mut self) -> pulsevm_core::mempool::MempoolBatch {
        self.batch
            .take()
            .expect("a batch guard is finished exactly once")
    }

    /// The detached transactions, for the controller to execute.
    fn batch_mut(&mut self) -> &mut Mempool {
        self.batch
            .as_mut()
            .expect("a batch guard holds its batch until it is taken")
            .transactions_mut()
    }
}

impl Drop for BatchGuard {
    fn drop(&mut self) {
        let Some(batch) = self.batch.take() else {
            return;
        };
        let unpublished = self.unpublished_block.take();
        // Fast path: when no other task holds the locks (the common case for a
        // cancelled build), finish the batch — and discard the unpublished block
        // — synchronously, so the pool is restored before `Drop` returns and no
        // window exists in which the reservations are still held.
        if let Some((controller, block_id)) = &unpublished {
            if let (Ok(mut controller), Ok(mut mempool)) =
                (controller.try_write(), self.mempool.try_write())
            {
                mempool.finish_batch(batch);
                controller.discard_unpublished_built_block(block_id, &mut mempool);
                return;
            }
        } else if let Ok(mut mempool) = self.mempool.try_write() {
            mempool.finish_batch(batch);
            return;
        }
        let mempool = self.mempool.clone();
        // A lock is held elsewhere (a caller parked on `restore_batch`, or a
        // build/verify in flight), so the restore cannot be done here without
        // blocking `Drop` — which would deadlock a caller that holds the lock
        // and is waiting for this future to finish. Hand it to the runtime
        // instead: finish the batch first so reservations are released, then
        // discard the unpublished block and restore its included transactions.
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Some((controller, block_id)) = unpublished {
                    let mut controller = controller.write().await;
                    let mut mempool = mempool.write().await;
                    mempool.finish_batch(batch);
                    controller.discard_unpublished_built_block(&block_id, &mut mempool);
                } else {
                    mempool.write().await.finish_batch(batch);
                }
            });
        } else if let Some((controller, block_id)) = unpublished {
            let mut controller = controller.blocking_write();
            let mut mempool = mempool.blocking_write();
            mempool.finish_batch(batch);
            controller.discard_unpublished_built_block(&block_id, &mut mempool);
        } else {
            mempool.blocking_write().finish_batch(batch);
        }
    }
}

#[async_trait]
impl RpcServer for RpcService {
    async fn get_transaction_status(
        &self,
        tx_id: Id,
    ) -> Result<GetTransactionStatusResponse, ErrorObjectOwned> {
        self.transaction_status(tx_id).await
    }

    async fn get_abi(&self, account_name: Name) -> Result<AbiDefinition, ErrorObjectOwned> {
        self.get_abi_if_set(account_name).await?.ok_or_else(|| {
            ErrorObjectOwned::owned(
                400,
                "abi_error",
                Some(format!("account {account_name} has no ABI")),
            )
        })
    }

    async fn get_account(
        &self,
        name: Name,
        expected_core_symbol: Option<String>,
    ) -> Result<Value, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let db = controller.database();
        if !db.is_account(name.as_u64())? {
            return Err(ACCOUNT_QUERY.rpc_error(format!(
                "unable to retrieve account info: account {name} does not exist"
            )));
        }
        let head_block_time = controller.last_accepted_block().timestamp().to_time_point();
        let head_block_num = controller.last_accepted_block().block_num();
        let subjective_cpu_bill = controller.subjective_cpu_bill(&name)?;

        match expected_core_symbol {
            Some(symbol) => {
                let account_info_json = db.get_account_info_with_core_symbol(
                    name.as_u64(),
                    &symbol,
                    head_block_num,
                    &head_block_time,
                )?;
                let mut account_info: Value =
                    serde_json::from_str(&account_info_json).map_err(|e| {
                        ErrorObjectOwned::owned(500, "serialization_error", Some(format!("{}", e)))
                    })?;
                overlay_subjective_cpu_bill(&mut account_info, subjective_cpu_bill);
                Ok(account_info)
            }
            None => {
                let account_info_json = db.get_account_info_without_core_symbol(
                    name.as_u64(),
                    head_block_num,
                    &head_block_time,
                )?;
                let mut account_info: Value =
                    serde_json::from_str(&account_info_json).map_err(|e| {
                        ErrorObjectOwned::owned(500, "serialization_error", Some(format!("{}", e)))
                    })?;
                overlay_subjective_cpu_bill(&mut account_info, subjective_cpu_bill);
                Ok(account_info)
            }
        }
    }

    async fn get_block(&self, block_num_or_id: String) -> Result<SignedBlock, ErrorObjectOwned> {
        return self.get_raw_block(block_num_or_id).await;
    }

    async fn get_code_hash(
        &self,
        account_name: Name,
    ) -> Result<GetCodeHashResponse, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let db = controller.database();
        require_account(&db, account_name)?;
        let (code_hash, _vm_type, _vm_version) = db.account_code_hash_vm(account_name.as_u64())?;
        Ok(GetCodeHashResponse {
            account_name,
            code_hash: Id::new(code_hash),
        })
    }

    async fn get_currency_balance(
        &self,
        code: Name,
        account: Name,
        symbol: Option<String>,
    ) -> Result<Value, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let db = controller.database();
        require_account(&db, code)?;
        require_abi_table(&db, code, "accounts")?;
        let response = match symbol {
            Some(s) => {
                let balance_str = db
                    .get_currency_balance_with_symbol(code.as_u64(), account.as_u64(), &s)
                    .map_err(|e| {
                        ErrorObjectOwned::owned(500, "internal_error", Some(format!("{}", e)))
                    })?;
                let balance: Value = serde_json::from_str(&balance_str).map_err(|e| {
                    ErrorObjectOwned::owned(500, "serialization_error", Some(format!("{}", e)))
                })?;
                Ok(balance)
            }
            None => {
                let balance_str = db
                    .get_currency_balance_without_symbol(code.as_u64(), account.as_u64())
                    .map_err(|e| {
                        ErrorObjectOwned::owned(500, "internal_error", Some(format!("{}", e)))
                    })?;
                let balance: Value = serde_json::from_str(&balance_str).map_err(|e| {
                    ErrorObjectOwned::owned(500, "serialization_error", Some(format!("{}", e)))
                })?;
                Ok(balance)
            }
        };

        return response;
    }

    async fn get_currency_stats(
        &self,
        code: Name,
        symbol: String,
    ) -> Result<Value, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let database = controller.database();
        require_account(&database, code)?;
        require_abi_table(&database, code, "stat")?;
        let response = database.get_currency_stats(code.as_u64(), symbol.as_str())?;
        let stats: Value = serde_json::from_str(&response).map_err(|e| {
            ErrorObjectOwned::owned(500, "serialization_error", Some(format!("{}", e)))
        })?;
        Ok(stats)
    }

    async fn get_info(&self) -> Result<GetInfoResponse, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let head_block = controller.last_accepted_block();
        let db = controller.database();
        let head_block_id = head_block.id()?;

        Ok(GetInfoResponse {
            server_version: env!("PULSEVM_BUILD_ID").to_owned(),
            protocol_version: controller.protocol_version(head_block.block_num()),
            supported_protocol_version: PROTOCOL_VERSION,
            protocol_upgrade_schedule_hash: hex::encode(
                controller.protocol_upgrade_schedule_hash(),
            ),
            next_protocol_upgrade: controller
                .next_protocol_upgrade(head_block.block_num())
                .map(|upgrade| crate::api::ProtocolUpgradeInfo {
                    protocol_version: upgrade.protocol_version,
                    activation_height: upgrade.activation_height,
                }),
            server_time: TimePoint::now().into(),
            chain_id: controller.chain_id().clone(),
            platform_chain_id: controller.platform_chain_id().clone(),
            state_summary_interval: controller.state_summary_interval(),
            state_sync_enabled: controller.state_sync_enabled(),
            block_production_enabled: controller.block_production_enabled(),
            head_block_num: head_block.block_num(),
            last_irreversible_block_num: head_block.block_num(),
            last_irreversible_block_id: head_block_id,
            head_block_id: head_block_id,
            head_block_time: head_block.timestamp().clone(),
            head_block_producer: head_block.signed_block_header.header.producer,
            virtual_block_cpu_limit: db.get_virtual_block_cpu_limit()?,
            virtual_block_net_limit: db.get_virtual_block_net_limit()?,
            block_cpu_limit: db.get_block_cpu_limit()?,
            block_net_limit: db.get_block_net_limit()?,
            server_version_string: format!("v5.0.3-{}", env!("PULSEVM_BUILD_ID")),
            fork_db_head_block_id: head_block_id,
            fork_db_head_block_num: head_block.block_num(),
            server_full_version_string: format!("v5.0.3-{}", env!("PULSEVM_BUILD_FULL_ID")),
            total_cpu_weight: db.get_total_cpu_weight()?,
            total_net_weight: db.get_total_net_weight()?,
            earliest_available_block_num: controller.earliest_available_block_num(),
            last_irreversible_block_time: head_block.timestamp().clone(),
            pulsevm_build: crate::api::BuildInfo::current(),
        })
    }

    async fn get_producers(&self) -> Result<GetProducersResponse, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let schedule = controller.active_producer_schedule();
        Ok(GetProducersResponse {
            schedule_version: schedule.version,
            active_producers: schedule.producers.iter().map(|p| p.producer_name).collect(),
        })
    }

    async fn get_raw_abi(&self, account_name: Name) -> Result<GetRawABIResponse, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let db = controller.database();
        require_account(&db, account_name)?;
        let abi_bytes = db
            .arena_account_abi_bytes(account_name.as_u64())
            .unwrap_or_default();
        let (code_hash, _vm_type, _vm_version) = db.account_code_hash_vm(account_name.as_u64())?;

        // An account with no ABI hashes the empty string, as nodeos reports it,
        // so clients that cache ABIs by hash see one stable "no ABI" value.
        let abi_hash = Digest::hash(abi_bytes.as_slice());

        Ok(GetRawABIResponse {
            account_name,
            code_hash: Id::new(code_hash),
            abi_hash,
            abi: Base64Bytes::new(abi_bytes),
        })
    }

    async fn get_raw_block(
        &self,
        block_num_or_id: String,
    ) -> Result<SignedBlock, ErrorObjectOwned> {
        // The same three outcomes, in the same order, as nodeos's get_raw_block:
        // a length outside 1..=64 or a non-hex string is block_id_type_exception;
        // anything that parses but names no block here is unknown_block_exception.
        if block_num_or_id.is_empty() || block_num_or_id.len() > 64 {
            return Err(BLOCK_ID_TYPE.rpc_error(
                "Invalid Block number or ID, must be greater than 0 and less than 65 characters",
            ));
        }
        let not_found =
            || UNKNOWN_BLOCK.rpc_error(format!("Could not find block: {block_num_or_id}"));
        let controller = self.controller.clone();
        let controller = controller.read().await;

        if let Ok(n) = block_num_or_id.parse::<u64>() {
            // nodeos narrows a number past u32 into a block number; no block of
            // this chain has one, so it is simply not found.
            let Ok(n) = u32::try_from(n) else {
                return Err(not_found());
            };
            return controller.get_block_by_height(n)?.ok_or_else(not_found);
        }
        // fc's to_uint64 wraps a negative number (eosjs can send -1) to a huge
        // block number, so nodeos reports it not found rather than malformed.
        if block_num_or_id
            .strip_prefix('-')
            .is_some_and(|n| n.parse::<u64>().is_ok())
        {
            return Err(not_found());
        }
        if !block_num_or_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BLOCK_ID_TYPE.rpc_error(format!("Invalid block ID: {block_num_or_id}")));
        }
        // fc zero-pads hex shorter than an id and looks that up; a padded value
        // is not the id of a real block, so a short one is not found.
        match Id::from_str(block_num_or_id.as_str()) {
            Ok(id) => controller.get_block(id)?.ok_or_else(not_found),
            Err(_) => Err(not_found()),
        }
    }

    async fn issue_tx(
        &self,
        signatures: Vec<Signature>,
        compression: TransactionCompression,
        packed_context_free_data: Bytes,
        packed_trx: Bytes,
    ) -> Result<IssueTxResponse, ErrorObjectOwned> {
        let packed_trx = PackedTransaction::new(
            signatures,
            compression,
            packed_context_free_data,
            packed_trx,
        )
        .map_err(admission_error)?;
        self.issue_packed(packed_trx).await
    }

    async fn get_required_keys(
        &self,
        trx: Transaction,
        candidate_keys: BTreeSet<AuthorityPublicKey>,
    ) -> Result<BTreeSet<AuthorityPublicKey>, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let mut db = controller.database();

        let required_keys = AuthorizationManager::get_required_keys(
            &mut db,
            &trx,
            &candidate_keys,
            seconds(trx.header.delay_sec.into()),
        )
        .map_err(admission_error)?;

        Ok(required_keys)
    }

    async fn get_table_by_scope(
        &self,
        code: Name,
        table: Name,
        lower_bound: Option<StringFlex>,
        upper_bound: Option<StringFlex>,
        limit: Option<I32Flex>,
        reverse: Option<bool>,
    ) -> Result<Value, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let db = controller.database();
        let response = db.get_table_by_scope(
            code.as_u64(),
            table.as_u64(),
            &lower_bound.unwrap_or_default().0,
            &upper_bound.unwrap_or_default().0,
            limit.unwrap_or(I32Flex(10)).0 as u32,
            reverse.unwrap_or(false),
        )?;

        let response: Value = serde_json::from_str(&response).map_err(|e| {
            ErrorObjectOwned::owned(500, "serialization_error", Some(format!("{}", e)))
        })?;

        Ok(response)
    }

    async fn get_table_rows(
        &self,
        json: Option<bool>,
        code: Name,
        scope: String,
        table: Name,
        table_key: Option<String>,
        lower_bound: Option<StringFlex>,
        upper_bound: Option<StringFlex>,
        limit: Option<I32Flex>,
        key_type: String,
        index_position: Option<StringFlex>,
        encode_type: Option<String>, //dec, hex , default=dec
        reverse: Option<bool>,
        show_payer: Option<bool>,
    ) -> Result<Value, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let db = controller.database();
        require_account(&db, code)?;
        let response = db
            .get_table_rows(
                json.unwrap_or(false),
                code.as_u64(),
                &scope,
                table.as_u64(),
                &table_key.unwrap_or_default(),
                &lower_bound.unwrap_or_default().0,
                &upper_bound.unwrap_or_default().0,
                limit.unwrap_or(I32Flex(10)).0 as u32,
                &key_type,
                &index_position.map_or_else(|| "1".to_string(), |position| position.0),
                &encode_type.unwrap_or_else(|| "dec".to_string()),
                reverse.unwrap_or(false),
                show_payer.unwrap_or(false),
            )
            .map_err(table_query_error)?;

        let rows: Value = serde_json::from_str(&response).map_err(|e| {
            ErrorObjectOwned::owned(500, "serialization_error", Some(format!("{}", e)))
        })?;

        Ok(rows)
    }
}

impl RpcService {
    /// Validate and admit an already-packed transaction; only gossip one we had
    /// not seen before.
    async fn issue_packed(
        &self,
        packed_trx: PackedTransaction,
    ) -> Result<IssueTxResponse, ErrorObjectOwned> {
        let newly_added = self
            .admit_transaction(packed_trx.clone())
            .await
            .map_err(admission_error)?;
        if !newly_added {
            // The transaction is already in this node's pool (or in flight in a
            // detached batch). nodeos answers a duplicate whose first copy is
            // still pooled with 409 tx_duplicate, not 200 (Paul, 2026-12-16).
            return Err(
                TX_DUPLICATE.rpc_error(format!("duplicate transaction {}", packed_trx.id()))
            );
        }
        // The transaction is in this node's pool, so the push has succeeded
        // whatever happens to the relay. Answering 500 here told the sender
        // their transaction had failed when it was admitted and would be
        // built (Paul, 2026-12-16). A failed relay only costs propagation:
        // re-pushing to this node returns 409 tx_duplicate, so a sender can
        // push to another node, and if this node is a producer it still builds
        // the transaction from its own pool.
        match Gossipable::new(GossipType::Transaction, packed_trx.clone()) {
            Ok(gossipable_msg) => {
                if let Err(error) =
                    NetworkManager::gossip(&self.network_manager, gossipable_msg).await
                {
                    spdlog::warn!(
                        "transaction {} was admitted but could not be relayed: {error}",
                        packed_trx.id()
                    );
                }
            }
            Err(error) => spdlog::warn!(
                "transaction {} was admitted but could not be encoded for relay: {error}",
                packed_trx.id()
            ),
        }

        Ok(IssueTxResponse {
            tx_id: packed_trx.id().clone(),
            status: TransactionStatus::Admitted,
        })
    }
}

// Public wrapper methods for nodeos compatibility layer
impl RpcService {
    /// Pack the pieces of a pushed transaction without admitting it. The
    /// transaction routes that can answer with a failure trace need the id of a
    /// transaction admission is about to reject.
    pub fn pack_tx_compat(
        signatures: Vec<Signature>,
        compression: TransactionCompression,
        packed_context_free_data: Bytes,
        packed_trx: Bytes,
    ) -> Result<PackedTransaction, ErrorObjectOwned> {
        PackedTransaction::new(
            signatures,
            compression,
            packed_context_free_data,
            packed_trx,
        )
        .map_err(admission_error)
    }

    pub async fn issue_packed_tx_compat(
        &self,
        packed_trx: PackedTransaction,
    ) -> Result<crate::api::IssueTxResponse, ErrorObjectOwned> {
        self.issue_packed(packed_trx).await
    }

    /// The active schedule and optional pending schedule, each as
    /// `(version, [(producer, block signing key)])`.
    pub async fn get_producer_schedule_compat(
        &self,
    ) -> (
        (u32, Vec<(Name, String)>),
        Option<(u32, Vec<(Name, String)>)>,
    ) {
        let controller = self.controller.read().await;
        let encode = |schedule: &pulsevm_core::producer_schedule::ProducerSchedule| {
            (
                schedule.version,
                schedule
                    .producers
                    .iter()
                    .map(|p| (p.producer_name, p.block_signing_key.to_string()))
                    .collect(),
            )
        };
        (
            encode(controller.active_producer_schedule()),
            controller.pending_producer_schedule().map(encode),
        )
    }

    /// Protocol upgrades this chain has activated, oldest first, as
    /// `(digest, activation block)`.
    pub async fn get_activated_protocol_features_compat(
        &self,
    ) -> Result<Vec<([u8; 32], u32)>, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        Ok(controller.database().activated_protocol_features()?)
    }

    /// The system contract's `producers` rows, ABI-decoded and ordered by the
    /// votes index, which is what `get_producers` lists.
    pub async fn get_producers_table_compat(&self) -> Result<Value, ErrorObjectOwned> {
        let system = {
            let controller = self.controller.read().await;
            controller.database().system_accounts().system
        };
        self.get_table_rows_compat(
            Some(true),
            system,
            system.to_string(),
            Name::from_str("producers").expect("static name"),
            None,
            None,
            None,
            Some(I32Flex(1000)),
            "float64".to_string(),
            Some(StringFlex("2".to_string())),
            None,
            Some(false),
            Some(false),
        )
        .await
    }

    /// `get_consensus_parameters`: the live `chain_config` plus the WASM limits,
    /// which are a build constant rather than chain state.
    pub async fn get_consensus_parameters_compat(&self) -> Result<Value, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let config = controller.database().chain_config()?;
        let [
            max_mutable_global_bytes,
            max_table_elements,
            max_section_elements,
            max_linear_memory_init,
            max_func_local_bytes,
            max_nested_structures,
            max_symbol_bytes,
            max_module_bytes,
            max_code_bytes,
            max_pages,
            max_call_depth,
        ] = pulsevm_chaindb::WASM_CONFIG;
        Ok(serde_json::json!({
            "chain_config": {
                "max_block_net_usage": config.max_block_net_usage,
                "target_block_net_usage_pct": config.target_block_net_usage_pct,
                "max_transaction_net_usage": config.max_transaction_net_usage,
                "base_per_transaction_net_usage": config.base_per_transaction_net_usage,
                "net_usage_leeway": config.net_usage_leeway,
                "context_free_discount_net_usage_num": config.context_free_discount_net_usage_num,
                "context_free_discount_net_usage_den": config.context_free_discount_net_usage_den,
                "max_block_cpu_usage": config.max_block_cpu_usage,
                "target_block_cpu_usage_pct": config.target_block_cpu_usage_pct,
                "max_transaction_cpu_usage": config.max_transaction_cpu_usage,
                "min_transaction_cpu_usage": config.min_transaction_cpu_usage,
                "max_transaction_lifetime": config.max_transaction_lifetime,
                "deferred_trx_expiration_window": config.deferred_trx_expiration_window,
                "max_transaction_delay": config.max_transaction_delay,
                "max_inline_action_size": config.max_inline_action_size,
                "max_inline_action_depth": config.max_inline_action_depth,
                "max_authority_depth": config.max_authority_depth,
            },
            "wasm_config": {
                "max_mutable_global_bytes": max_mutable_global_bytes,
                "max_table_elements": max_table_elements,
                "max_section_elements": max_section_elements,
                "max_linear_memory_init": max_linear_memory_init,
                "max_func_local_bytes": max_func_local_bytes,
                "max_nested_structures": max_nested_structures,
                "max_symbol_bytes": max_symbol_bytes,
                "max_module_bytes": max_module_bytes,
                "max_code_bytes": max_code_bytes,
                "max_pages": max_pages,
                "max_call_depth": max_call_depth,
            },
        }))
    }

    /// An account's `(code_hash, wasm, abi)` bytes; empty wasm/abi for an
    /// account that has no contract.
    pub async fn get_code_and_abi_compat(
        &self,
        account: Name,
        what: &str,
    ) -> Result<(Id, Vec<u8>, Vec<u8>), ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let db = controller.database();
        if !db.is_account(account.as_u64())? {
            return Err(ACCOUNT_QUERY.rpc_error(format!(
                "unable to retrieve account {what} (unknown key (eosio::chain::name): {account})"
            )));
        }
        let (code_hash, vm_type, vm_version) = db.account_code_hash_vm(account.as_u64())?;
        let wasm = if code_hash == [0u8; 32] {
            Vec::new()
        } else {
            db.get_code_bytes_by_hash(&code_hash, vm_type, vm_version)?
        };
        let abi = db
            .arena_account_abi_bytes(account.as_u64())
            .unwrap_or_default();
        Ok((Id::new(code_hash), wasm, abi))
    }

    pub async fn get_info_compat(&self) -> Result<crate::api::GetInfoResponse, ErrorObjectOwned> {
        <Self as RpcServer>::get_info(self).await
    }

    pub async fn get_account_compat(
        &self,
        account_name: Name,
        expected_core_symbol: Option<String>,
    ) -> Result<Value, ErrorObjectOwned> {
        <Self as RpcServer>::get_account(self, account_name, expected_core_symbol).await
    }

    pub async fn get_block_compat(
        &self,
        block_num_or_id: String,
    ) -> Result<SignedBlock, ErrorObjectOwned> {
        <Self as RpcServer>::get_block(self, block_num_or_id).await
    }

    /// `get_abi`: `None` for an account that exists but has no ABI, which
    /// nodeos answers with a 200 that simply omits the `abi` field.
    pub async fn get_abi_compat(
        &self,
        account_name: Name,
    ) -> Result<Option<AbiDefinition>, ErrorObjectOwned> {
        self.get_abi_if_set(account_name).await
    }

    async fn get_abi_if_set(
        &self,
        account_name: Name,
    ) -> Result<Option<AbiDefinition>, ErrorObjectOwned> {
        let controller = self.controller.read().await;
        let db = controller.database();
        require_account(&db, account_name)?;
        let abi_bytes = db
            .arena_account_abi_bytes(account_name.as_u64())
            .unwrap_or_default();
        if abi_bytes.is_empty() {
            return Ok(None);
        }
        AbiDefinition::read(abi_bytes.as_slice(), &mut 0)
            .map(Some)
            .map_err(|e| {
                ErrorObjectOwned::owned(
                    400,
                    "abi_error",
                    Some(format!("failed to read ABI: {}", e)),
                )
            })
    }

    pub async fn get_raw_abi_compat(
        &self,
        account_name: Name,
    ) -> Result<crate::api::GetRawABIResponse, ErrorObjectOwned> {
        <Self as RpcServer>::get_raw_abi(self, account_name).await
    }

    pub async fn get_table_rows_compat(
        &self,
        json: Option<bool>,
        code: Name,
        scope: String,
        table: Name,
        table_key: Option<String>,
        lower_bound: Option<StringFlex>,
        upper_bound: Option<StringFlex>,
        limit: Option<I32Flex>,
        key_type: String,
        index_position: Option<StringFlex>,
        encode_type: Option<String>,
        reverse: Option<bool>,
        show_payer: Option<bool>,
    ) -> Result<Value, ErrorObjectOwned> {
        <Self as RpcServer>::get_table_rows(
            self,
            json,
            code,
            scope,
            table,
            table_key,
            lower_bound,
            upper_bound,
            limit,
            key_type,
            index_position,
            encode_type,
            reverse,
            show_payer,
        )
        .await
    }

    pub async fn get_table_by_scope_compat(
        &self,
        code: Name,
        table: Name,
        lower_bound: Option<StringFlex>,
        upper_bound: Option<StringFlex>,
        limit: Option<I32Flex>,
        reverse: Option<bool>,
    ) -> Result<Value, ErrorObjectOwned> {
        <Self as RpcServer>::get_table_by_scope(
            self,
            code,
            table,
            lower_bound,
            upper_bound,
            limit,
            reverse,
        )
        .await
    }

    pub async fn get_currency_balance_compat(
        &self,
        code: Name,
        account: Name,
        symbol: Option<String>,
    ) -> Result<Value, ErrorObjectOwned> {
        <Self as RpcServer>::get_currency_balance(self, code, account, symbol).await
    }

    pub async fn get_currency_stats_compat(
        &self,
        code: Name,
        symbol: String,
    ) -> Result<Value, ErrorObjectOwned> {
        <Self as RpcServer>::get_currency_stats(self, code, symbol).await
    }

    pub async fn get_code_hash_compat(
        &self,
        account_name: Name,
    ) -> Result<crate::api::GetCodeHashResponse, ErrorObjectOwned> {
        <Self as RpcServer>::get_code_hash(self, account_name).await
    }

    pub async fn get_required_keys_compat(
        &self,
        trx: Transaction,
        candidate_keys: BTreeSet<AuthorityPublicKey>,
    ) -> Result<BTreeSet<AuthorityPublicKey>, ErrorObjectOwned> {
        <Self as RpcServer>::get_required_keys(self, trx, candidate_keys).await
    }

    pub async fn issue_tx_compat(
        &self,
        signatures: Vec<Signature>,
        compression: TransactionCompression,
        packed_context_free_data: Bytes,
        packed_trx: Bytes,
    ) -> Result<crate::api::IssueTxResponse, ErrorObjectOwned> {
        <Self as RpcServer>::issue_tx(
            self,
            signatures,
            compression,
            packed_context_free_data,
            packed_trx,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pulsevm_core::{
        ACTIVE_NAME,
        OWNER_NAME,
        PULSE_NAME,
        authority::{
            Authority,
            KeyWeight,
            PermissionLevel,
        },
        crypto::PrivateKey,
        pulse_contract::NewAccount,
        time::{
            TimePointSec,
            milliseconds,
        },
        transaction::{
            Action,
            SignedTransaction,
            TransactionHeader,
        },
    };
    use pulsevm_serialization::Write;
    use serde_json::json;
    use std::time::Duration;
    use tokio::time::{
        sleep,
        timeout,
    };

    const GENESIS_KEY: &str = "PVT_K1_5G7JEG7CWZkGfnaQePCcJSNgocGFoeCxG1pU7r1B6rY2gueez";
    const CHAIN_ID: &str = "c8c4a47932fc0a938972f48f32489e7e91f024697e498ceb3d3c3afcf28f68b6";
    const EMPTY_PROTOCOL_SCHEDULE_HASH: &str =
        "bd592e76c0fd69a5a57fe16bb4db1a26d80d7b66c16b760e44207008c07d5d7c";

    fn genesis_bytes(key: &PrivateKey) -> Vec<u8> {
        // Mirrors the controller test genesis: point-denominated CPU budgets and a
        // wide transaction lifetime so the builders' "never expires" expiration is
        // accepted.
        json!({
            "initial_timestamp": "2023-01-01T00:00:00",
            "initial_key": key.get_public_key().to_string(),
            "initial_configuration": {
                "max_block_net_usage": 1048576,
                "target_block_net_usage_pct": 1000,
                "max_transaction_net_usage": 524288,
                "base_per_transaction_net_usage": 12,
                "net_usage_leeway": 500,
                "context_free_discount_net_usage_num": 20,
                "context_free_discount_net_usage_den": 100,
                "max_block_cpu_usage": 3000000000u64,
                "target_block_cpu_usage_pct": 2500,
                "max_transaction_cpu_usage": 1000000000,
                "min_transaction_cpu_usage": 100000,
                "max_transaction_lifetime": 4294967295u32,
                "max_inline_action_size": 4096,
                "max_inline_action_depth": 6,
                "max_authority_depth": 6,
                "max_action_return_value_size": 256
            }
        })
        .to_string()
        .into_bytes()
    }

    // A newaccount transaction whose new account is controlled by `auth_key`,
    // signed by `signer`. Passing a `signer` other than the genesis key models
    // untrusted gossip: the signature can't satisfy pulse@active, so validation
    // must reject it.
    fn newaccount_tx(
        auth_key: &PrivateKey,
        signer: &PrivateKey,
        account: &str,
        chain_id: &Id,
    ) -> PackedTransaction {
        newaccount_tx_from_creator(
            auth_key,
            signer,
            Name::from_str("pulse").unwrap(),
            account,
            chain_id,
        )
    }

    fn newaccount_tx_with_auth_key(
        creator_signer: &PrivateKey,
        auth_key: &PrivateKey,
        account: &str,
        chain_id: &Id,
    ) -> PackedTransaction {
        newaccount_tx_from_creator(auth_key, creator_signer, PULSE_NAME, account, chain_id)
    }

    fn newaccount_tx_from_creator(
        auth_key: &PrivateKey,
        signer: &PrivateKey,
        creator: Name,
        account: &str,
        chain_id: &Id,
    ) -> PackedTransaction {
        let authority = Authority::new(
            1,
            vec![KeyWeight::new(auth_key.get_public_key().into_k1(), 1)],
            vec![],
            vec![],
        );
        let action = Action::new(
            Name::from_str("pulse").unwrap(),
            Name::from_str("newaccount").unwrap(),
            NewAccount {
                creator,
                name: Name::from_str(account).unwrap(),
                owner: authority.clone(),
                active: authority,
            }
            .pack()
            .unwrap(),
            vec![PermissionLevel::new(
                creator.as_u64(),
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![action],
        )
        .sign(signer, chain_id)
        .unwrap();
        PackedTransaction::from_signed_transaction(trx).unwrap()
    }

    // A signed transaction with one action on `contract`, authorized by
    // pulse@active. The contract account need not exist: admission checks that.
    fn action_tx(
        contract: &str,
        expiration: TimePointSec,
        signer: &PrivateKey,
        chain_id: &Id,
    ) -> PackedTransaction {
        let action = Action::new(
            Name::from_str(contract).unwrap(),
            Name::from_str("noop").unwrap(),
            vec![],
            vec![PermissionLevel::new(
                Name::from_str("pulse").unwrap().as_u64(),
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let trx = Transaction::new(
            TransactionHeader::new(expiration, 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![action],
        )
        .sign(signer, chain_id)
        .unwrap();
        PackedTransaction::from_signed_transaction(trx).unwrap()
    }

    fn push_body(packed: &PackedTransaction) -> String {
        let json = serde_json::to_value(packed).unwrap();
        serde_json::json!({
            "signatures": json["signatures"],
            "packed_context_free_data": json["packed_context_free_data"],
            "packed_trx": json["packed_trx"]
        })
        .to_string()
    }

    fn service_with_genesis() -> (
        RpcService,
        Arc<RwLock<Mempool>>,
        PrivateKey,
        Id,
        tempfile::TempDir,
    ) {
        service_with_genesis_and_upgrades(&[])
    }

    fn service_with_genesis_and_upgrades(
        upgrade_bytes: &[u8],
    ) -> (
        RpcService,
        Arc<RwLock<Mempool>>,
        PrivateKey,
        Id,
        tempfile::TempDir,
    ) {
        let genesis_key = PrivateKey::from_str(GENESIS_KEY).unwrap();
        let chain_id = Id::from_str(CHAIN_ID).unwrap();
        let temp = tempfile::tempdir().unwrap();

        let mut controller = Controller::new();
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": genesis_key.to_string(),
        })
        .to_string()
        .into_bytes();
        controller
            .initialize_with_protocol_upgrades(
                &chain_id,
                &config_bytes,
                &genesis_bytes(&genesis_key),
                upgrade_bytes,
                temp.path().to_str().unwrap(),
            )
            .unwrap();

        let mempool = Arc::new(RwLock::new(Mempool::new()));
        let admission_state = controller.mempool_admission_state();
        let service = RpcService::new(
            mempool.clone(),
            Arc::new(RwLock::new(controller)),
            Arc::new(RwLock::new(NetworkManager::new())),
        );
        service.set_admission_state(admission_state);
        (service, mempool, genesis_key, chain_id, temp)
    }

    #[tokio::test]
    async fn get_info_reports_and_serializes_accepted_protocol_state() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();

        let response = service.get_info().await.unwrap();
        assert_eq!(response.protocol_version, 1);
        assert_eq!(response.supported_protocol_version, PROTOCOL_VERSION);
        assert_eq!(
            response.protocol_upgrade_schedule_hash,
            EMPTY_PROTOCOL_SCHEDULE_HASH
        );
        assert!(response.next_protocol_upgrade.is_none());
        assert_eq!(response.head_block_num, 1);
        assert_eq!(response.chain_id, response.platform_chain_id);
        assert_eq!(response.state_summary_interval, 4096);
        assert!(response.state_sync_enabled);
        assert!(response.block_production_enabled);
        assert_ne!(response.server_version_string, "v5.0.3");
        assert!(
            response
                .server_version_string
                .contains(env!("PULSEVM_BUILD_ID"))
        );
        assert_eq!(
            response.server_full_version_string,
            format!("v5.0.3-{}", env!("PULSEVM_BUILD_FULL_ID"))
        );
        assert_eq!(response.server_version, env!("PULSEVM_BUILD_ID"));

        let json = serde_json::to_value(&response).unwrap();
        assert_eq!(json["protocol_version"], json!(1));
        assert_eq!(json["supported_protocol_version"], json!(PROTOCOL_VERSION));
        assert_eq!(
            json["platform_chain_id"],
            json!(response.chain_id.to_string())
        );
        assert_eq!(
            json["protocol_upgrade_schedule_hash"],
            json!(EMPTY_PROTOCOL_SCHEDULE_HASH)
        );
        assert_eq!(json["next_protocol_upgrade"], serde_json::Value::Null);
        assert_eq!(json["state_summary_interval"], json!(4096));
        assert_eq!(json["state_sync_enabled"], json!(true));
        assert_eq!(json["block_production_enabled"], json!(true));
    }

    #[tokio::test]
    async fn migration_chain_id_override_is_reported_for_signing_and_ship() {
        let genesis_key = PrivateKey::from_str(GENESIS_KEY).unwrap();
        let platform_chain_id =
            Id::from_str("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
                .unwrap();
        let mut genesis: serde_json::Value =
            serde_json::from_slice(&genesis_bytes(&genesis_key)).unwrap();
        genesis["chain_id"] =
            serde_json::json!("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
        let genesis_bytes = serde_json::to_vec(&genesis).unwrap();
        let signing_chain_id =
            Id::from_str("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")
                .unwrap();
        let config_bytes = json!({
            "system_account": "pulse",
            "native_system_contract": true,
            "producer_name": "pulse",
            "producer_key": genesis_key.to_string(),
        })
        .to_string()
        .into_bytes();
        let temp = tempfile::tempdir().unwrap();
        let mut controller = Controller::new();
        controller
            .initialize(
                &platform_chain_id,
                &config_bytes,
                &genesis_bytes,
                temp.path().to_str().unwrap(),
            )
            .unwrap();
        assert_eq!(controller.chain_id(), &signing_chain_id);
        assert_eq!(controller.platform_chain_id(), &platform_chain_id);

        let service = RpcService::new(
            Arc::new(RwLock::new(Mempool::new())),
            Arc::new(RwLock::new(controller)),
            Arc::new(RwLock::new(NetworkManager::new())),
        );
        let response = service.get_info().await.unwrap();
        assert_eq!(response.chain_id, signing_chain_id);
        assert_eq!(response.platform_chain_id, platform_chain_id);

        // Admission must recover transaction signatures with the published
        // Antelope signing id, not the distinct MetalGo subnet id.
        assert!(
            service
                .admit_transaction(newaccount_tx(
                    &genesis_key,
                    &genesis_key,
                    "alice",
                    &signing_chain_id,
                ))
                .await
                .unwrap()
        );
        assert!(
            service
                .admit_transaction(newaccount_tx(
                    &genesis_key,
                    &genesis_key,
                    "bob",
                    &platform_chain_id,
                ))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn admission_rejects_transaction_targeting_unsupported_protocol_activation() {
        let unsupported_version = PROTOCOL_VERSION + 1;
        let upgrade_bytes = format!(
            r#"{{"protocol_upgrades":[{{"protocol_version":{},"activation_height":2}}]}}"#,
            unsupported_version
        );
        let (service, mempool, genesis_key, chain_id, _temp) =
            service_with_genesis_and_upgrades(upgrade_bytes.as_bytes());

        let transaction = newaccount_tx(&genesis_key, &genesis_key, "alice", &chain_id);
        let error = service
            .admit_transaction(transaction.clone())
            .await
            .expect_err("unsupported activation must reject admission");

        assert!(
            error.to_string().contains(&format!(
                "protocol version {unsupported_version} is unsupported by this binary"
            )),
            "unexpected error: {error}"
        );
        assert!(
            !mempool.read().await.contains(transaction.id()),
            "a transaction targeting an unsupported protocol block must not enter the mempool"
        );
    }

    async fn wait_for_batch_detach(mempool: &Arc<RwLock<Mempool>>) {
        timeout(Duration::from_secs(1), async {
            while mempool.read().await.has_transactions() {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("producer did not detach the mempool batch before waiting for the controller");
    }

    // A correctly signed transaction is validated and admitted once; a second
    // copy (re-gossip) is reported as already known so the caller doesn't relay
    // it again.
    #[tokio::test]
    async fn admit_transaction_validates_and_dedups() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();

        let good = newaccount_tx(&genesis_key, &genesis_key, "alice", &chain_id);
        assert!(
            service.admit_transaction(good.clone()).await.unwrap(),
            "a valid transaction should be newly admitted"
        );
        assert!(mempool.read().await.contains(good.id()));

        assert!(
            !service.admit_transaction(good.clone()).await.unwrap(),
            "a re-gossiped transaction should not be admitted (or relayed) twice"
        );
    }

    // A transaction whose signature can't satisfy the required authority is the
    // shape of untrusted gossip. It must be rejected and must never enter the
    // mempool.
    #[tokio::test]
    async fn admit_transaction_rejects_unauthorized() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();

        let forged = newaccount_tx(&genesis_key, &PrivateKey::random(), "mallory", &chain_id);
        assert!(
            service.admit_transaction(forged.clone()).await.is_err(),
            "a transaction with an unsatisfiable authority must be rejected"
        );
        assert!(
            !mempool.read().await.contains(forged.id()),
            "a rejected transaction must not reach the mempool"
        );
    }

    // Paul, 2026-12-14: execute the transaction speculatively at push, as
    // nodeos does. A transaction that fails against current state is refused
    // to the sender with the nodeos transaction exception and never admitted;
    // there is no transaction id to poll as `execution_failed` later.
    #[tokio::test]
    async fn admit_transaction_executes_speculatively_and_refuses_failures() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let invalid_at_execution = newaccount_tx(&genesis_key, &genesis_key, "pulse", &chain_id);

        let error = service
            .admit_transaction(invalid_at_execution.clone())
            .await
            .expect_err("a transaction that fails execution must be refused at push");
        assert!(
            error.to_string().contains("already taken"),
            "the push refusal carries the execution assertion: {error}"
        );
        assert!(
            !mempool.read().await.contains(invalid_at_execution.id()),
            "a refused transaction must never enter the mempool"
        );
        let status = service
            .get_transaction_status_compat(invalid_at_execution.id().clone())
            .await
            .unwrap();
        assert_eq!(status.status, TransactionStatus::Unknown);
        assert!(status.last_error.is_none());

        let (status_code, status_json) = nodeos_response(
            &service,
            "/v1/chain/get_transaction_status",
            &serde_json::json!({"tx_id": invalid_at_execution.id().to_string()}).to_string(),
        )
        .await;
        assert_eq!(status_code, 200);
        assert_eq!(status_json["status"], "unknown");

        let (push_code, push_json) = nodeos_response(
            &service,
            "/v1/chain/push_transaction",
            &push_body(&invalid_at_execution),
        )
        .await;
        assert_typed(
            push_code,
            &push_json,
            500,
            3_050_001,
            "account_name_exists_exception",
        );
        assert!(
            push_json["error"]["details"][0]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("already taken"),
            "{push_json}"
        );

        // The refused push must not leave the controller or producer loop
        // wedged. A subsequent executable transaction must build immediately.
        let executable = newaccount_tx(&genesis_key, &genesis_key, "alice", &chain_id);
        assert!(service.admit_transaction(executable.clone()).await.unwrap());
        let block = service
            .build_block()
            .await
            .expect("a later executable transaction must build immediately");
        assert_eq!(block.block_num(), 2);
        assert_eq!(block.transactions.len(), 1);
        assert_eq!(block.transactions[0].transaction_id(), executable.id());
    }

    // A transaction that passed push preflight can still fail later when
    // another admitted transaction changes the state it depends on. It stays
    // `admitted` with an advisory `last_error` (never `execution_failed`) and
    // stays pooled until its expiry.
    #[tokio::test]
    async fn a_build_failure_keeps_the_transaction_admitted_with_last_error() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let first =
            expiring_newaccount_tx(&genesis_key, "race", TimePointSec::maximum(), &chain_id);
        let second = expiring_newaccount_tx(
            &genesis_key,
            "race",
            TimePointSec::new(TimePointSec::maximum().sec_since_epoch() - 1),
            &chain_id,
        );
        assert_ne!(first.id(), second.id());
        assert!(service.admit_transaction(first.clone()).await.unwrap());
        assert!(service.admit_transaction(second.clone()).await.unwrap());

        let block = service.build_block().await.unwrap();
        assert_eq!(block.transactions.len(), 1);
        service.note_accepted_block(&block);

        assert!(
            mempool.read().await.contains(second.id()),
            "a transaction that failed at block build must stay pooled"
        );
        let status = service
            .get_transaction_status_compat(second.id().clone())
            .await
            .unwrap();
        assert_eq!(status.status, TransactionStatus::Admitted);
        assert!(
            status
                .last_error
                .as_deref()
                .is_some_and(|error| error.contains("already taken")),
            "the local failure is exposed as advisory last_error: {status:?}"
        );
        assert_eq!(serde_json::to_value(&status).unwrap()["status"], "admitted");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_admitted_transaction_hash_is_in_an_accepted_block_under_load() {
        use std::collections::BTreeSet;

        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();

        const BATCHES: usize = 5;
        const TRANSACTIONS_PER_BATCH: usize = 8;
        let mut all_admitted = BTreeSet::new();
        let mut all_included = BTreeSet::new();

        for batch in 0..BATCHES {
            let transactions: Vec<_> = (0..TRANSACTIONS_PER_BATCH)
                .map(|index| {
                    let batch_suffix = char::from(b'a' + batch as u8);
                    let tx_suffix = char::from(b'a' + index as u8);
                    let account = format!("load{batch_suffix}{tx_suffix}");
                    newaccount_tx(&genesis_key, &genesis_key, &account, &chain_id)
                })
                .collect();
            let admissions: Vec<_> = transactions
                .iter()
                .cloned()
                .map(|transaction| {
                    let service = service.clone();
                    tokio::spawn(async move { service.admit_transaction(transaction).await })
                })
                .collect();

            let mut expected_this_block = BTreeSet::<[u8; 32]>::new();
            for (transaction, admission) in transactions.iter().zip(admissions) {
                assert!(admission.await.unwrap().unwrap());
                expected_this_block.insert(transaction.id().0.0);
                all_admitted.insert(transaction.id().0.0);
            }

            let block = service
                .build_block()
                .await
                .expect("a valid batch must make progress past a rejected transaction");
            let included_this_block: BTreeSet<_> = block
                .transactions
                .iter()
                .map(|receipt| receipt.transaction_id().0.0)
                .collect();
            assert_eq!(included_this_block, expected_this_block);
            all_included.extend(included_this_block);

            let block_id = block.id().unwrap();
            let mut mempool = mempool.write().await;
            let mut controller = service.controller.write().await;
            controller.accept_block(&block_id, &mut mempool).unwrap();
            let accepted_block = controller.last_accepted_block().clone();
            assert_eq!(
                controller.last_accepted_block().block_num(),
                (batch + 2) as u32
            );
            drop(controller);
            drop(mempool);
            service.note_accepted_block(&accepted_block);
            let included_status = service
                .get_transaction_status_compat(transactions[0].id().clone())
                .await
                .unwrap();
            assert_eq!(included_status.status, TransactionStatus::Included);
            assert_eq!(included_status.block_num, Some((batch + 2) as u32));
        }

        assert_eq!(all_included, all_admitted);
    }

    #[tokio::test]
    async fn ordinary_creator_can_create_a_twelve_character_dotted_account() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let creator = Name::from_str("test").unwrap();
        let bootstrap = newaccount_tx(&genesis_key, &genesis_key, "test", &chain_id);
        assert!(service.admit_transaction(bootstrap.clone()).await.unwrap());
        let bootstrap_block = service.build_block().await.unwrap();
        assert_eq!(bootstrap_block.transactions.len(), 1);
        let bootstrap_id = bootstrap_block.id().unwrap();
        {
            let mut mempool = mempool.write().await;
            let mut controller = service.controller.write().await;
            controller
                .accept_block(&bootstrap_id, &mut mempool)
                .unwrap();
        }

        let transaction = newaccount_tx_from_creator(
            &genesis_key,
            &genesis_key,
            creator,
            "xmd.treasury",
            &chain_id,
        );
        assert!(
            service
                .admit_transaction(transaction.clone())
                .await
                .unwrap()
        );
        let block = service.build_block().await.unwrap();
        assert_eq!(block.transactions.len(), 1);
        assert_eq!(
            block.transactions[0].transaction_id(),
            transaction.id(),
            "the ordinary-creator transaction must execute into a block receipt"
        );
        assert!(
            service
                .controller
                .read()
                .await
                .database()
                .arena_account_exists(Name::from_str("xmd.treasury").unwrap().as_u64())
        );
    }

    // Push preflight executes the transaction, so admission waits for the
    // controller execution lock rather than observing a mid-build state. Once
    // build/verify releases it the admission proceeds with the same preflight.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admission_waits_for_the_controller_execution_lock_then_preflights() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let transaction = newaccount_tx(&genesis_key, &genesis_key, "alice", &chain_id);
        let controller_guard = service.controller.write().await;

        let admission_service = service.clone();
        let admission =
            tokio::spawn(async move { admission_service.admit_transaction(transaction).await });
        sleep(Duration::from_millis(50)).await;
        assert!(
            !admission.is_finished(),
            "speculative execution must wait for exclusive controller state"
        );
        drop(controller_guard);
        assert!(admission.await.unwrap().expect("admission failed"));
        assert!(mempool.read().await.has_transactions());
        let metrics = service.admission_metrics();
        assert_eq!(metrics.state_preflights, 1);
        assert_eq!(metrics.fallback_controller_preflights, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_ingress_waits_for_controller_execution_then_admits() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let controller_guard = service.controller.write().await;

        let mut admissions = Vec::new();
        for account in ["a1", "a2", "a3", "a4", "a5"] {
            let transaction = newaccount_tx(&genesis_key, &genesis_key, account, &chain_id);
            let admission_service = service.clone();
            admissions.push(tokio::spawn(async move {
                admission_service.admit_transaction(transaction).await
            }));
        }
        sleep(Duration::from_millis(50)).await;
        assert!(admissions.iter().all(|admission| !admission.is_finished()));
        drop(controller_guard);
        for admission in admissions {
            assert!(admission.await.unwrap().unwrap());
        }
        let metrics = service.admission_metrics();
        assert_eq!(metrics.state_preflights, 5);
        assert_eq!(metrics.fallback_controller_preflights, 0);
        assert_eq!(mempool.read().await.has_transactions(), true);
    }

    // This exercises the exact path called by Vm::build_block. The controller
    // writer is deliberately held before the producer starts: that makes the
    // test deterministic while proving the producer detaches the batch before
    // it waits for exclusive execution, and that ingress remains live during
    // the whole interval.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ingress_survives_actual_build_block_pipeline() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let selected = newaccount_tx(&genesis_key, &genesis_key, "alice", &chain_id);
        assert!(service.admit_transaction(selected.clone()).await.unwrap());

        let controller_guard = service.controller.write().await;
        let producer = service.clone();
        let build = tokio::spawn(async move { producer.build_block().await });
        wait_for_batch_detach(&mempool).await;

        let late_transactions: Vec<_> = ["b1", "b2", "b3", "b4", "b5"]
            .into_iter()
            .map(|account| newaccount_tx(&genesis_key, &genesis_key, account, &chain_id))
            .collect();
        let admissions: Vec<_> = late_transactions
            .iter()
            .cloned()
            .map(|transaction| {
                let service = service.clone();
                tokio::spawn(async move { service.admit_transaction(transaction).await })
            })
            .collect();
        sleep(Duration::from_millis(50)).await;
        assert!(admissions.iter().all(|admission| !admission.is_finished()));
        drop(controller_guard);
        let block = build.await.unwrap().unwrap();
        for admission in admissions {
            assert!(admission.await.unwrap().unwrap());
        }
        assert_eq!(
            block.transactions.len(),
            1,
            "only the detached transaction is built"
        );
        let mempool = mempool.read().await;
        assert!(
            !mempool.contains(selected.id()),
            "a transaction selected for the built block must not be restored"
        );
        assert!(
            late_transactions
                .iter()
                .all(|transaction| mempool.contains(transaction.id())),
            "transactions admitted during production must remain queued for the next block"
        );
        let metrics = service.admission_metrics();
        assert_eq!(metrics.state_preflights, 6);
        assert_eq!(metrics.fallback_controller_preflights, 0);
    }

    // Verify uses the same production batch handoff. Produce the block on an
    // independent node, then hold the verifier's controller lock long enough
    // to prove incoming RPCs do not wait on it and survive verification.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ingress_survives_actual_block_verify_pipeline() {
        let (producer, _producer_pool, producer_key, producer_chain_id, _producer_temp) =
            service_with_genesis();
        let included = newaccount_tx(&producer_key, &producer_key, "alice", &producer_chain_id);
        assert!(producer.admit_transaction(included).await.unwrap());
        let block = producer.build_block().await.unwrap();

        let (verifier, verifier_pool, verifier_key, verifier_chain_id, _verifier_temp) =
            service_with_genesis();
        let queued = newaccount_tx(&verifier_key, &verifier_key, "bob", &verifier_chain_id);
        assert!(verifier.admit_transaction(queued.clone()).await.unwrap());

        let controller_guard = verifier.controller.write().await;
        let verifying_service = verifier.clone();
        let verifying_block = block.clone();
        let verify =
            tokio::spawn(async move { verifying_service.verify_block(&verifying_block).await });
        wait_for_batch_detach(&verifier_pool).await;

        let late = newaccount_tx(&verifier_key, &verifier_key, "carol", &verifier_chain_id);
        let admission_service = verifier.clone();
        let late_clone = late.clone();
        let admission =
            tokio::spawn(async move { admission_service.admit_transaction(late_clone).await });
        sleep(Duration::from_millis(50)).await;
        assert!(!admission.is_finished());

        drop(controller_guard);
        verify.await.unwrap().unwrap();
        assert!(admission.await.unwrap().unwrap());
        assert!(verifier_pool.read().await.contains(late.id()));
        let metrics = verifier.admission_metrics();
        assert_eq!(metrics.state_preflights, 2);
        assert_eq!(metrics.fallback_controller_preflights, 0);
        let mempool = verifier_pool.read().await;
        assert!(mempool.contains(queued.id()));
        assert!(mempool.contains(late.id()));
    }

    // Admission is intentionally optimistic, so multiple concurrent copies can
    // preflight. The final pool insertion remains the single deduplication
    // point, even while a producer has reservations outstanding.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_duplicate_ingress_is_exactly_once_during_build_handoff() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let selected = newaccount_tx(&genesis_key, &genesis_key, "alice", &chain_id);
        assert!(service.admit_transaction(selected).await.unwrap());

        let controller_guard = service.controller.write().await;
        let producer = service.clone();
        let build = tokio::spawn(async move { producer.build_block().await });
        wait_for_batch_detach(&mempool).await;

        let duplicate = newaccount_tx(&genesis_key, &genesis_key, "bob", &chain_id);
        let admissions: Vec<_> = (0..32)
            .map(|_| {
                let service = service.clone();
                let duplicate = duplicate.clone();
                tokio::spawn(async move { service.admit_transaction(duplicate).await })
            })
            .collect();
        sleep(Duration::from_millis(50)).await;
        assert!(admissions.iter().all(|admission| !admission.is_finished()));
        drop(controller_guard);
        let mut newly_admitted = 0;
        for admission in admissions {
            newly_admitted += admission.await.unwrap().unwrap() as usize;
        }
        assert_eq!(
            newly_admitted, 1,
            "exactly one concurrent duplicate may enter the pool"
        );
        assert!(mempool.read().await.contains(duplicate.id()));
        build.await.unwrap().unwrap();
        assert!(mempool.read().await.contains(duplicate.id()));
    }

    async fn nodeos_response(
        service: &RpcService,
        url: &str,
        body: &str,
    ) -> (i32, serde_json::Value) {
        let response = crate::api::nodeos_compat::handle_nodeos_request(service, url, body)
            .await
            .unwrap()
            .into_inner();
        (
            response.code,
            serde_json::from_slice(&response.body).expect("nodeos response must be JSON"),
        )
    }

    #[tokio::test]
    async fn nodeos_compat_covers_successful_read_and_transaction_paths() {
        let (service, _mempool, genesis_key, chain_id, _temp) = service_with_genesis();

        let (code, info) = nodeos_response(&service, "/v1/chain/get_info", "{}").await;
        assert_eq!(code, 200);
        assert_eq!(info["head_block_num"], 1);

        let (code, account) = nodeos_response(
            &service,
            "/v1/chain/get_account",
            r#"{"account_name":"pulse","expected_core_symbol":"XPR"}"#,
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(account["account_name"], "pulse");

        let (code, block) = nodeos_response(
            &service,
            "/v1/chain/get_block?irrelevant=true",
            r#"{"block_num_or_id":"1"}"#,
        )
        .await;
        assert_eq!(code, 200);
        assert!(block.is_object());

        let (code, block_info) =
            nodeos_response(&service, "/v1/chain/get_block_info", r#"{"block_num":1}"#).await;
        assert_eq!(code, 200);
        assert_eq!(block_info["block_num"], 1);
        assert_eq!(block_info["ref_block_num"], 1);

        let (code, rows) = nodeos_response(
            &service,
            "/v1/chain/get_table_rows",
            r#"{
                "json":true,
                "code":"pulse",
                "scope":"pulse",
                "table":"accounts",
                "lower_bound":"",
                "upper_bound":"",
                "limit":0,
                "index_position":0,
                "reverse":false,
                "show_payer":false
            }"#,
        )
        .await;
        assert_eq!(code, 500);
        assert!(rows.is_object());

        let (code, scoped) = nodeos_response(
            &service,
            "/v1/chain/get_table_by_scope",
            r#"{
                "code":"pulse",
                "table":"accounts",
                "lower_bound":"",
                "upper_bound":"",
                "limit":0,
                "reverse":false
            }"#,
        )
        .await;
        assert_eq!(code, 200);
        assert!(scoped.is_object());

        let (code, required_keys) = nodeos_response(
            &service,
            "/v1/chain/get_required_keys",
            r#"{
                "transaction": {
                    "expiration":"2023-01-01T00:00:00",
                    "max_net_usage_words":0,
                    "max_cpu_usage_ms":0,
                    "actions":[]
                },
                "available_keys":[]
            }"#,
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(required_keys["required_keys"], serde_json::json!([]));

        let packed = newaccount_tx(&genesis_key, &genesis_key, "alice", &chain_id);
        let packed_json = serde_json::to_value(&packed).unwrap();
        let push_body = serde_json::json!({
            "signatures": packed_json["signatures"],
            "packed_context_free_data": packed_json["packed_context_free_data"],
            "packed_trx": packed_json["packed_trx"]
        })
        .to_string();
        let (code, pushed) =
            nodeos_response(&service, "/v1/chain/push_transaction", &push_body).await;
        assert_eq!(code, 200, "push response: {pushed}");
        assert!(pushed["transaction_id"].is_string());
        assert_eq!(pushed["status"], "admitted");

        let (code, duplicate) =
            nodeos_response(&service, "/v1/chain/send_transaction", &push_body).await;
        // nodeos answers a duplicate whose first copy is still pooled with 409
        // tx_duplicate (Paul, 2026-12-16).
        assert_typed(code, &duplicate, 409, 3_040_008, "tx_duplicate");

        let block = service.build_block().await.unwrap();
        service.note_accepted_block(&block);
        let (code, status) = nodeos_response(
            &service,
            "/v1/chain/get_transaction_status",
            &serde_json::json!({"tx_id": packed.id().to_string()}).to_string(),
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(status["status"], "included");
        assert_eq!(status["block_num"], 2);
    }

    #[tokio::test]
    async fn nodeos_compat_get_block_info_formats_timestamp_like_nodeos() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();

        let (code, block_info) =
            nodeos_response(&service, "/v1/chain/get_block_info", r#"{"block_num":1}"#).await;
        assert_eq!(code, 200);
        // nodeos serializes block_timestamp_type as ISO-8601 with millisecond
        // precision and no zone suffix.
        assert_eq!(block_info["timestamp"], "2023-01-01T00:00:00.000");

        let (_, info) = nodeos_response(&service, "/v1/chain/get_info", "{}").await;
        assert_eq!(block_info["timestamp"], info["head_block_time"]);

        let (_, block) = nodeos_response(
            &service,
            "/v1/chain/get_block",
            r#"{"block_num_or_id":"1"}"#,
        )
        .await;
        assert_eq!(block_info["timestamp"], block["timestamp"]);
    }

    #[tokio::test]
    async fn get_block_and_block_info_expose_tapos_signature_and_schedule_fields() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();

        let (code, block) = nodeos_response(
            &service,
            "/v1/chain/get_block",
            r#"{"block_num_or_id":"1"}"#,
        )
        .await;
        assert_eq!(code, 200);
        let (code, info) =
            nodeos_response(&service, "/v1/chain/get_block_info", r#"{"block_num":1}"#).await;
        assert_eq!(code, 200);

        // get_block: the four fields eosjs/WharfKit read.
        let id = block["id"].as_str().unwrap();
        let id_bytes = hex::decode(id).unwrap();
        let expected_prefix = u32::from_le_bytes(id_bytes[8..12].try_into().unwrap());
        assert_eq!(block["ref_block_prefix"], expected_prefix);
        assert_eq!(block["schedule_version"], 0);
        assert!(block["new_producers"].is_null());
        let signature = block["producer_signature"].as_str().unwrap();
        assert!(
            signature.parse::<pulsevm_core::crypto::Signature>().is_ok(),
            "get_block signature must be well formed: {signature}"
        );

        // get_block_info agrees with get_block and never emits an empty-body
        // signature, which WharfKit rejects with a checksum error.
        assert_eq!(info["producer_signature"], block["producer_signature"]);
        assert_ne!(info["producer_signature"], "SIG_K1_");
        assert_eq!(info["ref_block_prefix"], block["ref_block_prefix"]);
        assert_eq!(info["schedule_version"], block["schedule_version"]);
    }

    #[tokio::test]
    async fn nodeos_compat_accepts_nodeos_request_forms() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();

        // eosjs sends block_num_or_id as a JSON number.
        let (code, by_number) =
            nodeos_response(&service, "/v1/chain/get_block", r#"{"block_num_or_id":1}"#).await;
        assert_eq!(code, 200, "get_block by number: {by_number}");
        assert_eq!(by_number["block_num"], 1);

        let by_id_body = json!({ "block_num_or_id": by_number["id"] }).to_string();
        let (code, by_id) = nodeos_response(&service, "/v1/chain/get_block", &by_id_body).await;
        assert_eq!(code, 200, "get_block by id: {by_id}");
        assert_eq!(by_id["id"], by_number["id"]);

        let (code, block_info) =
            nodeos_response(&service, "/v1/chain/get_block_info", r#"{"block_num":"1"}"#).await;
        assert_eq!(code, 200, "get_block_info by numeric string: {block_info}");
        assert_eq!(block_info["block_num"], 1);

        // Named index positions and stringly-typed scalars reach the table
        // reader instead of failing request parsing.
        let (code, rows) = nodeos_response(
            &service,
            "/v1/chain/get_table_rows",
            r#"{
                "json":"true",
                "code":"pulse",
                "scope":"pulse",
                "table":"accounts",
                "lower_bound":0,
                "limit":"10",
                "key_type":"name",
                "index_position":"secondary",
                "reverse":"false",
                "show_payer":0
            }"#,
        )
        .await;
        assert_ne!(rows["error"]["name"], "invalid_http_request", "{rows}");
        assert_ne!(code, 400);
    }

    #[tokio::test]
    async fn get_block_includes_structured_transactions_and_actions() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let packed = newaccount_tx(&genesis_key, &genesis_key, "blockreader", &chain_id);
        service.admit_transaction(packed).await.unwrap();
        let block = {
            let mut controller = service.controller.write().await;
            let mut mempool = mempool.write().await;
            let block = controller.build_block(&mut mempool).await.unwrap();
            controller
                .accept_block(&block.id().unwrap(), &mut mempool)
                .unwrap();
            block
        };

        let returned = service
            .get_block(block.block_num().to_string())
            .await
            .unwrap();
        let json = serde_json::to_value(returned).unwrap();
        let transaction = &json["transactions"][0]["trx"]["transaction"];
        assert_eq!(transaction["actions"][0]["account"], "pulse");
        assert_eq!(transaction["actions"][0]["name"], "newaccount");
        assert!(transaction["actions"][0]["data"].is_string());
    }

    #[tokio::test]
    async fn nodeos_compat_covers_parse_and_backend_errors() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        for method in [
            "get_account",
            "get_block",
            "get_block_info",
            "get_abi",
            "get_raw_abi",
            "get_table_rows",
            "get_table_by_scope",
            "get_currency_balance",
            "get_currency_stats",
            "get_code_hash",
            "get_required_keys",
            "push_transaction",
        ] {
            let (code, body) = nodeos_response(&service, &format!("/v1/chain/{method}"), "{").await;
            assert_eq!(code, 400, "{method} should reject malformed JSON");
            // nodeos's shape, with a body code that agrees with the status.
            assert_eq!(body["code"], 400, "{method}");
            assert_eq!(body["error"]["name"], "invalid_http_request");
        }

        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/get_account",
            r#"{"account_name":"missing"}"#,
        )
        .await;
        assert_eq!(code, 400);
        assert_eq!(body["error"]["name"], "account_query_exception");

        // Unknown accounts and blocks are the caller's 400, not a node fault.
        for (method, request) in [
            ("get_abi", r#"{"account_name":"missing"}"#),
            ("get_raw_abi", r#"{"account_name":"missing"}"#),
            ("get_code_hash", r#"{"account_name":"missing"}"#),
            ("get_block_info", r#"{"block_num":999999}"#),
        ] {
            let (code, body) =
                nodeos_response(&service, &format!("/v1/chain/{method}"), request).await;
            assert_eq!(code, 400, "{method} should be a client error");
            assert!(body["error"]["what"].is_string());
        }

        for (method, request) in [
            ("get_block", r#"{"block_num_or_id":"not-a-block"}"#),
            ("push_transaction", r#"{"signatures":[],"packed_trx":""}"#),
        ] {
            let (code, body) =
                nodeos_response(&service, &format!("/v1/chain/{method}"), request).await;
            assert_eq!(code, 500, "{method} should expose backend failure");
            assert!(body["error"]["what"].is_string());
        }

        // `pulse` has no ABI, so it has no `stat` table to read.
        let (code, stats) = nodeos_response(
            &service,
            "/v1/chain/get_currency_stats",
            r#"{"code":"pulse","symbol":"XPR"}"#,
        )
        .await;
        assert_typed(
            code,
            &stats,
            500,
            3_060_003,
            "contract_table_query_exception",
        );

        let (code, body) = nodeos_response(&service, "/v1/chain/unknown", "{}").await;
        assert_eq!(code, 404);
        assert_eq!(body["error"]["name"], "exception");
        assert_eq!(body["error"]["details"][0]["message"], "Unknown Endpoint");

        let status = crate::api::nodeos_compat::handle_nodeos_request(&service, "/rpc", "{}")
            .await
            .expect_err("non-nodeos URL should be rejected");
        assert_eq!(status.code(), tonic::Code::NotFound);
    }

    fn expiring_newaccount_tx(
        signer: &PrivateKey,
        account: &str,
        expiration: TimePointSec,
        chain_id: &Id,
    ) -> PackedTransaction {
        let pulse = Name::from_str("pulse").unwrap();
        let authority = Authority::new(
            1,
            vec![KeyWeight::new(signer.get_public_key().into_k1(), 1)],
            vec![],
            vec![],
        );
        let action = Action::new(
            pulse,
            Name::from_str("newaccount").unwrap(),
            NewAccount {
                creator: pulse,
                name: Name::from_str(account).unwrap(),
                owner: authority.clone(),
                active: authority,
            }
            .pack()
            .unwrap(),
            vec![PermissionLevel::new(
                pulse.as_u64(),
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let trx = Transaction::new(
            TransactionHeader::new(expiration, 0, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![action],
        )
        .sign(signer, chain_id)
        .unwrap();
        PackedTransaction::from_signed_transaction(trx).unwrap()
    }

    fn at_sec(sec: u32) -> TimePoint {
        TimePointSec::new(sec).into()
    }

    // Paul saw a transaction read `expired` and then `included`: a block
    // stamped before the expiry was accepted after the pool had dropped the
    // transaction by wall clock. A client that re-signs on `expired` pays
    // twice. Reproduce it with a real block: built before the expiry,
    // accepted after the wall clock has passed it.
    #[tokio::test]
    async fn a_slow_block_inside_the_expiry_never_reads_expired_then_included() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let expiration = TimePointSec::new(TimePoint::now().sec_since_epoch() + 2);
        let tx = expiring_newaccount_tx(&genesis_key, "alice", expiration, &chain_id);
        assert!(service.admit_transaction(tx.clone()).await.unwrap());

        let block = {
            let mut controller = service.controller.write().await;
            let mut mempool = mempool.write().await;
            controller.build_block(&mut mempool).await.unwrap()
        };
        assert_eq!(block.transactions.len(), 1);
        assert!(block.timestamp().to_time_point() <= expiration.into());

        // Let the wall clock pass the expiry, and drop the transaction the way
        // the pool does once it has.
        while TimePoint::now() <= expiration.into() {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        mempool.write().await.prune_expired(&TimePoint::now());
        assert!(!mempool.read().await.contains(tx.id()));

        let pending = service.transaction_status(tx.id().clone()).await.unwrap();
        assert_eq!(
            pending.status,
            TransactionStatus::Admitted,
            "a block stamped no later than the expiry can still include it"
        );

        {
            let mut controller = service.controller.write().await;
            let mut mempool = mempool.write().await;
            controller
                .accept_block(&block.id().unwrap(), &mut mempool)
                .unwrap();
        }
        service.note_accepted_block(&block);
        let included = service.transaction_status(tx.id().clone()).await.unwrap();
        assert_eq!(included.status, TransactionStatus::Included);
        assert_eq!(included.block_num, Some(block.block_num()));
    }

    // The rule itself: a block stamped T may include a transaction expiring
    // at E only while E >= T, and an accepted block's children are stamped
    // later than it. So `expired` is decided exactly when the accepted head
    // reaches E without the transaction.
    #[test]
    fn expired_once_the_accepted_head_reaches_the_expiration_and_not_before() {
        let mut store = TransactionStatusStore::default();
        let id = Id::default();
        store.admit(id.clone(), at_sec(1_000));

        // Wall clock plays no part: with no accepted block past the
        // expiration, any later block could still hold it.
        assert!(store.expire_if_window_closed(&id).is_none());
        store.note_accepted_block(1, std::iter::empty(), at_sec(999) + milliseconds(500));
        assert!(store.expire_if_window_closed(&id).is_none());
        assert_eq!(store.entries[&id].status, TransactionStatus::Admitted);

        store.note_accepted_block(2, std::iter::empty(), at_sec(1_000));
        let expired = store.expire_if_window_closed(&id).unwrap();
        assert_eq!(expired.status, TransactionStatus::Expired);
        assert_eq!(store.entries[&id].status, TransactionStatus::Expired);
        assert_eq!(serde_json::to_value(&expired).unwrap()["status"], "expired");
    }

    // A block stamped exactly at the expiration is still allowed to carry the
    // transaction; recording that block must read included, not expired.
    #[test]
    fn a_block_stamped_at_the_expiration_records_inclusion_not_expiry() {
        let mut store = TransactionStatusStore::default();
        let id = Id::default();
        store.admit(id.clone(), at_sec(1_000));
        store.note_accepted_block(9, [id.clone()].into_iter(), at_sec(1_000));
        assert!(store.expire_if_window_closed(&id).is_none());
        assert_eq!(store.entries[&id].status, TransactionStatus::Included);
        assert_eq!(store.entries[&id].block_num, Some(9));
    }

    // Once the window closes the pool may or may not have pruned it yet; the
    // answer is `expired` either way, and it stays that way.
    #[tokio::test]
    async fn admitted_transaction_reads_expired_once_an_accepted_block_passes_it() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let expiration = TimePointSec::new(TimePoint::now().sec_since_epoch() + 30);
        let tx = expiring_newaccount_tx(&genesis_key, "alice", expiration, &chain_id);
        assert!(service.admit_transaction(tx.clone()).await.unwrap());
        assert!(mempool.read().await.contains(tx.id()));

        let past = SignedBlock::new(
            Id::default(),
            TimePoint::from(expiration).into(),
            Name::from_str("pulse").unwrap(),
            VecDeque::new(),
            Digest::default(),
            Digest::default(),
        );
        service.note_accepted_block(&past);
        let status = service.transaction_status(tx.id().clone()).await.unwrap();
        assert_eq!(status.status, TransactionStatus::Expired);

        mempool.write().await.prune_expired(&at_sec(u32::MAX));
        let again = service.transaction_status(tx.id().clone()).await.unwrap();
        assert_eq!(again.status, TransactionStatus::Expired);
    }

    // The pool lets a transaction go at its own TTL, which can be well before
    // the transaction's expiration. Another producer's pool may still hold
    // it, so this is not an answer the client can act on: it stays admitted.
    #[tokio::test]
    async fn dropped_from_this_pool_but_still_includable_reads_admitted() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let expiration = TimePointSec::new(TimePoint::now().sec_since_epoch() + 30);
        let tx = expiring_newaccount_tx(&genesis_key, "alice", expiration, &chain_id);
        assert!(service.admit_transaction(tx.clone()).await.unwrap());
        assert_eq!(mempool.write().await.prune_expired(&at_sec(u32::MAX)), 1);

        let status = service.transaction_status(tx.id().clone()).await.unwrap();
        assert_eq!(status.status, TransactionStatus::Admitted);
    }

    #[tokio::test]
    async fn never_seen_transaction_stays_unknown_even_far_in_the_future() {
        let (service, _mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let tx = newaccount_tx(&genesis_key, &genesis_key, "alice", &chain_id);
        service
            .transaction_statuses
            .write()
            .unwrap()
            .note_accepted_block(1, std::iter::empty(), at_sec(u32::MAX));
        let status = service.transaction_status(tx.id().clone()).await.unwrap();
        assert_eq!(status.status, TransactionStatus::Unknown);
    }

    #[tokio::test]
    async fn included_transaction_is_never_downgraded_to_expired_or_readmitted() {
        let (service, _mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let tx = newaccount_tx(&genesis_key, &genesis_key, "alice", &chain_id);
        assert!(service.admit_transaction(tx.clone()).await.unwrap());
        let block = service.build_block().await.unwrap();
        service.note_accepted_block(&block);
        let included = service.transaction_status(tx.id().clone()).await.unwrap();
        assert_eq!(included.status, TransactionStatus::Included);

        // Late duplicate: whether admission refuses it or accepts it, the
        // recorded status must stay included, now and past any expiry.
        let _ = service.admit_transaction(tx.clone()).await;
        for head in [at_sec(0), at_sec(u32::MAX)] {
            service
                .transaction_statuses
                .write()
                .unwrap()
                .note_accepted_block(block.block_num() + 1, std::iter::empty(), head);
            let status = service.transaction_status(tx.id().clone()).await.unwrap();
            assert_eq!(status.status, TransactionStatus::Included);
            assert_eq!(status.block_num, included.block_num);
        }
    }

    #[test]
    fn status_store_expiry_only_rewrites_admitted_entries() {
        let mut store = TransactionStatusStore::default();
        let id = Id::default();
        store.admit(id.clone(), at_sec(10));
        store.insert(GetTransactionStatusResponse {
            tx_id: id.clone(),
            status: TransactionStatus::Included,
            block_num: Some(7),
            last_error: None,
        });
        store.note_accepted_block(8, std::iter::empty(), at_sec(99));
        assert!(store.expire_if_window_closed(&id).is_none());
        store.admit(id.clone(), at_sec(10));
        assert_eq!(store.entries[&id].status, TransactionStatus::Included);
    }

    #[test]
    fn peer_failure_hints_only_annotate_admitted_entries_and_never_change_status() {
        let mut store = TransactionStatusStore::default();
        let admitted = tx_id(1);
        let included = tx_id(2);
        let unknown = tx_id(3);
        store.admit(admitted.clone(), at_sec(100));
        store.note_accepted_block(9, [included.clone()].into_iter(), at_sec(50));

        store.note_peer_execution_failures(
            [admitted.clone(), included.clone(), unknown].into_iter(),
        );
        assert_eq!(store.entries[&admitted].status, TransactionStatus::Admitted);
        assert_eq!(
            store.entries[&admitted].last_error.as_deref(),
            Some("a peer reported that transaction execution failed")
        );
        assert_eq!(store.entries[&included].status, TransactionStatus::Included);
        assert!(store.entries[&included].last_error.is_none());
        assert!(!store.entries.contains_key(&unknown));

        store.note_accepted_block(10, [admitted.clone()].into_iter(), at_sec(60));
        assert_eq!(store.entries[&admitted].status, TransactionStatus::Included);
        assert!(store.entries[&admitted].last_error.is_none());
    }

    fn tx_id(byte: u8) -> Id {
        Id::new([byte; 32])
    }

    // Known gap closed: a state sync skips blocks without recording their
    // inclusions. An admitted transaction included in one of them used to read
    // `expired` once the next accepted block passed its expiration, inviting
    // a second payment. After the sync it is forgotten instead, while what
    // accepted blocks decided stays.
    #[test]
    fn a_state_sync_forgets_admitted_entries_and_keeps_decided_ones() {
        let mut store = TransactionStatusStore::default();
        let (skipped, included, synced, later, annotated) =
            (tx_id(1), tx_id(2), tx_id(3), tx_id(4), tx_id(5));
        store.admit(skipped.clone(), at_sec(100));
        store.admit(included.clone(), at_sec(100));
        store.admit(annotated.clone(), at_sec(100));
        store.note_accepted_block(5, [included.clone()].into_iter(), at_sec(50));
        store.note_execution_failure(&annotated, "local failure".into());

        store.note_state_synced(900, [synced.clone()].into_iter(), at_sec(90));

        assert!(!store.entries.contains_key(&skipped));
        assert!(!store.order.contains(&skipped));
        assert!(!store.entries.contains_key(&annotated));
        assert!(store.admitted_expiry.is_empty());
        assert_eq!(store.entries[&included].block_num, Some(5));
        assert_eq!(store.entries[&synced].status, TransactionStatus::Included);
        assert_eq!(store.entries[&synced].block_num, Some(900));
        assert_eq!(store.accepted_head_time, Some(at_sec(90)));

        // A later block past the old expiration says nothing about it.
        store.note_accepted_block(901, std::iter::empty(), at_sec(200));
        assert!(store.expire_if_window_closed(&skipped).is_none());
        assert!(!store.entries.contains_key(&skipped));

        // Admissions after the sync work as before.
        store.admit(later.clone(), at_sec(300));
        store.note_accepted_block(902, std::iter::empty(), at_sec(300));
        assert_eq!(
            store.expire_if_window_closed(&later).unwrap().status,
            TransactionStatus::Expired
        );
    }

    #[tokio::test]
    async fn after_a_state_sync_a_skipped_admitted_transaction_reads_unknown_not_expired() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let expiration = TimePointSec::new(TimePoint::now().sec_since_epoch() + 30);
        let tx = expiring_newaccount_tx(&genesis_key, "alice", expiration, &chain_id);
        assert!(service.admit_transaction(tx.clone()).await.unwrap());
        mempool.write().await.prune_expired(&at_sec(u32::MAX));
        let block_at = |seconds: u32| {
            SignedBlock::new(
                Id::default(),
                at_sec(seconds).into(),
                Name::from_str("pulse").unwrap(),
                VecDeque::new(),
                Digest::default(),
                Digest::default(),
            )
        };

        service.note_state_synced(&block_at(expiration.sec_since_epoch() - 1));
        service.note_accepted_block(&block_at(expiration.sec_since_epoch() + 1));

        let status = service.transaction_status(tx.id().clone()).await.unwrap();
        assert_eq!(status.status, TransactionStatus::Unknown);
    }

    fn assert_typed(code: i32, body: &serde_json::Value, http: i32, fc_code: i64, name: &str) {
        assert_eq!(code, http, "{body}");
        assert_eq!(body["code"], http, "{body}");
        assert_eq!(body["error"]["code"], fc_code, "{body}");
        assert_eq!(body["error"]["name"], name, "{body}");
        assert!(body["error"]["what"].is_string(), "{body}");
        assert!(body["error"]["details"][0]["message"].is_string(), "{body}");
    }

    // Build the next block from the mempool and accept it into the chain, so
    // the block log, the dedupe table and the status cache all see it.
    async fn build_and_accept(service: &RpcService, mempool: &Arc<RwLock<Mempool>>) -> SignedBlock {
        let block = {
            let mut controller = service.controller.write().await;
            let mut mempool = mempool.write().await;
            let block = controller.build_block(&mut mempool).await.unwrap();
            controller
                .accept_block(&block.id().unwrap(), &mut mempool)
                .unwrap();
            block
        };
        service.note_accepted_block(&block);
        block
    }

    #[tokio::test]
    async fn get_required_keys_accepts_eosjs_expiration_and_prints_legacy_keys() {
        let (service, _mempool, genesis_key, _chain_id, _temp) = service_with_genesis();
        let modern = genesis_key.get_public_key().to_string();
        let request = |expiration: &str, keys: &[&str]| {
            json!({
                "transaction": {
                    "expiration": expiration,
                    "ref_block_num": 0,
                    "ref_block_prefix": 0,
                    "max_net_usage_words": 0,
                    "max_cpu_usage_ms": 0,
                    "delay_sec": 0,
                    "context_free_actions": [],
                    "actions": [{
                        "account": "pulse",
                        "name": "noop",
                        "authorization": [{"actor": "pulse", "permission": "active"}],
                        "data": ""
                    }],
                    "transaction_extensions": []
                },
                "available_keys": keys
            })
            .to_string()
        };

        // eosjs sends milliseconds; whole seconds must keep working too.
        for expiration in ["2026-11-28T08:00:00.000", "2026-11-28T08:00:00"] {
            let (code, body) = nodeos_response(
                &service,
                "/v1/chain/get_required_keys",
                &request(expiration, &[&modern]),
            )
            .await;
            assert_eq!(code, 200, "{expiration}: {body}");
            let key = body["required_keys"][0].as_str().unwrap();
            // nodeos prints K1 keys in the legacy spelling.
            assert!(key.starts_with("EOS"), "{key}");
            assert_eq!(
                AuthorityPublicKey::from_string(key).unwrap().to_string(),
                modern
            );
        }

        // No usable key: nodeos answers 401 unsatisfied_authorization.
        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/get_required_keys",
            &request("2026-11-28T08:00:00.000", &[]),
        )
        .await;
        assert_typed(code, &body, 401, 3_090_003, "unsatisfied_authorization");
        assert_eq!(body["message"], "UnAuthorized");
    }

    #[tokio::test]
    async fn get_account_over_http_prints_permission_keys_in_the_legacy_spelling() {
        let (service, _mempool, genesis_key, _chain_id, _temp) = service_with_genesis();
        let modern = genesis_key.get_public_key().to_string();

        let (code, account) = nodeos_response(
            &service,
            "/v1/chain/get_account",
            r#"{"account_name":"pulse"}"#,
        )
        .await;

        assert_eq!(code, 200);
        let keys: Vec<&str> = account["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|p| p["required_auth"]["keys"].as_array().unwrap())
            .map(|k| k["key"].as_str().unwrap())
            .collect();
        assert!(!keys.is_empty());
        for key in keys {
            assert!(key.starts_with("EOS"), "{key}");
            assert_eq!(
                AuthorityPublicKey::from_string(key).unwrap().to_string(),
                modern
            );
        }
        // The JSON-RPC route is untouched and still returns the modern form.
        let rpc = service
            .get_account(Name::from_str("pulse").unwrap(), None)
            .await
            .unwrap();
        assert!(rpc.to_string().contains("PUB_K1_"));
    }

    #[tokio::test]
    async fn push_transaction_failures_carry_nodeos_codes_and_statuses() {
        let (service, _mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let push = |body: String| {
            let service = service.clone();
            async move { nodeos_response(&service, "/v1/chain/push_transaction", &body).await }
        };

        // Expired, and its contract does not exist: expiration is reported
        // first, as nodeos does.
        let expired = action_tx(
            "nocontract",
            TimePointSec::new(1_577_836_800),
            &genesis_key,
            &chain_id,
        );
        let (code, body) = push(push_body(&expired)).await;
        assert_typed(code, &body, 500, 3_040_005, "expired_tx_exception");
        assert_eq!(body["error"]["what"], "Expired Transaction");

        // A live transaction on a missing contract is a generic transaction error.
        let missing = action_tx(
            "nocontract",
            TimePointSec::maximum(),
            &genesis_key,
            &chain_id,
        );
        let (code, body) = push(push_body(&missing)).await;
        assert_typed(code, &body, 500, 3_040_000, "transaction_exception");
        assert!(
            body["error"]["details"][0]["message"]
                .as_str()
                .unwrap()
                .contains("nocontract"),
            "{body}"
        );

        // Signed by a key that cannot satisfy pulse@active. nodeos answers a
        // push with HTTP 500 but keeps the unsatisfied_authorization code
        // (3090003); get_required_keys answers 401 for the same condition
        // (Paul, 2026-12-16).
        let wrong_key = action_tx(
            "pulse",
            TimePointSec::maximum(),
            &PrivateKey::random(),
            &chain_id,
        );
        let (code, body) = push(push_body(&wrong_key)).await;
        assert_typed(code, &body, 500, 3_090_003, "unsatisfied_authorization");

        // A malformed signature or packed body is a packed_transaction_type
        // exception, not a request-parse failure.
        let valid = action_tx("pulse", TimePointSec::maximum(), &genesis_key, &chain_id);
        let mut bad_signature: serde_json::Value =
            serde_json::from_str(&push_body(&valid)).unwrap();
        bad_signature["signatures"] = json!(["SIG_K1_notasignature"]);
        let (code, body) = push(bad_signature.to_string()).await;
        assert_typed(
            code,
            &body,
            500,
            3_010_010,
            "packed_transaction_type_exception",
        );

        let (code, body) = push(
            r#"{"signatures":[],"compression":0,"packed_context_free_data":"","packed_trx":"00"}"#
                .to_string(),
        )
        .await;
        assert_typed(
            code,
            &body,
            500,
            3_010_010,
            "packed_transaction_type_exception",
        );
    }

    #[tokio::test]
    async fn resubmitting_an_included_transaction_is_a_409_tx_duplicate_and_keeps_its_status() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let packed = newaccount_tx(&genesis_key, &genesis_key, "dupe", &chain_id);
        let body = push_body(&packed);
        // Admit directly: a test node has no peers for push's gossip step.
        service.admit_transaction(packed.clone()).await.unwrap();
        let block = build_and_accept(&service, &mempool).await;
        assert_eq!(block.transactions.len(), 1);

        let (code, dup) = nodeos_response(&service, "/v1/chain/push_transaction", &body).await;

        assert_typed(code, &dup, 409, 3_040_008, "tx_duplicate");
        let (_, status) = nodeos_response(
            &service,
            "/v1/chain/get_transaction_status",
            &json!({"tx_id": packed.id().to_string()}).to_string(),
        )
        .await;
        assert_eq!(status["status"], "included", "{status}");
        assert_eq!(status["block_num"], block.block_num());
    }

    #[tokio::test]
    async fn a_failed_duplicate_never_downgrades_an_included_status() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let packed = newaccount_tx(&genesis_key, &genesis_key, "kept", &chain_id);
        service.admit_transaction(packed.clone()).await.unwrap();
        let block = build_and_accept(&service, &mempool).await;
        let included = service
            .get_transaction_status_compat(packed.id().clone())
            .await
            .unwrap();
        assert_eq!(included.status, TransactionStatus::Included);

        // A local failure report and a late admission of a duplicate must
        // neither overwrite the inclusion nor attach a stale error to it.
        service.remember_transaction_failure(packed.id().clone(), "duplicate".into());
        service
            .transaction_statuses
            .write()
            .unwrap()
            .admit(packed.id().clone(), at_sec(u32::MAX));

        let status = service
            .get_transaction_status_compat(packed.id().clone())
            .await
            .unwrap();
        assert_eq!(status.status, TransactionStatus::Included);
        assert_eq!(status.block_num, Some(block.block_num()));
        assert!(status.last_error.is_none());
    }

    #[tokio::test]
    async fn unknown_accounts_answer_400_account_query_exception() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        for (method, request) in [
            ("get_account", r#"{"account_name":"conform.none"}"#),
            ("get_abi", r#"{"account_name":"conform.none"}"#),
            ("get_raw_abi", r#"{"account_name":"conform.none"}"#),
            ("get_code_hash", r#"{"account_name":"conform.none"}"#),
            (
                "get_currency_balance",
                r#"{"code":"eosio.token","account":"pulse","symbol":"XPR"}"#,
            ),
            (
                "get_currency_balance",
                r#"{"code":"eosio.token","account":"pulse"}"#,
            ),
            (
                "get_currency_stats",
                r#"{"code":"eosio.token","symbol":"XPR"}"#,
            ),
            (
                "get_table_rows",
                r#"{"code":"eosio.token","scope":"pulse","table":"accounts","json":true}"#,
            ),
        ] {
            let (code, body) =
                nodeos_response(&service, &format!("/v1/chain/{method}"), request).await;
            assert_typed(code, &body, 400, 3_060_002, "account_query_exception");
            assert_eq!(body["message"], "Account lookup", "{method}");
        }

        // The token query names the missing contract, as nodeos does.
        let (_, body) = nodeos_response(
            &service,
            "/v1/chain/get_currency_balance",
            r#"{"code":"eosio.token","account":"pulse","symbol":"XPR"}"#,
        )
        .await;
        assert_eq!(
            body["error"]["details"][0]["message"],
            "Fail to retrieve account for eosio.token"
        );
    }

    #[tokio::test]
    async fn an_account_without_a_contract_has_no_abi_and_the_empty_abi_hash() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let packed = newaccount_tx(&genesis_key, &genesis_key, "noabi", &chain_id);
        service.admit_transaction(packed).await.unwrap();
        build_and_accept(&service, &mempool).await;

        let (code, abi) =
            nodeos_response(&service, "/v1/chain/get_abi", r#"{"account_name":"noabi"}"#).await;
        assert_eq!(code, 200, "{abi}");
        assert_eq!(abi["account_name"], "noabi");
        assert!(abi.get("abi").is_none(), "{abi}");

        let (code, raw) = nodeos_response(
            &service,
            "/v1/chain/get_raw_abi",
            r#"{"account_name":"noabi"}"#,
        )
        .await;
        assert_eq!(code, 200, "{raw}");
        // sha256 of the empty string, as nodeos reports for "no ABI".
        assert_eq!(
            raw["abi_hash"],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(raw["abi"], "");
    }

    #[tokio::test]
    async fn blocks_that_are_not_held_answer_400_unknown_block() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let (_, info) = nodeos_response(&service, "/v1/chain/get_info", "{}").await;
        assert_eq!(info["earliest_available_block_num"], 1);

        for request in [
            ("get_block", r#"{"block_num_or_id":999999}"#),
            (
                "get_block",
                r#"{"block_num_or_id":"00000000000000000000000000000000000000000000000000000000deadbeef"}"#,
            ),
            ("get_block_info", r#"{"block_num":999999}"#),
        ] {
            let (code, body) =
                nodeos_response(&service, &format!("/v1/chain/{}", request.0), request.1).await;
            assert_typed(code, &body, 400, 3_100_002, "unknown_block_exception");
            assert_eq!(body["message"], "Unknown Block");
        }

        // A node holding only the tail of the chain (restored past a cut
        // height, or pruned) says so in get_info and refuses the earlier blocks.
        for name in ["tail1", "tail2"] {
            let packed = newaccount_tx(&genesis_key, &genesis_key, name, &chain_id);
            service.admit_transaction(packed).await.unwrap();
            build_and_accept(&service, &mempool).await;
        }
        service
            .controller
            .read()
            .await
            .block_log()
            .unwrap()
            .prune_from(3)
            .unwrap();
        let (_, info) = nodeos_response(&service, "/v1/chain/get_info", "{}").await;
        assert_eq!(info["earliest_available_block_num"], 3);
        let (code, body) =
            nodeos_response(&service, "/v1/chain/get_block", r#"{"block_num_or_id":2}"#).await;
        assert_typed(code, &body, 400, 3_100_002, "unknown_block_exception");
        let (code, _) =
            nodeos_response(&service, "/v1/chain/get_block", r#"{"block_num_or_id":3}"#).await;
        assert_eq!(code, 200);
    }

    #[tokio::test]
    async fn table_by_scope_without_a_table_or_a_code_is_an_empty_200() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        for request in [
            r#"{"code":"eosio.token","limit":5}"#,
            r#"{"code":"eosio.null","limit":5}"#,
            r#"{"code":"conform.none","limit":5}"#,
            r#"{"limit":5}"#,
        ] {
            let (code, body) =
                nodeos_response(&service, "/v1/chain/get_table_by_scope", request).await;
            assert_eq!(code, 200, "{request}: {body}");
            assert_eq!(body["rows"], json!([]), "{request}");
            assert_eq!(body["more"], "", "{request}");
        }
        // With nothing at all in the object the route never runs: nodeos's
        // http_plugin treats `{}` as a missing body for params_required routes.
        let (code, body) = nodeos_response(&service, "/v1/chain/get_table_by_scope", "{}").await;
        assert_typed(code, &body, 400, 3_200_006, "invalid_http_request");
    }

    /// The routes nodeos 5.0.3 registers as `possible_no_params` or `no_params`
    /// (chain_api_plugin.cpp); every other route it serves is `params_required`.
    const OPTIONAL_BODY_ROUTES: [&str; 4] = [
        "get_info",
        "get_activated_protocol_features",
        "get_consensus_parameters",
        "get_producer_schedule",
    ];

    #[tokio::test]
    async fn an_empty_body_on_a_params_required_route_is_a_request_body_is_required() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        let required = |body: &serde_json::Value| {
            assert_eq!(
                body["error"]["details"][0]["message"], "A Request body is required",
                "{body}"
            );
        };
        let checked = crate::api::nodeos_compat::CHAIN_HANDLER_METHODS
            .iter()
            .filter(|m| !OPTIONAL_BODY_ROUTES.contains(m))
            .filter(|m| !crate::api::nodeos_compat::UNSERVED_METHODS.contains(m))
            // These two have their own parse_params in chain_api_plugin.cpp,
            // which only treats a zero-length body as missing.
            .filter(|m| !["get_transaction_id", "get_transaction_status"].contains(m));
        let mut routes = 0;
        for method in checked {
            // is_empty_content in http_plugin.hpp: spaces trimmed at the ends,
            // then nothing, or braces holding only spaces and tabs.
            for request in ["", "{}", "  {  }  ", "{\t}", " "] {
                let (code, body) =
                    nodeos_response(&service, &format!("/v1/chain/{method}"), request).await;
                assert_typed(code, &body, 400, 3_200_006, "invalid_http_request");
                required(&body);
            }
            routes += 1;
        }
        // Includes the 501 routes and push_block: nodeos parses before it runs.
        assert!(routes >= 25, "only {routes} routes checked");

        for method in ["get_transaction_id", "get_transaction_status"] {
            let (code, body) = nodeos_response(&service, &format!("/v1/chain/{method}"), "").await;
            assert_typed(code, &body, 400, 3_200_006, "invalid_http_request");
            required(&body);
            // `{}` is a body to them; it fails their own parsing instead.
            let (_, body) = nodeos_response(&service, &format!("/v1/chain/{method}"), "{}").await;
            assert_ne!(
                body["error"]["details"][0]["message"], "A Request body is required",
                "{method}"
            );
        }

        // A newline is not trimmed or skipped, so this is a body to parse.
        let (code, body) = nodeos_response(&service, "/v1/chain/get_account", "{\n}").await;
        assert_typed(code, &body, 400, 3_200_006, "invalid_http_request");
        assert_eq!(
            body["error"]["details"][0]["message"],
            "Unable to parse valid input from POST body"
        );

        for method in OPTIONAL_BODY_ROUTES {
            for request in ["", "{}"] {
                let (code, body) =
                    nodeos_response(&service, &format!("/v1/chain/{method}"), request).await;
                assert_eq!(code, 200, "{method} {request:?}: {body}");
            }
        }
    }

    #[tokio::test]
    async fn push_block_is_routed_but_blocks_only_arrive_through_consensus() {
        use crate::api::nodeos_compat::{
            CHAIN_HANDLER_METHODS,
            supported_apis,
        };
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        // Registered, so MetalGo routes it here instead of its plain-text 404.
        assert!(CHAIN_HANDLER_METHODS.contains(&"push_block"));

        // Recorded nodeos 5.0.3 answer for push_block#001-err-empty-object.
        let (code, body) = nodeos_response(&service, "/v1/chain/push_block", "{}").await;
        assert_typed(code, &body, 400, 3_200_006, "invalid_http_request");
        assert_eq!(
            body["error"]["details"][0]["message"],
            "A Request body is required"
        );

        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/push_block",
            r#"{"timestamp":"2026-01-01T00:00:00.000","producer":"pulse"}"#,
        )
        .await;
        assert_eq!(code, 501, "{body}");
        assert_eq!(body["code"], 501);
        assert_eq!(body["error"]["name"], "exception");
        assert!(
            body["error"]["details"][0]["message"]
                .as_str()
                .unwrap()
                .contains("push_block"),
            "{body}"
        );
        assert!(!supported_apis().contains(&"/v1/chain/push_block".to_string()));
    }

    /// A minimal ABI declaring `tables` (all `i64`, row type `account`).
    fn abi_with_tables(tables: &[&str]) -> Vec<u8> {
        fn string(out: &mut Vec<u8>, s: &str) {
            out.push(s.len() as u8);
            out.extend_from_slice(s.as_bytes());
        }
        let mut abi = Vec::new();
        string(&mut abi, "eosio::abi/1.2");
        abi.push(0); // types
        abi.push(1); // structs
        string(&mut abi, "account");
        string(&mut abi, "");
        abi.push(1);
        string(&mut abi, "balance");
        string(&mut abi, "asset");
        abi.push(0); // actions
        abi.push(tables.len() as u8);
        for table in tables {
            abi.extend_from_slice(&Name::from_str(table).unwrap().as_u64().to_le_bytes());
            string(&mut abi, "i64");
            abi.push(0); // key_names
            abi.push(0); // key_types
            string(&mut abi, "account");
        }
        abi.extend_from_slice(&[0, 0, 0]);
        abi
    }

    #[tokio::test]
    async fn token_queries_default_missing_fields_and_need_the_token_tables_in_the_abi() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();

        // fc leaves a field the body omits at its default, so a missing
        // `account` or `symbol` still reaches the contract lookup (recorded
        // nodeos answers for get_currency_balance#007 and get_currency_stats#005).
        for (method, request) in [
            ("get_currency_balance", r#"{"code":"eosio.token"}"#),
            ("get_currency_stats", r#"{"code":"eosio.token"}"#),
        ] {
            let (code, body) =
                nodeos_response(&service, &format!("/v1/chain/{method}"), request).await;
            assert_typed(code, &body, 400, 3_060_002, "account_query_exception");
            assert_eq!(
                body["error"]["details"][0]["message"], "Fail to retrieve account for eosio.token",
                "{method}"
            );
        }

        // `pulse` exists but has no ABI: nodeos's get_table_type finds no
        // `accounts` / `stat` table and throws contract_table_query_exception.
        for (method, request, table) in [
            (
                "get_currency_balance",
                r#"{"code":"pulse","account":"pulse"}"#,
                "accounts",
            ),
            (
                "get_currency_balance",
                r#"{"code":"pulse","account":"pulse","symbol":"XPR"}"#,
                "accounts",
            ),
            (
                "get_currency_stats",
                r#"{"code":"pulse","symbol":"XPR"}"#,
                "stat",
            ),
        ] {
            let (code, body) =
                nodeos_response(&service, &format!("/v1/chain/{method}"), request).await;
            assert_typed(
                code,
                &body,
                500,
                3_060_003,
                "contract_table_query_exception",
            );
            assert_eq!(
                body["error"]["details"][0]["message"],
                format!("Table {table} is not specified in the ABI"),
                "{method}"
            );
        }

        // A contract whose ABI declares only `stat` still fails the balance query.
        let install = |name: &'static str, abi: Vec<u8>| {
            let service = service.clone();
            async move {
                let controller = service.controller.read().await;
                let mut db = controller.database();
                let code = Name::from_str(name).unwrap().as_u64();
                db.create_account(code, 0).unwrap();
                db.create_account_metadata(code, false).unwrap();
                db.update_account_abi(code, &abi).unwrap();
            }
        };
        install("stat.only", abi_with_tables(&["stat"])).await;
        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/get_currency_balance",
            r#"{"code":"stat.only","account":"pulse"}"#,
        )
        .await;
        assert_typed(
            code,
            &body,
            500,
            3_060_003,
            "contract_table_query_exception",
        );
        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/get_currency_stats",
            r#"{"code":"stat.only","symbol":"XPR"}"#,
        )
        .await;
        assert_eq!((code, body), (200, json!({})));

        // A token contract with both tables and no rows: empty answers.
        install("tok.test", abi_with_tables(&["accounts", "stat"])).await;
        for (method, request, empty) in [
            (
                "get_currency_balance",
                r#"{"code":"tok.test","account":"pulse"}"#,
                json!([]),
            ),
            ("get_currency_balance", r#"{"code":"tok.test"}"#, json!([])),
            (
                "get_currency_stats",
                r#"{"code":"tok.test","symbol":"XPR"}"#,
                json!({}),
            ),
            ("get_currency_stats", r#"{"code":"tok.test"}"#, json!({})),
        ] {
            let (code, body) =
                nodeos_response(&service, &format!("/v1/chain/{method}"), request).await;
            assert_eq!((code, &body), (200, &empty), "{method} {request}");
        }
    }

    #[tokio::test]
    async fn get_block_of_a_produced_block_prints_every_field_nodeos_prints() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let packed = newaccount_tx(&genesis_key, &genesis_key, "blockfields", &chain_id);
        service.admit_transaction(packed).await.unwrap();
        let produced = build_and_accept(&service, &mempool).await;
        let id = produced.id().unwrap().to_string();
        let (_, genesis) =
            nodeos_response(&service, "/v1/chain/get_block", r#"{"block_num_or_id":1}"#).await;

        for request in [
            format!(r#"{{"block_num_or_id":{}}}"#, produced.block_num()),
            format!(r#"{{"block_num_or_id":"{}"}}"#, produced.block_num()),
            format!(r#"{{"block_num_or_id":"{id}"}}"#),
        ] {
            let (code, block) = nodeos_response(&service, "/v1/chain/get_block", &request).await;
            assert_eq!(code, 200, "{request}: {block}");
            // nodeos 5.0.3: the signed_block's own fields plus the id,
            // block_num and ref_block_prefix get_block adds. The 62c7
            // conformance run had ref_block_prefix and producer_signature
            // missing on produced blocks; pin the set so neither drops again.
            let mut keys: Vec<&str> = block
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                [
                    "action_mroot",
                    "block_extensions",
                    "block_num",
                    "confirmed",
                    "header_extensions",
                    "id",
                    "new_producers",
                    "previous",
                    "producer",
                    "producer_signature",
                    "ref_block_prefix",
                    "schedule_version",
                    "timestamp",
                    "transaction_mroot",
                    "transactions"
                ],
                "{request}"
            );
            assert_eq!(block["id"], id);
            assert_eq!(block["block_num"], produced.block_num());
            let id_bytes = hex::decode(&id).unwrap();
            assert_eq!(
                block["ref_block_prefix"],
                u32::from_le_bytes(id_bytes[8..12].try_into().unwrap())
            );
            assert!(block["new_producers"].is_null());
            assert_eq!(
                block["producer_signature"],
                produced.signed_block_header.signature.to_string()
            );
            // A real signature, not the all-zero default the genesis block holds.
            assert_ne!(block["producer_signature"], genesis["producer_signature"]);
            assert_eq!(block["transactions"].as_array().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn request_parse_errors_use_nodeos_invalid_http_request_shape() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        for (method, request) in [
            ("get_account", "{"),
            ("get_account", "[1,2,3]"),
            ("get_block", r#"{}"#),
            ("push_transaction", r#"{}"#),
            ("get_table_rows", r#"{"code":"pulse"}"#),
        ] {
            let (code, body) =
                nodeos_response(&service, &format!("/v1/chain/{method}"), request).await;
            assert_typed(code, &body, 400, 3_200_006, "invalid_http_request");
            assert_eq!(body["message"], "Invalid Request", "{method} {request}");
        }

        // An unknown route's body repeats its own 404.
        let (code, body) = nodeos_response(&service, "/v1/chain/nonexistent", "{}").await;
        assert_eq!(code, 404);
        assert_eq!(body["code"], 404);
    }

    #[test]
    fn admission_errors_classify_to_nodeos_exceptions() {
        use crate::api::leap_error::{
            ACCOUNT_NAME_EXISTS,
            DEADLINE_EXCEPTION,
            EOSIO_ASSERT_CODE,
            EOSIO_ASSERT_MESSAGE,
            EXPIRED_TX,
            LeapError,
            MISSING_AUTH,
            RAM_USAGE_EXCEEDED,
            TRANSACTION_EXCEPTION,
            TX_CPU_USAGE_EXCEEDED,
            TX_DUPLICATE,
            TX_EXP_TOO_FAR,
            TX_NET_USAGE_EXCEEDED,
            UNSATISFIED_AUTHORIZATION,
        };
        let classify = |error: ChainError| LeapError::from_rpc(&admission_error(error));
        assert_eq!(
            classify(ChainError::ExpiredTransaction("transaction expired".into())),
            Some(&EXPIRED_TX)
        );
        assert_eq!(
            classify(ChainError::TxExpTooFar(
                "transaction has too long lifetime".into()
            )),
            Some(&TX_EXP_TOO_FAR)
        );
        assert_eq!(
            classify(ChainError::DuplicateTransaction("duplicate tx".into())),
            Some(&TX_DUPLICATE)
        );
        assert_eq!(
            classify(ChainError::AuthorizationError("no signature".into())),
            Some(&UNSATISFIED_AUTHORIZATION)
        );
        assert_eq!(
            classify(ChainError::MissingAuthError("missing authority".into())),
            Some(&MISSING_AUTH)
        );
        assert_eq!(
            classify(ChainError::AccountNameExists(
                "cannot create account named alice, as that name is already taken".into()
            )),
            Some(&ACCOUNT_NAME_EXISTS)
        );
        assert_eq!(
            classify(ChainError::RamUsageExceeded(
                "account alice has insufficient ram".into()
            )),
            Some(&RAM_USAGE_EXCEEDED)
        );
        assert_eq!(
            classify(ChainError::TxNetUsageExceeded(
                "transaction net usage is too high".into()
            )),
            Some(&TX_NET_USAGE_EXCEEDED)
        );
        assert_eq!(
            classify(ChainError::TxCpuUsageExceeded(
                "CPU limit of 100 exhausted during apply".into()
            )),
            Some(&TX_CPU_USAGE_EXCEEDED)
        );
        assert_eq!(
            classify(ChainError::DeadlineError("deadline exceeded".into())),
            Some(&DEADLINE_EXCEPTION)
        );
        assert_eq!(
            classify(ChainError::TransactionError("anything else".into())),
            Some(&TRANSACTION_EXCEPTION)
        );
        // A contract's own assertion is its own nodeos type, not a blanket
        // transaction_exception: clients branch on 3050003 (Paul, 2026-12-16).
        assert_eq!(
            classify(ChainError::EosioAssertMessage(
                "eosio assert failed: overdrawn balance".into()
            )),
            Some(&EOSIO_ASSERT_MESSAGE)
        );
        assert_eq!(
            classify(ChainError::EosioAssertCode(
                "assertion failure with error code: 42".into()
            )),
            Some(&EOSIO_ASSERT_CODE)
        );
        assert_eq!(
            classify(ChainError::ApplyError("some other apply error".into())),
            Some(&TRANSACTION_EXCEPTION)
        );
        // The block's remaining budget is reported as the resource-specific
        // type, not the generic transaction exception.
        assert_eq!(
            classify(ChainError::BlockResourceExhausted(
                "not enough space left in block: 11768 > 9264".into()
            )),
            Some(&TX_NET_USAGE_EXCEEDED)
        );
        assert_eq!(
            classify(ChainError::BlockResourceExhausted(
                "not enough CPU left in block: 100 > 50".into()
            )),
            Some(&TX_CPU_USAGE_EXCEEDED)
        );
        // An internal fault is not dressed up as a client error.
        assert_eq!(classify(ChainError::InternalError("boom".into())), None);
    }

    #[test]
    fn included_status_survives_later_failed_or_admitted_writes() {
        let id = Id::default();
        let status = |status, block_num| GetTransactionStatusResponse {
            tx_id: id.clone(),
            status,
            block_num,
            last_error: None,
        };
        let mut store = TransactionStatusStore::default();
        store.insert(status(TransactionStatus::Included, Some(7)));

        store.insert(status(TransactionStatus::Unknown, None));
        store.admit(id.clone(), at_sec(u32::MAX));

        let kept = &store.entries[&id];
        assert_eq!(kept.status, TransactionStatus::Included);
        assert_eq!(kept.block_num, Some(7));

        // An admitted duplicate can still be retried, and a later inclusion
        // (a reorg moving the transaction) replaces an earlier one.
        let other = Id::from_str(&"11".repeat(32)).unwrap();
        store.admit(other.clone(), at_sec(u32::MAX));
        store.note_execution_failure(&other, "failed".into());
        assert_eq!(store.entries[&other].status, TransactionStatus::Admitted);
        assert_eq!(store.entries[&other].last_error.as_deref(), Some("failed"));
        store.insert(status(TransactionStatus::Included, Some(9)));
        assert_eq!(store.entries[&id].block_num, Some(9));
    }

    #[tokio::test]
    async fn json_rpc_handler_round_trips_get_info() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        let response = service
            .handle_api_request(
                r#"{"jsonrpc":"2.0","id":1,"method":"pulsevm.getInfo","params":{}}"#,
            )
            .await
            .unwrap();
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(response["id"], 1);
        assert_eq!(response["result"]["head_block_num"], 1);
    }

    // ---- native routes beyond the core query set -----------------------------

    #[tokio::test]
    async fn supported_apis_lists_exactly_the_routes_that_are_served() {
        // Arrange
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        let (code, listed) = nodeos_response(&service, "/v1/node/get_supported_apis", "").await;
        assert_eq!(code, 200);
        let listed: Vec<String> = listed["apis"]
            .as_array()
            .unwrap()
            .iter()
            .map(|api| api.as_str().unwrap().to_string())
            .collect();

        // Act: probe every registered route with a body that is not empty. A
        // served route answers anything but a 404/501 routing answer. `{}`
        // would not do: like nodeos, an empty body is refused with a 400 before
        // a route runs, so it cannot tell a served route from a 501 one.
        let mut served = Vec::new();
        for method in crate::api::nodeos_compat::CHAIN_HANDLER_METHODS {
            let url = format!("/v1/chain/{method}");
            let (code, body) = nodeos_response(&service, &url, r#"{"probe":1}"#).await;
            let unserved_shape =
                (code == 404 || code == 501) && body["error"]["name"] == "exception";
            if !unserved_shape {
                served.push(url);
            }
        }
        served.push("/v1/node/get_supported_apis".to_string());
        served.sort();

        // Assert
        assert_eq!(listed, served);
        for unserved in [
            "get_block_header_state",
            "get_scheduled_transactions",
            "get_accounts_by_authorizers",
            "push_block",
        ] {
            assert!(
                !listed.contains(&format!("/v1/chain/{unserved}")),
                "{unserved}"
            );
        }
    }

    #[tokio::test]
    async fn routes_pulsevm_cannot_serve_answer_in_nodeos_json_shape_not_plain_text() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        for method in [
            "get_block_header_state",
            "get_scheduled_transactions",
            "compute_transaction",
            "send_read_only_transaction",
            "push_block",
        ] {
            let (code, body) =
                nodeos_response(&service, &format!("/v1/chain/{method}"), r#"{"probe":1}"#).await;
            assert_eq!(code, 501, "{method}");
            assert_eq!(body["code"], 501);
            assert_eq!(body["error"]["name"], "exception");
            assert!(
                body["error"]["details"][0]["message"]
                    .as_str()
                    .unwrap()
                    .contains(method)
            );
        }
        // nodeos 5.0.3 does not route this one at all.
        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/get_accounts_by_authorizers",
            r#"{"accounts":["pulse"]}"#,
        )
        .await;
        assert_eq!(code, 404);
        assert_eq!(body["error"]["details"][0]["message"], "Unknown Endpoint");
        let (code, _) = nodeos_response(&service, "/v1/node/nothing", "{}").await;
        assert_eq!(code, 404);
    }

    #[tokio::test]
    async fn send_transaction2_answers_failure_traces_only_for_execution_time_failures() {
        let (service, _mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let send = |packed: &PackedTransaction, trace: bool| {
            let body = format!(
                r#"{{"return_failure_trace":{trace},"retry_trx":false,"transaction":{}}}"#,
                push_body(packed)
            );
            let service = service.clone();
            async move { nodeos_response(&service, "/v1/chain/send_transaction2", &body).await }
        };
        let missing = action_tx(
            "nocontract",
            TimePointSec::maximum(),
            &genesis_key,
            &chain_id,
        );

        // An explicit `false` answers the typed error, as the conformance
        // corpus records Leap doing.
        let (code, body) = send(&missing, false).await;
        assert_typed(code, &body, 500, 3_040_000, "transaction_exception");

        // With the flag nodeos answers 202 and puts the failure in
        // `processed.except`.
        let (code, body) = send(&missing, true).await;
        assert_eq!(code, 202, "{body}");
        assert_eq!(body["transaction_id"], missing.id().to_string());
        assert_eq!(body["processed"]["id"], missing.id().to_string());
        assert_eq!(body["processed"]["except"]["name"], "transaction_exception");
        assert_eq!(body["processed"]["except"]["code"], 3_040_000);
        assert!(body["processed"]["receipt"].is_null());

        // With the field absent nodeos defaults it to true and answers the
        // same 202 trace (Paul, 2026-12-16).
        let body = format!(
            r#"{{"retry_trx":false,"transaction":{}}}"#,
            push_body(&missing)
        );
        let (code, body) = nodeos_response(&service, "/v1/chain/send_transaction2", &body).await;
        assert_eq!(code, 202, "{body}");
        assert_eq!(body["processed"]["except"]["name"], "transaction_exception");
        assert_eq!(body["processed"]["except"]["code"], 3_040_000);

        // Expiry is decided before execution, so it stays an error.
        let expired = action_tx(
            "nocontract",
            TimePointSec::new(1_577_836_800),
            &genesis_key,
            &chain_id,
        );
        let (code, body) = send(&expired, true).await;
        assert_typed(code, &body, 500, 3_040_005, "expired_tx_exception");
    }

    #[tokio::test]
    async fn push_transactions_reports_each_transaction_and_writes_failures_as_text() {
        let (service, _mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        // A test node has no peers to gossip to, so an admitted transaction cannot
        // be pushed here; the success entry is covered by the response builder's
        // unit test. Two failures of different kinds exercise the batch.
        let expired = action_tx(
            "nocontract",
            TimePointSec::new(1_577_836_800),
            &genesis_key,
            &chain_id,
        );
        let missing = action_tx(
            "nocontract",
            TimePointSec::maximum(),
            &genesis_key,
            &chain_id,
        );
        let body = format!("[{},{}]", push_body(&expired), push_body(&missing));

        let (code, results) = nodeos_response(&service, "/v1/chain/push_transactions", &body).await;

        assert_eq!(code, 202, "{results}");
        assert_eq!(results[0]["transaction_id"], "0".repeat(64));
        assert!(
            results[0]["processed"]["error"]
                .as_str()
                .unwrap()
                .starts_with("3040005 expired_tx_exception: ")
        );
        assert_eq!(results[1]["transaction_id"], "0".repeat(64));
        let error = results[1]["processed"]["error"].as_str().unwrap();
        assert!(
            error.starts_with("3040000 transaction_exception: Transaction exception\n"),
            "{error}"
        );
        assert!(error.contains("nocontract"), "{error}");
        let (code, empty) = nodeos_response(&service, "/v1/chain/push_transactions", "[]").await;
        assert_eq!((code, empty), (202, json!([])));
    }

    #[tokio::test]
    async fn block_routes_carry_extensions_and_the_raw_block_drops_derived_fields() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();

        let (code, block) =
            nodeos_response(&service, "/v1/chain/get_block", r#"{"block_num_or_id":1}"#).await;
        assert_eq!(code, 200);
        assert_eq!(block["header_extensions"], json!([]));
        assert_eq!(block["block_extensions"], json!([]));
        assert!(block["producer_signature"].is_string());
        assert!(block["id"].is_string());

        let (code, raw) = nodeos_response(
            &service,
            "/v1/chain/get_raw_block",
            r#"{"block_num_or_id":"1"}"#,
        )
        .await;
        assert_eq!(code, 200);
        let mut keys: Vec<&str> = raw
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "action_mroot",
                "block_extensions",
                "confirmed",
                "header_extensions",
                "new_producers",
                "previous",
                "producer",
                "producer_signature",
                "schedule_version",
                "timestamp",
                "transaction_mroot",
                "transactions"
            ]
        );

        let (code, header) = nodeos_response(
            &service,
            "/v1/chain/get_block_header",
            r#"{"block_num_or_id":1}"#,
        )
        .await;
        assert_eq!(code, 200);
        assert_eq!(header["id"], block["id"]);
        assert_eq!(
            header["signed_block_header"]["producer_signature"],
            block["producer_signature"]
        );
        assert_eq!(
            header["signed_block_header"]["header_extensions"],
            json!([])
        );
        assert!(header.get("block_extensions").is_none());
        let (_, with) = nodeos_response(
            &service,
            "/v1/chain/get_block_header",
            r#"{"block_num_or_id":1,"include_extensions":true}"#,
        )
        .await;
        assert_eq!(with["block_extensions"], json!([]));
    }

    #[tokio::test]
    async fn chain_description_routes_serve_what_the_node_holds() {
        let (service, _mempool, genesis_key, _chain_id, _temp) = service_with_genesis();

        let (code, schedule) =
            nodeos_response(&service, "/v1/chain/get_producer_schedule", "{}").await;
        assert_eq!(code, 200);
        let producer = &schedule["active"]["producers"][0];
        assert_eq!(producer["producer_name"], "pulse");
        let legacy = AuthorityPublicKey::from_string(&genesis_key.get_public_key().to_string())
            .unwrap()
            .to_legacy_string();
        assert_eq!(producer["authority"][1]["keys"][0]["key"], legacy);
        assert!(schedule["pending"].is_null() && schedule["proposed"].is_null());

        let (code, params) =
            nodeos_response(&service, "/v1/chain/get_consensus_parameters", "").await;
        assert_eq!(code, 200);
        assert_eq!(params["chain_config"]["max_block_net_usage"], 1_048_576);
        assert_eq!(params["wasm_config"]["max_call_depth"], 251);

        let (code, features) =
            nodeos_response(&service, "/v1/chain/get_activated_protocol_features", "{}").await;
        assert_eq!(code, 200);
        assert_eq!(features["activated_protocol_features"], json!([]));

        let (code, code_info) = nodeos_response(
            &service,
            "/v1/chain/get_code",
            r#"{"account_name":"pulse","code_as_wasm":true}"#,
        )
        .await;
        assert_eq!(code, 200, "{code_info}");
        assert_eq!(code_info["account_name"], "pulse");
        assert_eq!(code_info["wasm"], "");
        // The system account carries the built-in ABI, decoded here and base64 below.
        assert!(code_info["abi"]["structs"].is_array(), "{code_info}");
        let (code, raw) = nodeos_response(
            &service,
            "/v1/chain/get_raw_code_and_abi",
            r#"{"account_name":"pulse"}"#,
        )
        .await;
        assert_eq!(code, 200);
        assert!(!raw["abi"].as_str().unwrap().is_empty());
    }

    #[tokio::test]
    async fn get_transaction_id_matches_the_id_nodeos_computed_for_the_same_transaction() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        // The un-exploded form (action data as hex) from the recorded corpus,
        // for which nodeos 5.0.3 answered the id asserted below.
        let transaction = r#"{"expiration":"2020-01-01T00:00:00","ref_block_num":29813,"ref_block_prefix":3336436344,"max_net_usage_words":0,"max_cpu_usage_ms":0,"delay_sec":0,"context_free_actions":[],"actions":[{"account":"eosio.token","name":"transfer","authorization":[{"actor":"eosio","permission":"active"}],"data":"0000000000ea305500408c7a02ea3055102700000000000004585052000000000b636f6e666f726d616e6365"}],"transaction_extensions":[]}"#;

        let (code, id) =
            nodeos_response(&service, "/v1/chain/get_transaction_id", transaction).await;

        assert_eq!(code, 200);
        assert_eq!(
            id,
            "d729b223bda4ae74a49d742c15dfbc64cb1ff31197b37cd0c147b81348aa128e"
        );
        let (code, body) =
            nodeos_response(&service, "/v1/chain/get_transaction_id", "[1,2,3]").await;
        assert_typed(code, &body, 400, 3_200_006, "invalid_http_request");
    }

    #[tokio::test]
    async fn producers_without_a_system_contract_report_a_table_query_error() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();

        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/get_producers",
            r#"{"json":true,"limit":5}"#,
        )
        .await;
        assert_typed(
            code,
            &body,
            500,
            3_060_003,
            "contract_table_query_exception",
        );
        assert!(
            body["error"]["details"][0]["message"]
                .as_str()
                .unwrap()
                .contains("not specified in the ABI")
        );

        // nodeos reads an empty object as a missing body on this route.
        let (code, body) = nodeos_response(&service, "/v1/chain/get_producers", "{}").await;
        assert_typed(code, &body, 400, 3_200_006, "invalid_http_request");
    }

    #[tokio::test]
    async fn table_rows_mistakes_carry_contract_table_query_codes() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        for request in [
            r#"{"code":"pulse","scope":"pulse","table":"global","json":true}"#,
            r#"{"code":"pulse","scope":"pulse","table":"producers","json":true,"index_position":2,"key_type":"foo"}"#,
            r#"{"code":"pulse","scope":"pulse","table":"producers","json":true,"index_position":"nonsense","key_type":"float64"}"#,
        ] {
            let (code, body) = nodeos_response(&service, "/v1/chain/get_table_rows", request).await;
            assert_typed(
                code,
                &body,
                500,
                3_060_003,
                "contract_table_query_exception",
            );
        }
    }

    #[tokio::test]
    async fn get_table_rows_decodes_a_float128_field_as_nodeos_hex() {
        // Arrange: a contract whose one table row is `{owner: name, value: float128}`.
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        fn string(out: &mut Vec<u8>, s: &str) {
            out.push(s.len() as u8);
            out.extend_from_slice(s.as_bytes());
        }
        let mut abi = Vec::new();
        string(&mut abi, "eosio::abi/1.2");
        abi.push(0); // types
        abi.push(1); // structs
        string(&mut abi, "row");
        string(&mut abi, "");
        abi.push(2);
        string(&mut abi, "owner");
        string(&mut abi, "name");
        string(&mut abi, "value");
        string(&mut abi, "float128");
        abi.push(0); // actions
        abi.push(1); // tables
        abi.extend_from_slice(&Name::from_str("rows").unwrap().as_u64().to_le_bytes());
        string(&mut abi, "i64");
        abi.push(0); // key_names
        abi.push(0); // key_types
        string(&mut abi, "row");
        abi.extend_from_slice(&[0, 0, 0]);
        let code = Name::from_str("flt.test").unwrap().as_u64();
        let table = Name::from_str("rows").unwrap().as_u64();
        let owner = Name::from_str("alice").unwrap().as_u64();
        // 1.0 as an IEEE binary128: only the top 16 bits of the high word are set.
        let one: u128 = 0x3fff_u128 << 112;
        let mut row = owner.to_le_bytes().to_vec();
        row.extend_from_slice(&one.to_le_bytes());
        {
            let controller = service.controller.read().await;
            let mut db = controller.database();
            db.create_account(code, 0).unwrap();
            db.create_account_metadata(code, false).unwrap();
            db.update_account_abi(code, &abi).unwrap();
            db.create_key_value_object_standalone(code, code, table, code, owner, &row)
                .unwrap();
        }

        // Act
        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/get_table_rows",
            r#"{"code":"flt.test","scope":"flt.test","table":"rows","json":true}"#,
        )
        .await;

        // Assert: fc's to_variant(float128_t) is "0x" and the 16 bytes as they
        // sit in memory (little-endian), lowercase.
        assert_eq!(code, 200, "{body}");
        assert_eq!(
            body["rows"][0]["value"],
            "0x0000000000000000000000000000ff3f"
        );
        assert_eq!(body["rows"][0]["owner"], "alice");
    }

    #[tokio::test]
    async fn a_malformed_block_id_is_a_typed_error_on_every_block_route() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        // nodeos parses the id with fc's from_hex, which throws on a non-hex
        // character; get_raw_block rethrows that (and its own empty / over 64
        // characters assert) as block_id_type_exception, which http_plugin
        // answers with the generic 500.
        let not_an_id = [
            r#""zz""#.to_string(),
            format!(r#""{}""#, "g".repeat(64)),
            format!(r#""{}""#, "a".repeat(65)),
            r#""""#.to_string(),
        ];
        // Hex shorter than an id is zero-padded by fc and then simply not found.
        // A negative number wraps to a block number nobody has: Paul got 400
        // unknown_block_exception from Leap for the JSON number -1.
        let unknown = [
            r#""abcd""#.to_string(),
            r#""4294967296""#.to_string(),
            "-1".to_string(),
            r#""-1""#.to_string(),
        ];
        for route in ["get_block", "get_block_header", "get_raw_block"] {
            let path = format!("/v1/chain/{route}");
            for id in &not_an_id {
                let request = format!(r#"{{"block_num_or_id":{id}}}"#);
                let (code, body) = nodeos_response(&service, &path, &request).await;
                assert_typed(code, &body, 500, 3_010_008, "block_id_type_exception");
            }
            for id in &unknown {
                let request = format!(r#"{{"block_num_or_id":{id}}}"#);
                let (code, body) = nodeos_response(&service, &path, &request).await;
                assert_typed(code, &body, 400, 3_100_002, "unknown_block_exception");
            }
        }
        // Negative or out-of-range numeric `block_num` in `get_block_info`
        // wraps in nodeos's fc::to_uint64 and misses any block -> 400
        // unknown_block_exception, while non-numeric strings still fail parsing.
        for request in [
            r#"{"block_num":-1}"#,
            r#"{"block_num":"-1"}"#,
            r#"{"block_num":4294967296}"#,
        ] {
            let (code, body) = nodeos_response(&service, "/v1/chain/get_block_info", request).await;
            assert_typed(code, &body, 400, 3_100_002, "unknown_block_exception");
        }
        for request in [r#"{"block_num":"zz"}"#, r#"{"block_num":"abcd"}"#] {
            let (code, body) = nodeos_response(&service, "/v1/chain/get_block_info", request).await;
            assert_typed(code, &body, 400, 3_200_006, "invalid_http_request");
        }
    }

    #[tokio::test]
    async fn get_required_keys_without_a_transaction_is_a_500_invalid_transaction() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        for request in [
            r#"{"available_keys":[]}"#,
            r#"{"transaction":null,"available_keys":[]}"#,
        ] {
            let (code, body) =
                nodeos_response(&service, "/v1/chain/get_required_keys", request).await;
            assert_typed(code, &body, 500, 3_010_006, "transaction_type_exception");
        }
        // A non-object body is still an unparsable request.
        let (code, body) =
            nodeos_response(&service, "/v1/chain/get_required_keys", "[1,2,3]").await;
        assert_typed(code, &body, 400, 3_200_006, "invalid_http_request");
    }

    /// Replay request bodies from nodeos 5.0.3's conformance corpus and compare
    /// the HTTP status, `error.name`, the first error detail (where recorded)
    /// and the top-level key set with what nodeos answered. The fixture is a hand-picked subset
    /// (only requests whose answer does not depend on the contracts of the recorded chain), so
    /// the test is offline and deterministic.
    #[tokio::test]
    async fn recorded_nodeos_answers_match_on_status_error_name_and_keys() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        let fixture = include_str!("../../tests/fixtures/leap_corpus_subset.jsonl");
        let mut replayed = 0;
        for line in fixture.lines().filter(|line| !line.trim().is_empty()) {
            let case: serde_json::Value = serde_json::from_str(line).unwrap();
            let id = case["id"].as_str().unwrap();
            let body = case["body"].as_str().unwrap_or("");

            let (code, answer) =
                nodeos_response(&service, case["path"].as_str().unwrap(), body).await;

            assert_eq!(
                code as i64,
                case["status"].as_i64().unwrap(),
                "{id}: {answer}"
            );
            if let Some(name) = case["error_name"].as_str() {
                assert_eq!(answer["error"]["name"], name, "{id}: {answer}");
            }
            // The first detail is the message a client shows; later ones carry
            // fc internals (file names, parser offsets) and are not compared.
            if let Some(detail) = case["detail"].as_str() {
                assert_eq!(
                    answer["error"]["details"][0]["message"], detail,
                    "{id}: {answer}"
                );
            }
            match &case["keys"] {
                serde_json::Value::Array(expected) => {
                    let mut actual: Vec<&str> = answer
                        .as_object()
                        .unwrap()
                        .keys()
                        .map(String::as_str)
                        .collect();
                    actual.sort_unstable();
                    let expected: Vec<&str> =
                        expected.iter().map(|k| k.as_str().unwrap()).collect();
                    assert_eq!(actual, expected, "{id}");
                }
                // A bare JSON string, as `get_transaction_id` answers.
                serde_json::Value::String(kind) if kind == "str" => {
                    assert!(answer.is_string(), "{id}")
                }
                other => panic!("{id}: unexpected key spec {other}"),
            }
            replayed += 1;
        }
        assert!(replayed >= 50, "fixture shrank to {replayed} cases");
    }

    // Paul, 2026-12-21 #1: backoff must survive `take_all` / `finish_batch`
    // through `build_block` so a failing pooled transaction is NOT retried on
    // every block.
    #[tokio::test]
    async fn failing_pooled_transaction_backs_off_across_real_builds() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let first =
            expiring_newaccount_tx(&genesis_key, "race", TimePointSec::maximum(), &chain_id);
        let second = expiring_newaccount_tx(
            &genesis_key,
            "race",
            TimePointSec::new(TimePointSec::maximum().sec_since_epoch() - 1),
            &chain_id,
        );
        assert!(service.admit_transaction(first.clone()).await.unwrap());
        assert!(service.admit_transaction(second.clone()).await.unwrap());

        // Block 2 includes `first` and fails `second`, deferring its retry for
        // `RETRY_BACKOFF_BLOCKS` (2) blocks: height 2 -> not_before 4.
        let b2 = service.build_block().await.unwrap();
        assert_eq!(b2.transactions.len(), 1);
        {
            let mut mp = mempool.write().await;
            let mut controller = service.controller.write().await;
            controller.accept_block(&b2.id().unwrap(), &mut mp).unwrap();
        }
        service.note_accepted_block(&b2);
        {
            let mp = mempool.read().await;
            assert!(mp.contains(second.id()));
            assert!(
                !mp.is_retryable(second.id(), 3),
                "height 3 must still be backed off after finish_batch"
            );
            assert!(
                mp.is_retryable(second.id(), 4),
                "height 4 must become retryable"
            );
        }

        // Next build (height 3) skips `second` cleanly without re-executing it,
        // and skips the empty block since the interval hasn't elapsed.
        let b3 = service.build_block().await;
        assert!(
            matches!(b3, Err(ChainError::EmptyBlockSkipped(_))),
            "backed-off transaction must not trigger an empty block every slot: {b3:?}"
        );
    }

    // Paul, 2026-12-21 #2: cancelling `build_block` or `verify_block` while
    // `restore_batch` awaits the mempool write lock must NOT drop the batch or
    // leak reservations.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_verify_while_restore_awaits_mempool_lock_does_not_leak_batch() {
        let (producer, _producer_pool, producer_key, producer_chain_id, _producer_temp) =
            service_with_genesis();
        let included = newaccount_tx(&producer_key, &producer_key, "blocktx", &producer_chain_id);
        assert!(producer.admit_transaction(included).await.unwrap());
        let block = producer.build_block().await.unwrap();

        let (verifier, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let queued = newaccount_tx(&genesis_key, &genesis_key, "cancel", &chain_id);
        assert!(verifier.admit_transaction(queued.clone()).await.unwrap());

        // Hold the controller lock so `verify_block` detaches `batch` first and
        // parks on `controller.write().await`. Then acquire `mempool.read()`
        // before dropping `controller_guard`, so `verify_block` finishes and
        // parks inside `restore_batch`'s `self.mempool.write().await` while
        // still holding `queued` in `batch`.
        let controller_guard = verifier.controller.write().await;
        let verifying_service = verifier.clone();
        let verifying_block = block.clone();
        let mut verify =
            tokio::spawn(async move { verifying_service.verify_block(&verifying_block).await });
        wait_for_batch_detach(&mempool).await;

        let mempool_blocker = mempool.read().await;
        drop(controller_guard);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!verify.is_finished());

        // Cancel `verify_block` while it is parked at `restore_batch`.
        verify.abort();
        let _ = (&mut verify).await;

        // Release `mempool_blocker` so `BatchGuard::drop`'s spawned restore can run.
        drop(mempool_blocker);

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if mempool.read().await.has_transactions() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("BatchGuard must restore the batch even when cancelled at restore_batch");

        // `queued` is back in the live pool, not leaked in `reserved_ids`.
        assert!(mempool.read().await.contains(queued.id()));
        let built = verifier.build_block().await.unwrap();
        assert_eq!(built.transactions.len(), 1);
        assert_eq!(built.transactions[0].transaction_id(), queued.id());
    }

    // Paul, 2026-12-21 #3: dependent pairs must still be admitted with >16
    // unrelated transactions in between and while the predecessor sits in a
    // detached batch during build/verify.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dependent_pair_admitted_past_sixteen_unrelated_and_while_detached() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let creator_key = PrivateKey::random();
        let alice_create =
            newaccount_tx_with_auth_key(&genesis_key, &creator_key, "depalice", &chain_id);
        assert!(
            service
                .admit_transaction(alice_create.clone())
                .await
                .unwrap()
        );

        // Fill 20 unrelated transactions in between.
        for i in 0..20 {
            let suffix = char::from(b'a' + (i as u8));
            let unrelated = newaccount_tx(
                &genesis_key,
                &genesis_key,
                &format!("unrela{suffix}"),
                &chain_id,
            );
            assert!(service.admit_transaction(unrelated).await.unwrap());
        }

        // Detach the entire batch (simulating build_block waiting for slot).
        let batch = mempool.write().await.take_all();
        assert!(!mempool.read().await.has_transactions());

        // A transaction authorized by `depalice` (whose creation is >20
        // entries back AND currently detached) must still be admitted.
        let dependent = newaccount_tx_from_creator(
            &genesis_key,
            &creator_key,
            Name::from_str("depalice").unwrap(),
            "depchild",
            &chain_id,
        );
        assert!(
            service.admit_transaction(dependent.clone()).await.unwrap(),
            "dependent transaction must be admitted past >16 unrelated and while detached"
        );
        mempool.write().await.finish_batch(batch);
        assert!(mempool.read().await.contains(dependent.id()));
    }

    // Paul, 2026-12-21 #5: WASM `require_auth`, WASM `eosio_assert`, WASM CPU
    // exhaustion, and `newaccount` duplicate return nodeos's exact exception
    // codes over HTTP push_transaction.
    #[tokio::test]
    async fn push_transaction_reports_missing_auth_cpu_assert_and_name_exists_codes() {
        use pulsevm_core::pulse_contract::SetCode;

        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let contract = Name::from_str("tester").unwrap();
        let create = newaccount_tx(&genesis_key, &genesis_key, "tester", &chain_id);
        assert!(service.admit_transaction(create).await.unwrap());
        let _block = build_and_accept(&service, &mempool).await;

        // Deploy a small contract:
        // - action `auth` -> calls require_auth("alice")
        // - action `spin` -> infinite loop (exhausts transaction CPU)
        // - action `fail` -> calls eosio_assert(0, "nope")
        let alice_u64 = Name::from_str("alice").unwrap().as_u64();
        let auth_u64 = Name::from_str("auth").unwrap().as_u64();
        let spin_u64 = Name::from_str("spin").unwrap().as_u64();
        let wat = format!(
            r#"(module
                (import "env" "require_auth" (func $require_auth (param i64)))
                (import "env" "eosio_assert" (func $eosio_assert (param i32 i32)))
                (memory (export "memory") 1)
                (data (i32.const 16) "nope\00")
                (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
                    (if (i64.eq (local.get $a) (i64.const {auth_u64}))
                        (then
                            (call $require_auth (i64.const {alice_u64}))
                            (return)
                        )
                    )
                    (if (i64.eq (local.get $a) (i64.const {spin_u64}))
                        (then
                            (loop $l (br $l))
                        )
                    )
                    (call $eosio_assert (i32.const 0) (i32.const 16))
                )
            )"#
        );
        let wasm = pulsevm_core::wat2wasm(&wat).unwrap();
        let setcode_action = Action::new(
            PULSE_NAME,
            Name::from_str("setcode").unwrap(),
            SetCode {
                account: contract,
                vm_type: 0,
                vm_version: 0,
                code: std::sync::Arc::new(wasm.into()),
            }
            .pack()
            .unwrap(),
            vec![PermissionLevel::new(
                contract.as_u64(),
                ACTIVE_NAME.as_u64(),
            )],
        );
        let exp = TimePointSec::new(TimePoint::now().sec_since_epoch() + 60);
        let setcode_trx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(exp, 0, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![setcode_action],
            ),
            Vec::new(),
            vec![],
        )
        .sign(&genesis_key, &chain_id)
        .unwrap();
        let setcode_packed = PackedTransaction::from_signed_transaction(setcode_trx).unwrap();
        assert!(service.admit_transaction(setcode_packed).await.unwrap());
        let _block = build_and_accept(&service, &mempool).await;

        let push_action = |action: &str, max_cpu_ms: u8| {
            let act = Action::new(
                contract,
                Name::from_str(action).unwrap(),
                vec![],
                vec![PermissionLevel::new(
                    PULSE_NAME.as_u64(),
                    ACTIVE_NAME.as_u64(),
                )],
            );
            let signed = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(exp, 0, 0, 0u32.into(), max_cpu_ms, 0u32.into()),
                    vec![],
                    vec![act],
                ),
                Vec::new(),
                vec![],
            )
            .sign(&genesis_key, &chain_id)
            .unwrap();
            PackedTransaction::from_signed_transaction(signed).unwrap()
        };

        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/push_transaction",
            &push_body(&push_action("auth", 0)),
        )
        .await;
        assert_typed(code, &body, 500, 3_090_004, "missing_auth_exception");

        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/push_transaction",
            &push_body(&push_action("spin", 1)),
        )
        .await;
        assert_typed(code, &body, 500, 3_080_004, "tx_cpu_usage_exceeded");

        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/push_transaction",
            &push_body(&push_action("fail", 0)),
        )
        .await;
        assert_typed(
            code,
            &body,
            500,
            3_050_003,
            "eosio_assert_message_exception",
        );

        let dup_account = expiring_newaccount_tx(&genesis_key, "tester", exp, &chain_id);
        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/push_transaction",
            &push_body(&dup_account),
        )
        .await;
        assert_typed(code, &body, 500, 3_050_001, "account_name_exists_exception");
    }

    // Verify that `BlockTimer` stops waking the builder when only backed-off
    // transactions remain in the pool, and resumes once `next_block_height`
    // advances to `not_before`.
    #[tokio::test]
    async fn block_timer_skips_wakes_while_pooled_transactions_back_off() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let first =
            expiring_newaccount_tx(&genesis_key, "race", TimePointSec::maximum(), &chain_id);
        let second = expiring_newaccount_tx(
            &genesis_key,
            "race",
            TimePointSec::new(TimePointSec::maximum().sec_since_epoch() - 1),
            &chain_id,
        );
        assert!(service.admit_transaction(first).await.unwrap());
        assert!(service.admit_transaction(second.clone()).await.unwrap());

        let b2 = service.build_block().await.unwrap();
        {
            let mut mp = mempool.write().await;
            let mut controller = service.controller.write().await;
            controller.accept_block(&b2.id().unwrap(), &mut mp).unwrap();
        }
        service.note_accepted_block(&b2);

        let height = std::sync::Arc::new(std::sync::atomic::AtomicU32::new(3));
        let height_probe = height.clone();
        let mut timer = crate::chain::BlockTimer::new(mempool.clone());
        timer.next_block_height = Some(std::sync::Arc::new(move || {
            Some(height_probe.load(std::sync::atomic::Ordering::SeqCst))
        }));

        // Height 3 is inside the 2-block backoff (2 -> 4): no wake.
        timer.check_block_build().await;
        assert!(
            futures_util::FutureExt::now_or_never(timer.wait_for_block_build()).is_none(),
            "timer must not wake while all pooled transactions are backing off"
        );

        // Even a stale buffered transaction wake is suppressed at height 3.
        timer.notify_block_build.notify_one();
        assert!(
            futures_util::FutureExt::now_or_never(timer.wait_for_block_build()).is_none(),
            "stale transaction wake must be ignored while backed off"
        );

        // Once the chain advances to height 4, the transaction is retryable again.
        height.store(4, std::sync::atomic::Ordering::SeqCst);
        timer.check_block_build().await;
        assert!(
            futures_util::FutureExt::now_or_never(timer.wait_for_block_build()).is_some(),
            "timer must wake once the backoff window has elapsed"
        );
    }

    // Verify that a flood of failing pushes against an occupied unrelated pool
    // matches zero pooled dependencies and does not replay unrelated entries.
    #[tokio::test]
    async fn unrelated_failing_pushes_do_not_replay_occupied_pool() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();

        let mallory_key = PrivateKey::random();
        let mallory_create =
            newaccount_tx_with_auth_key(&genesis_key, &mallory_key, "mallory", &chain_id);
        assert!(service.admit_transaction(mallory_create).await.unwrap());
        let _b = build_and_accept(&service, &mempool).await;

        // Populate the pool AFTER build_and_accept so the pool is actually
        // occupied while the failing pushes below run.
        for i in 0..20 {
            let suffix = char::from(b'a' + (i as u8));
            let tx = newaccount_tx(
                &genesis_key,
                &genesis_key,
                &format!("poolaa{suffix}"),
                &chain_id,
            );
            assert!(service.admit_transaction(tx).await.unwrap());
        }
        assert_eq!(mempool.read().await.transactions().count(), 20);

        // A failing push signed with `mallory` against `pulse`
        // (duplicate account `pulse` fails direct preflight) must match 0
        // entries and run zero pool replays.
        let failing = newaccount_tx_from_creator(
            &mallory_key,
            &mallory_key,
            Name::from_str("mallory").unwrap(),
            "pulse",
            &chain_id,
        );
        {
            let mp = mempool.read().await;
            assert!(
                mp.matching_pending_for_preflight(
                    &failing,
                    pulsevm_core::controller::MAX_PREFLIGHT_POOL_SCAN,
                    pulsevm_core::controller::MAX_PREFLIGHT_POOL_REPLAY,
                )
                .is_empty(),
                "failing push must not match unrelated pooled transactions"
            );
        }
        let (code, body) =
            nodeos_response(&service, "/v1/chain/push_transaction", &push_body(&failing)).await;
        assert_typed(code, &body, 500, 3_050_001, "account_name_exists_exception");

        // Also assert that direct `admit_transaction` on a failing push does
        // not add to `fallback_controller_preflights` or trigger any extra
        // state_preflights on unrelated pool contents.
        let before_preflights = service.admission_metrics().state_preflights;
        assert!(service.admit_transaction(failing).await.is_err());
        assert_eq!(
            service.admission_metrics().state_preflights,
            before_preflights + 1,
            "unrelated failing push must run exactly one validation pass"
        );

        // A bad-signature push signed with the wrong key for `pulse` must
        // NOT scan or replay `pulse`'s 20 pending transactions in the pool.
        let wrong_key = PrivateKey::random();
        let bad_sig = newaccount_tx(&wrong_key, &wrong_key, "badsigx", &chain_id);
        let (code, body) =
            nodeos_response(&service, "/v1/chain/push_transaction", &push_body(&bad_sig)).await;
        assert_typed(code, &body, 500, 3_090_003, "unsatisfied_authorization");
    }

    #[tokio::test]
    async fn send_transaction2_keeps_mempool_full_and_unaffordable_payer_as_errors() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();

        // Unaffordable payer (`cpu_weight=0`): refused at admission before
        // execution, so send_transaction2 must return HTTP 500 (not 202).
        let alice = Name::from_str("alice").unwrap();
        let bob = Name::from_str("bob").unwrap();
        let alice_key = PrivateKey::random();
        assert!(
            service
                .admit_transaction(newaccount_tx_with_auth_key(
                    &genesis_key,
                    &alice_key,
                    "alice",
                    &chain_id
                ))
                .await
                .unwrap()
        );
        assert!(
            service
                .admit_transaction(newaccount_tx(&genesis_key, &genesis_key, "bob", &chain_id))
                .await
                .unwrap()
        );
        let _block = build_and_accept(&service, &mempool).await;
        {
            let controller = service.controller.read().await;
            let mut db = controller.database();
            db.set_account_limits(bob.as_u64(), 8 * 1024, 1_000_000, 1_000_000)
                .unwrap();
            db.set_account_limits(alice.as_u64(), 8 * 1024, 1_000_000, 0)
                .unwrap();
            pulsevm_core::resource_limits::ResourceLimitsManager::process_account_limit_updates(
                &mut db,
            )
            .unwrap();
        }
        let alice_tx =
            newaccount_tx_from_creator(&alice_key, &alice_key, alice, "unafford", &chain_id);
        let alice_body = format!(
            r#"{{"return_failure_trace":true,"transaction":{}}}"#,
            push_body(&alice_tx)
        );
        let (code, resp) =
            nodeos_response(&service, "/v1/chain/send_transaction2", &alice_body).await;
        assert_typed(code, &resp, 500, 3_080_004, "tx_cpu_usage_exceeded");
        assert!(
            resp["error"]["details"][0]["message"]
                .as_str()
                .unwrap_or("")
                .contains("cannot afford the transaction:"),
            "unexpected unaffordable payer response: {resp}"
        );

        // Mempool full: fill the pool up to capacity, then send via
        // send_transaction2 — must return HTTP 500 (not 202 failure trace).
        {
            let mut mp = mempool.write().await;
            for i in 0..pulsevm_core::mempool::MAX_MEMPOOL_SIZE {
                let trx = Transaction::new(
                    TransactionHeader::new(
                        TimePointSec::maximum(),
                        i as u16,
                        0,
                        0u32.into(),
                        0,
                        0u32.into(),
                    ),
                    vec![],
                    vec![],
                );
                let packed = PackedTransaction::new(
                    Vec::new(),
                    TransactionCompression::None,
                    pulsevm_crypto::Bytes::default(),
                    pulsevm_serialization::Write::pack(&trx).unwrap().into(),
                )
                .unwrap();
                assert!(mp.add_transaction(packed));
            }
        }
        let valid_tx = newaccount_tx(&genesis_key, &genesis_key, "fullpool", &chain_id);
        let body = format!(
            r#"{{"return_failure_trace":true,"transaction":{}}}"#,
            push_body(&valid_tx)
        );
        let (code, resp) = nodeos_response(&service, "/v1/chain/send_transaction2", &body).await;
        assert_typed(code, &resp, 500, 3_040_000, "transaction_exception");
        assert!(
            resp["error"]["details"][0]["message"]
                .as_str()
                .unwrap_or("")
                .contains("mempool is full"),
            "unexpected mempool full response: {resp}"
        );
    }

    #[tokio::test]
    async fn ram_usage_exceeded_returns_typed_3080001_on_push_and_issue_tx() {
        use pulsevm_core::pulse_contract::SetCode;

        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let contract = Name::from_str("ramtest").unwrap();
        let low_payer = Name::from_str("lowram").unwrap();
        let low_key = PrivateKey::random();
        assert!(
            service
                .admit_transaction(newaccount_tx(
                    &genesis_key,
                    &genesis_key,
                    "ramtest",
                    &chain_id
                ))
                .await
                .unwrap()
        );
        assert!(
            service
                .admit_transaction(newaccount_tx_with_auth_key(
                    &genesis_key,
                    &low_key,
                    "lowram",
                    &chain_id
                ))
                .await
                .unwrap()
        );
        let _block = build_and_accept(&service, &mempool).await;

        // Give `lowram` zero RAM bytes so any row billed to it exceeds RAM.
        {
            let controller = service.controller.read().await;
            let mut db = controller.database();
            db.set_account_limits(low_payer.as_u64(), 0, -1, -1)
                .unwrap();
            pulsevm_core::resource_limits::ResourceLimitsManager::process_account_limit_updates(
                &mut db,
            )
            .unwrap();
        }

        // Contract stores one 16-byte row billed to the action's first authorizer (`lowram`).
        let low_u64 = low_payer.as_u64();
        let wat = format!(
            r#"(module
            (import "env" "db_store_i64" (func $db_store (param i64 i64 i64 i64 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) "hello-ram-exceed")
            (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
                (drop (call $db_store
                    (local.get $r)
                    (local.get $r)
                    (i64.const {low_u64})
                    (i64.const 1)
                    (i32.const 16)
                    (i32.const 16)))
            )
        )"#
        );
        let wasm = pulsevm_core::wat2wasm(&wat).unwrap();
        let exp = TimePointSec::new(TimePoint::now().sec_since_epoch() + 60);
        let setcode_trx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(exp, 0, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![Action::new(
                    PULSE_NAME,
                    Name::from_str("setcode").unwrap(),
                    SetCode {
                        account: contract,
                        vm_type: 0,
                        vm_version: 0,
                        code: std::sync::Arc::new(wasm.into()),
                    }
                    .pack()
                    .unwrap(),
                    vec![PermissionLevel::new(
                        contract.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                )],
            ),
            vec![],
            vec![],
        )
        .sign(&genesis_key, &chain_id)
        .unwrap();
        assert!(
            service
                .admit_transaction(PackedTransaction::from_signed_transaction(setcode_trx).unwrap())
                .await
                .unwrap()
        );
        let _block = build_and_accept(&service, &mempool).await;

        let store_trx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(exp, 0, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![Action::new(
                    contract,
                    Name::from_str("store").unwrap(),
                    vec![],
                    vec![PermissionLevel::new(
                        low_payer.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                )],
            ),
            vec![],
            vec![],
        )
        .sign(&low_key, &chain_id)
        .unwrap();
        let packed = PackedTransaction::from_signed_transaction(store_trx).unwrap();

        let (code, body) =
            nodeos_response(&service, "/v1/chain/push_transaction", &push_body(&packed)).await;
        assert_typed(code, &body, 500, 3_080_001, "ram_usage_exceeded");

        let Err(rpc_err) = service.issue_packed_tx_compat(packed).await else {
            panic!("issue_packed_tx_compat must reject RAM exhaustion");
        };
        assert_eq!(rpc_err.code(), 3_080_001);
    }

    #[tokio::test]
    async fn newaccount_followed_by_transfer_action_is_admitted_and_bad_sig_skips_replay() {
        use pulsevm_core::pulse_contract::SetCode;

        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let token_contract = Name::from_str("tokentest").unwrap();
        assert!(
            service
                .admit_transaction(newaccount_tx(
                    &genesis_key,
                    &genesis_key,
                    "tokentest",
                    &chain_id
                ))
                .await
                .unwrap()
        );
        let _block = build_and_accept(&service, &mempool).await;

        // Deploy a contract whose `transfer(from, to, ...)` asserts `is_account(to)`.
        let wat = r#"(module
            (import "env" "read_action_data" (func $read (param i32 i32) (result i32)))
            (import "env" "is_account" (func $is_account (param i64) (result i32)))
            (import "env" "eosio_assert" (func $assert (param i32 i32)))
            (memory (export "memory") 1)
            (data (i32.const 64) "to account does not exist\00")
            (func (export "apply") (param $r i64) (param $c i64) (param $a i64)
                (drop (call $read (i32.const 0) (i32.const 16)))
                (call $assert
                    (call $is_account (i64.load (i32.const 8)))
                    (i32.const 64))
            )
        )"#;
        let wasm = pulsevm_core::wat2wasm(wat).unwrap();
        let exp = TimePointSec::new(TimePoint::now().sec_since_epoch() + 60);
        let setcode_trx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(exp, 0, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![Action::new(
                    PULSE_NAME,
                    Name::from_str("setcode").unwrap(),
                    SetCode {
                        account: token_contract,
                        vm_type: 0,
                        vm_version: 0,
                        code: std::sync::Arc::new(wasm.into()),
                    }
                    .pack()
                    .unwrap(),
                    vec![PermissionLevel::new(
                        token_contract.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                )],
            ),
            vec![],
            vec![],
        )
        .sign(&genesis_key, &chain_id)
        .unwrap();
        assert!(
            service
                .admit_transaction(PackedTransaction::from_signed_transaction(setcode_trx).unwrap())
                .await
                .unwrap()
        );
        let _block = build_and_accept(&service, &mempool).await;

        // Put `newaccount(pulse, recipient)` in the mempool alongside 30
        // unrelated transfers, then push `transfer(pulse, recipient)` before
        // `newaccount` lands in a block.
        let create_recipient = newaccount_tx(&genesis_key, &genesis_key, "recipient", &chain_id);
        assert!(service.admit_transaction(create_recipient).await.unwrap());

        let mut transfer_data = Vec::new();
        transfer_data.extend_from_slice(&PULSE_NAME.as_u64().to_le_bytes());
        transfer_data
            .extend_from_slice(&Name::from_str("recipient").unwrap().as_u64().to_le_bytes());
        let transfer_trx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(exp, 0, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![Action::new(
                    token_contract,
                    Name::from_str("transfer").unwrap(),
                    transfer_data,
                    vec![PermissionLevel::new(
                        PULSE_NAME.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                )],
            ),
            vec![],
            vec![],
        )
        .sign(&genesis_key, &chain_id)
        .unwrap();
        let transfer_packed = PackedTransaction::from_signed_transaction(transfer_trx).unwrap();
        assert!(
            service.admit_transaction(transfer_packed).await.unwrap(),
            "transfer to newly created pooled account must be admitted at push"
        );

        // Drain the `newaccount`, leaving only transfers in the pool, then push
        // a bad-signature transaction for `pulse` -> must NOT replay pooled transfers.
        let _block = build_and_accept(&service, &mempool).await;
        for i in 0..20u16 {
            let mut d = Vec::new();
            d.extend_from_slice(&PULSE_NAME.as_u64().to_le_bytes());
            d.extend_from_slice(&Name::from_str("recipient").unwrap().as_u64().to_le_bytes());
            d.extend_from_slice(&u64::from(i).to_le_bytes());
            let trx = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(exp, i, 0, 0u32.into(), 0, 0u32.into()),
                    vec![],
                    vec![Action::new(
                        token_contract,
                        Name::from_str("transfer").unwrap(),
                        d,
                        vec![PermissionLevel::new(
                            PULSE_NAME.as_u64(),
                            ACTIVE_NAME.as_u64(),
                        )],
                    )],
                ),
                vec![],
                vec![],
            )
            .sign(&genesis_key, &chain_id)
            .unwrap();
            assert!(
                service
                    .admit_transaction(PackedTransaction::from_signed_transaction(trx).unwrap())
                    .await
                    .unwrap()
            );
        }

        let wrong_key = PrivateKey::random();
        let bad_sig = newaccount_tx(&wrong_key, &wrong_key, "badsigpool", &chain_id);
        let before = service.admission_metrics().state_preflights;
        assert!(service.admit_transaction(bad_sig).await.is_err());
        assert_eq!(
            service.admission_metrics().state_preflights,
            before + 1,
            "bad-signature push with no auth/account mutation in pool must run zero replays"
        );
    }

    #[tokio::test]
    async fn near_limit_payer_cannot_flood_beyond_cpu_window() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let alice = Name::from_str("alice").unwrap();
        let bob = Name::from_str("bob").unwrap();
        let alice_key = PrivateKey::random();
        assert!(
            service
                .admit_transaction(newaccount_tx_with_auth_key(
                    &genesis_key,
                    &alice_key,
                    "alice",
                    &chain_id
                ))
                .await
                .unwrap()
        );
        assert!(
            service
                .admit_transaction(newaccount_tx(&genesis_key, &genesis_key, "bob", &chain_id))
                .await
                .unwrap()
        );
        let _block = build_and_accept(&service, &mempool).await;

        let min_cpu = {
            let controller = service.controller.read().await;
            let mut db = controller.database();
            db.set_account_limits(bob.as_u64(), 8 * 1024, 1_000_000, 1_000_000)
                .unwrap();
            db.set_account_limits(alice.as_u64(), 8 * 1024, 1_000_000, 1)
                .unwrap();
            pulsevm_core::resource_limits::ResourceLimitsManager::process_account_limit_updates(
                &mut db,
            )
            .unwrap();
            let (avail, _) =
                pulsevm_core::resource_limits::ResourceLimitsManager::get_account_cpu_limit(
                    &db,
                    &alice,
                    Some(pulsevm_constants::MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER),
                )
                .unwrap();
            let min_cpu = db.chain_config().unwrap().min_transaction_cpu_usage as u64;
            assert!(avail >= 0);
            (avail as u64, min_cpu)
        };
        let capacity = (min_cpu.0 / min_cpu.1) as usize;
        assert!(capacity >= 1);

        let exp = TimePointSec::new(TimePoint::now().sec_since_epoch() + 60);
        for i in 0..capacity {
            let tx = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(exp, i as u16, 0, 0u32.into(), 0, 0u32.into()),
                    vec![],
                    vec![Action::new(
                        PULSE_NAME,
                        Name::from_str("nop").unwrap(),
                        vec![],
                        vec![PermissionLevel::new(alice.as_u64(), ACTIVE_NAME.as_u64())],
                    )],
                ),
                vec![],
                vec![],
            )
            .sign(&alice_key, &chain_id)
            .unwrap();
            assert!(
                service
                    .admit_transaction(PackedTransaction::from_signed_transaction(tx).unwrap())
                    .await
                    .unwrap(),
                "push {i} within CPU window must be admitted"
            );
        }

        // One more push exceeds `alice`'s remaining CPU window once queued
        // mempool reservations are counted and must be refused at push.
        let overflow_tx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(exp, (capacity + 1) as u16, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![Action::new(
                    PULSE_NAME,
                    Name::from_str("nop").unwrap(),
                    vec![],
                    vec![PermissionLevel::new(alice.as_u64(), ACTIVE_NAME.as_u64())],
                )],
            ),
            vec![],
            vec![],
        )
        .sign(&alice_key, &chain_id)
        .unwrap();
        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/push_transaction",
            &push_body(&PackedTransaction::from_signed_transaction(overflow_tx).unwrap()),
        )
        .await;
        assert_typed(code, &body, 500, 3_080_004, "tx_cpu_usage_exceeded");
    }

    // Paul, 2026-12-21 #3: a payer whose CPU window is tight against the
    // actual measured CPU cost of its transactions (higher than min_cpu)
    // must be refused at push once queued measured CPU reaches the cap,
    // rather than admitting extra transactions that expire unincluded.
    #[tokio::test]
    async fn near_limit_payer_measured_cpu_is_reserved_across_mempool_pushes() {
        use pulsevm_core::pulse_contract::SetCode;

        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let contract = Name::from_str("cpumeter").unwrap();
        let alice = Name::from_str("alice").unwrap();
        let bob = Name::from_str("bob").unwrap();
        let alice_key = PrivateKey::random();

        for (name, key) in [
            ("cpumeter", &genesis_key),
            ("alice", &alice_key),
            ("bob", &genesis_key),
        ] {
            assert!(
                service
                    .admit_transaction(newaccount_tx_with_auth_key(
                        &genesis_key,
                        key,
                        name,
                        &chain_id
                    ))
                    .await
                    .unwrap()
            );
        }
        let _block = build_and_accept(&service, &mempool).await;

        // Deploy a contract that burns > 2x `min_transaction_cpu_usage` (100_000).
        let wat = r#"(module
            (import "env" "sha256" (func $sha256 (param i32 i32 i32)))
            (memory (export "memory") 1)
            (func (export "apply") (param i64 i64 i64)
                (local $i i32)
                (loop $l
                    (call $sha256 (i32.const 0) (i32.const 64) (i32.const 64))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $l (i32.lt_u (local.get $i) (i32.const 80)))
                )
            )
        )"#;
        let wasm = pulsevm_core::wat2wasm(wat).unwrap();
        let exp = TimePointSec::new(TimePoint::now().sec_since_epoch() + 60);
        let setcode_trx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(exp, 0, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![Action::new(
                    PULSE_NAME,
                    Name::from_str("setcode").unwrap(),
                    SetCode {
                        account: contract,
                        vm_type: 0,
                        vm_version: 0,
                        code: std::sync::Arc::new(wasm.into()),
                    }
                    .pack()
                    .unwrap(),
                    vec![PermissionLevel::new(
                        contract.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                )],
            ),
            vec![],
            vec![],
        )
        .sign(&genesis_key, &chain_id)
        .unwrap();
        assert!(
            service
                .admit_transaction(PackedTransaction::from_signed_transaction(setcode_trx).unwrap())
                .await
                .unwrap()
        );
        let _block = build_and_accept(&service, &mempool).await;

        let make_heavy_tx = |nonce: u16| {
            let trx = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(exp, nonce, 0, 0u32.into(), 0, 0u32.into()),
                    vec![],
                    vec![Action::new(
                        contract,
                        Name::from_str("work").unwrap(),
                        vec![],
                        vec![PermissionLevel::new(alice.as_u64(), ACTIVE_NAME.as_u64())],
                    )],
                ),
                vec![],
                vec![],
            )
            .sign(&alice_key, &chain_id)
            .unwrap();
            PackedTransaction::from_signed_transaction(trx).unwrap()
        };

        // Measure the exact execution CPU cost of one `work` tx via preflight.
        let (measured_cpu, min_cpu, alice_limit) = {
            let mut controller = service.controller.write().await;
            let mut db = controller.database();
            db.set_account_limits(bob.as_u64(), 8 * 1024, 1_000_000, 1_000_000)
                .unwrap();
            db.set_account_limits(alice.as_u64(), 8 * 1024, 1_000_000, 1)
                .unwrap();
            pulsevm_core::resource_limits::ResourceLimitsManager::process_account_limit_updates(
                &mut db,
            )
            .unwrap();
            let measured = controller
                .preflight_direct_for_mempool_with_usage(
                    &make_heavy_tx(0),
                    &TimePoint::now().into(),
                    None,
                )
                .unwrap();
            let (avail, _) =
                pulsevm_core::resource_limits::ResourceLimitsManager::get_account_cpu_limit(
                    &db,
                    &alice,
                    Some(pulsevm_constants::MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER),
                )
                .unwrap();
            let min_cpu = db.chain_config().unwrap().min_transaction_cpu_usage as u64;
            (measured, min_cpu, avail as u64)
        };
        assert!(measured_cpu > min_cpu * 2);

        let expected_fit = (alice_limit / measured_cpu) as usize;
        let min_cpu_fit = (alice_limit / min_cpu) as usize;
        assert!(expected_fit >= 1);
        assert!(min_cpu_fit > expected_fit);

        for i in 1..=expected_fit {
            assert!(
                service
                    .admit_transaction(make_heavy_tx(i as u16))
                    .await
                    .unwrap(),
            );
        }

        // The next push would pass a `min_cpu`-only reservation check, but
        // must be refused because queued measured CPU exhausts `alice`'s window.
        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/push_transaction",
            &push_body(&make_heavy_tx((expected_fit + 1) as u16)),
        )
        .await;
        assert_typed(code, &body, 500, 3_080_004, "tx_cpu_usage_exceeded");
    }

    // Paul, 2026-12-22: two concurrent pushes for the same near-limit payer both
    // read the same pre-insert queued usage and both passed, admitting more than
    // the window can execute. Admission is now serialized per payer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_pushes_for_one_payer_cannot_overfill_its_cpu_window() {
        use pulsevm_core::pulse_contract::SetCode;

        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let contract = Name::from_str("cpurace").unwrap();
        let alice = Name::from_str("alice").unwrap();
        let bob = Name::from_str("bob").unwrap();
        let alice_key = PrivateKey::random();

        for (name, key) in [
            ("cpurace", &genesis_key),
            ("alice", &alice_key),
            ("bob", &genesis_key),
        ] {
            assert!(
                service
                    .admit_transaction(newaccount_tx_with_auth_key(
                        &genesis_key,
                        key,
                        name,
                        &chain_id
                    ))
                    .await
                    .unwrap()
            );
        }
        let _block = build_and_accept(&service, &mempool).await;

        let wat = r#"(module
            (import "env" "sha256" (func $sha256 (param i32 i32 i32)))
            (memory (export "memory") 1)
            (func (export "apply") (param i64 i64 i64)
                (local $i i32)
                (loop $l
                    (call $sha256 (i32.const 0) (i32.const 64) (i32.const 64))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $l (i32.lt_u (local.get $i) (i32.const 12000)))
                )
            )
        )"#;
        let wasm = pulsevm_core::wat2wasm(wat).unwrap();
        let exp = TimePointSec::new(TimePoint::now().sec_since_epoch() + 60);
        let setcode_trx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(exp, 0, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![Action::new(
                    PULSE_NAME,
                    Name::from_str("setcode").unwrap(),
                    SetCode {
                        account: contract,
                        vm_type: 0,
                        vm_version: 0,
                        code: std::sync::Arc::new(wasm.into()),
                    }
                    .pack()
                    .unwrap(),
                    vec![PermissionLevel::new(
                        contract.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                )],
            ),
            vec![],
            vec![],
        )
        .sign(&genesis_key, &chain_id)
        .unwrap();
        assert!(
            service
                .admit_transaction(PackedTransaction::from_signed_transaction(setcode_trx).unwrap())
                .await
                .unwrap()
        );
        let _block = build_and_accept(&service, &mempool).await;

        let make_heavy_tx = |nonce: u16| {
            let trx = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(exp, nonce, 0, 0u32.into(), 0, 0u32.into()),
                    vec![],
                    vec![Action::new(
                        contract,
                        Name::from_str("work").unwrap(),
                        vec![],
                        vec![PermissionLevel::new(alice.as_u64(), ACTIVE_NAME.as_u64())],
                    )],
                ),
                vec![],
                vec![],
            )
            .sign(&alice_key, &chain_id)
            .unwrap();
            PackedTransaction::from_signed_transaction(trx).unwrap()
        };

        let (measured_cpu, alice_limit) = {
            let mut controller = service.controller.write().await;
            let mut db = controller.database();
            // Bob holds almost all the weight, so alice's window is a small,
            // finite share of the elastic limit rather than the whole of it.
            db.set_account_limits(bob.as_u64(), 8 * 1024, 1_000_000, 1_000_000)
                .unwrap();
            db.set_account_limits(alice.as_u64(), 8 * 1024, 1_000_000, 1)
                .unwrap();
            pulsevm_core::resource_limits::ResourceLimitsManager::process_account_limit_updates(
                &mut db,
            )
            .unwrap();
            let measured = controller
                .preflight_direct_for_mempool_with_usage(
                    &make_heavy_tx(0),
                    &TimePoint::now().into(),
                    None,
                )
                .unwrap();
            let (avail, _) =
                pulsevm_core::resource_limits::ResourceLimitsManager::get_account_cpu_limit(
                    &db,
                    &alice,
                    Some(pulsevm_constants::MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER),
                )
                .unwrap();
            (measured, avail as u64)
        };
        let expected_fit = (alice_limit / measured_cpu) as usize;
        assert!(expected_fit >= 1);
        assert!(expected_fit < 64);

        // Fire many pushes at once. Without the per-payer lock every one of them
        // reads an empty queued usage and passes.
        let attempts = expected_fit + 8;
        let mut pushes = Vec::new();
        for i in 0..attempts {
            let service = service.clone();
            let tx = make_heavy_tx((i + 1) as u16);
            pushes.push(tokio::spawn(
                async move { service.admit_transaction(tx).await },
            ));
        }
        let mut admitted = 0usize;
        for push in pushes {
            // A refusal is the expected outcome for the pushes that do not fit;
            // only a newly added transaction counts against the window.
            if matches!(push.await.unwrap(), Ok(true)) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, expected_fit);
    }

    // Paul, 2026-12-22: a malformed or unrecoverable signature is a property of
    // the bytes the sender supplied, so replaying the pool can never make it
    // recover. It must not trigger a pool scan.
    #[tokio::test]
    async fn unrecoverable_signature_push_does_not_replay_the_pool() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();

        // Fill the pool with unrelated traffic so a replay would be visible.
        for name in ["poola", "poolb", "poolc", "poold"] {
            let tx = newaccount_tx(&genesis_key, &genesis_key, name, &chain_id);
            assert!(service.admit_transaction(tx).await.unwrap());
        }
        assert_eq!(mempool.read().await.payer_pending_usage(0).tx_count, 0);

        // A well-formed `SIG_K1_` string whose payload is not a recoverable
        // signature: it parses as base58 with a valid checksum, so it survives
        // `pack_tx_compat`, and fails inside `recovered_authority_keys`.
        let bad_signature =
            "SIG_K1_111111111111111111111111111111111111111111111111111111111111111116uk5ne";
        let signed = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(
                    TimePointSec::new(TimePoint::now().sec_since_epoch() + 60),
                    0,
                    0,
                    0u32.into(),
                    0,
                    0u32.into(),
                ),
                vec![],
                vec![Action::new(
                    PULSE_NAME,
                    Name::from_str("newaccount").unwrap(),
                    vec![],
                    vec![PermissionLevel::new(
                        PULSE_NAME.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                )],
            ),
            vec![Signature::from_str(bad_signature).unwrap()],
            vec![],
        );
        let packed = PackedTransaction::from_signed_transaction(signed).unwrap();

        let error = service
            .admit_transaction(packed)
            .await
            .expect_err("an unrecoverable signature must be refused");
        assert!(
            !is_pool_recoverable_error(&error),
            "an unrecoverable signature must not be treated as pool-recoverable: {error}"
        );

        // The pool is untouched: no replay ran and nothing was admitted.
        assert_eq!(mempool.read().await.payer_pending_usage(0).tx_count, 0);
        assert!(mempool.read().await.has_transactions());
    }

    // Paul, 2026-12-22: a transaction deferred because the block ran out of CPU
    // used to be re-queued with `cpu_points = 0`, so the payer's measured
    // reservation decayed to the `min_transaction_cpu_usage` floor and a
    // follow-up push that could never fit was admitted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn block_full_deferral_preserves_the_payers_measured_cpu_reservation() {
        use pulsevm_core::pulse_contract::SetCode;

        // A block budget that fits one heavy transaction but not two.
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let contract = Name::from_str("cpufull").unwrap();
        let alice = Name::from_str("alice").unwrap();
        let bob = Name::from_str("bob").unwrap();
        let alice_key = PrivateKey::random();

        for (name, key) in [
            ("cpufull", &genesis_key),
            ("alice", &alice_key),
            ("bob", &genesis_key),
        ] {
            assert!(
                service
                    .admit_transaction(newaccount_tx_with_auth_key(
                        &genesis_key,
                        key,
                        name,
                        &chain_id
                    ))
                    .await
                    .unwrap()
            );
        }
        let _block = build_and_accept(&service, &mempool).await;

        let wat = r#"(module
            (import "env" "sha256" (func $sha256 (param i32 i32 i32)))
            (memory (export "memory") 1)
            (func (export "apply") (param i64 i64 i64)
                (local $i i32)
                (loop $l
                    (call $sha256 (i32.const 0) (i32.const 64) (i32.const 64))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $l (i32.lt_u (local.get $i) (i32.const 80)))
                )
            )
        )"#;
        let wasm = pulsevm_core::wat2wasm(wat).unwrap();
        let exp = TimePointSec::new(TimePoint::now().sec_since_epoch() + 60);
        let setcode_trx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(exp, 0, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![Action::new(
                    PULSE_NAME,
                    Name::from_str("setcode").unwrap(),
                    SetCode {
                        account: contract,
                        vm_type: 0,
                        vm_version: 0,
                        code: std::sync::Arc::new(wasm.into()),
                    }
                    .pack()
                    .unwrap(),
                    vec![PermissionLevel::new(
                        contract.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                )],
            ),
            vec![],
            vec![],
        )
        .sign(&genesis_key, &chain_id)
        .unwrap();
        assert!(
            service
                .admit_transaction(PackedTransaction::from_signed_transaction(setcode_trx).unwrap())
                .await
                .unwrap()
        );
        let _block = build_and_accept(&service, &mempool).await;

        let make_heavy_tx = |nonce: u16| {
            let trx = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(exp, nonce, 0, 0u32.into(), 0, 0u32.into()),
                    vec![],
                    vec![Action::new(
                        contract,
                        Name::from_str("work").unwrap(),
                        vec![],
                        vec![PermissionLevel::new(alice.as_u64(), ACTIVE_NAME.as_u64())],
                    )],
                ),
                vec![],
                vec![],
            )
            .sign(&alice_key, &chain_id)
            .unwrap();
            PackedTransaction::from_signed_transaction(trx).unwrap()
        };

        // Give alice a window that fits exactly two heavy transactions.
        let (measured_cpu, alice_limit) = {
            let mut controller = service.controller.write().await;
            let mut db = controller.database();
            db.set_account_limits(bob.as_u64(), 8 * 1024, 1_000_000, 600_000_000)
                .unwrap();
            db.set_account_limits(alice.as_u64(), 8 * 1024, 1_000_000, 1)
                .unwrap();
            pulsevm_core::resource_limits::ResourceLimitsManager::process_account_limit_updates(
                &mut db,
            )
            .unwrap();
            let measured = controller
                .preflight_direct_for_mempool_with_usage(
                    &make_heavy_tx(0),
                    &TimePoint::now().into(),
                    None,
                )
                .unwrap();
            let (avail, _) =
                pulsevm_core::resource_limits::ResourceLimitsManager::get_account_cpu_limit(
                    &db,
                    &alice,
                    Some(pulsevm_constants::MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER),
                )
                .unwrap();
            (measured, avail as u64)
        };
        let expected_fit = (alice_limit / measured_cpu) as usize;
        assert!(expected_fit >= 2);

        // Shrink the block's CPU budget to one heavy transaction plus a little
        // headroom, so the second one is deferred rather than executed.
        {
            let controller = service.controller.write().await;
            let mut db = controller.database();
            let config = db.chain_config().unwrap();
            let mut shrunk = config.clone();
            shrunk.max_block_cpu_usage = (measured_cpu * 3 / 2) as u32;
            db.set_global_properties(&shrunk).unwrap();
            let cpu = pulsevm_core::ElasticLimitParameters::new(
                pulsevm_core::config::eos_percent(
                    shrunk.max_block_cpu_usage as u64,
                    shrunk.target_block_cpu_usage_pct,
                ),
                shrunk.max_block_cpu_usage as u64,
                60_000 / 500,
                pulsevm_constants::MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER,
                pulsevm_core::utils::make_ratio(99, 100),
                pulsevm_core::utils::make_ratio(1000, 999),
            );
            let net = pulsevm_core::ElasticLimitParameters::new(
                pulsevm_core::config::eos_percent(
                    shrunk.max_block_net_usage as u64,
                    shrunk.target_block_net_usage_pct,
                ),
                shrunk.max_block_net_usage as u64,
                60_000 / 500,
                pulsevm_constants::MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER,
                pulsevm_core::utils::make_ratio(99, 100),
                pulsevm_core::utils::make_ratio(1000, 999),
            );
            pulsevm_core::resource_limits::ResourceLimitsManager::set_block_parameters(
                &mut db, &cpu, &net,
            )
            .unwrap();
        }

        // Admit two heavy transactions, then build a block. The block budget
        // fits only one, so the second is deferred.
        assert!(service.admit_transaction(make_heavy_tx(1)).await.unwrap());
        assert!(service.admit_transaction(make_heavy_tx(2)).await.unwrap());
        let built = service.build_block().await.unwrap();
        assert_eq!(
            built.transactions.len(),
            1,
            "the small block budget must defer the second transaction"
        );

        // The deferred transaction must still reserve its measured CPU, so a
        // follow-up push that would exceed the window is refused.
        let usage = mempool.read().await.payer_pending_usage(alice.as_u64());
        assert_eq!(usage.tx_count, 1);
        assert_eq!(
            usage.cpu_points, measured_cpu,
            "the deferred transaction must keep its measured CPU reservation"
        );
        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/push_transaction",
            &push_body(&make_heavy_tx(3)),
        )
        .await;
        assert_typed(code, &body, 500, 3_080_004, "tx_cpu_usage_exceeded");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelled_build_block_after_execution_restores_included_transactions() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let queued = newaccount_tx(&genesis_key, &genesis_key, "cancelinc", &chain_id);
        assert!(service.admit_transaction(queued.clone()).await.unwrap());

        // Hold the controller lock so `build_block` detaches the batch first,
        // then acquire the mempool read lock before releasing the controller
        // lock so `build_block` executes `build_block_with_outcomes_sync` and
        // parks at `restore_batch`'s `self.mempool.write().await`.
        let controller_guard = service.controller.write().await;
        let producer = service.clone();
        let mut build = tokio::spawn(async move { producer.build_block().await });
        wait_for_batch_detach(&mempool).await;

        let mempool_blocker = mempool.read().await;
        drop(controller_guard);

        tokio::time::timeout(Duration::from_secs(2), async {
            while service.controller.try_write().is_err() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("build_block must release controller lock after building block");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !build.is_finished(),
            "build_block should be parked on restore_batch"
        );

        // Abort `build_block` before it can return the built block, then
        // release `mempool_blocker` so `BuiltBlockRollbackGuard::drop` runs.
        build.abort();
        let _ = (&mut build).await;
        drop(mempool_blocker);

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if mempool.read().await.has_transactions() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelling build_block at restore_batch must restore included txs");

        let rebuilt = service.build_block().await.unwrap();
        assert_eq!(rebuilt.transactions.len(), 1);
        assert_eq!(rebuilt.transactions[0].transaction_id(), queued.id());
    }

    // Paul, 2026-12-26: names shorter than 12 characters have zero low bits, so
    // raw `payer % 64` collapsed nearly every account into shard 0.
    #[test]
    fn payer_admission_shards_distribute_short_names() {
        let shards: std::collections::HashSet<usize> = [
            "eosio",
            "alice",
            "bob",
            "protonnz",
            "eosio.token",
            "pulse",
            "funder",
            "charlie",
        ]
        .into_iter()
        .map(|s| payer_admission_shard(Name::from_str(s).unwrap().as_u64()))
        .collect();
        assert!(
            shards.len() >= 4,
            "short names must distribute across shards, got {shards:?}"
        );
    }

    // Paul, 2026-12-30, finding 2.5: a pre-execution auth/account failure is
    // only worth replaying when a pooled mutation targets the account the error
    // names. A pooled mutation that creates a *different* account must not be
    // treated as relevant, or a validly signed no-op naming a busy creator
    // replays 64 unrelated `newaccount`s.
    //
    // The push below is signed by the wrong key, so it fails authorization for
    // `pulse`. The pool holds a `newaccount` that creates `otheracct` — a
    // mutation, but not one that can cure `pulse`'s signature. The push must be
    // refused, and the pooled transaction must be untouched.
    #[tokio::test]
    async fn wrong_signature_push_does_not_replay_unrelated_pooled_newaccount() {
        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();

        // A pooled `updateauth` on `pulse` itself: a mutation that the
        // permissive gate would treat as relevant to a `pulse` authorization
        // failure, but that cannot cure a wrong signature.
        let create = {
            use pulsevm_core::pulse_contract::UpdateAuth;
            let auth = pulsevm_core::authority::Authority::new(
                1,
                vec![pulsevm_core::authority::KeyWeight::new(
                    genesis_key.get_public_key().into_k1(),
                    1,
                )],
                vec![],
                vec![],
            );
            let trx = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(
                        TimePointSec::new(TimePoint::now().sec_since_epoch() + 600),
                        0,
                        0,
                        0u32.into(),
                        0,
                        0u32.into(),
                    ),
                    vec![],
                    vec![Action::new(
                        PULSE_NAME,
                        Name::from_str("updateauth").unwrap(),
                        UpdateAuth {
                            account: PULSE_NAME,
                            permission: ACTIVE_NAME,
                            parent: OWNER_NAME,
                            auth,
                        }
                        .pack()
                        .unwrap(),
                        vec![PermissionLevel::new(
                            PULSE_NAME.as_u64(),
                            OWNER_NAME.as_u64(),
                        )],
                    )],
                ),
                vec![],
                vec![],
            )
            .sign(&genesis_key, &chain_id)
            .unwrap();
            PackedTransaction::from_signed_transaction(trx).unwrap()
        };
        assert!(service.admit_transaction(create.clone()).await.unwrap());
        let pulse = PULSE_NAME.as_u64();
        let pooled_before = mempool.read().await.payer_pending_usage(pulse).tx_count;
        assert_eq!(pooled_before, 1);

        // Signed by the wrong key: authorization for `pulse` fails, and the
        // pooled mutation targets `otheracct`, not `pulse`.
        let wrong_key = PrivateKey::random();
        let bad_sig = newaccount_tx(&genesis_key, &wrong_key, "badsig2", &chain_id);
        let replays_before = service.admission_metrics().pool_replays;
        let error = service
            .admit_transaction(bad_sig)
            .await
            .expect_err("wrong-signature push must be refused");
        assert!(matches!(error, ChainError::AuthorizationError(_)));
        assert_eq!(
            service.admission_metrics().pool_replays,
            replays_before,
            "a mutation that cannot cure the signature must not trigger a pool replay"
        );

        // The pooled transaction is untouched and nothing was admitted.
        assert_eq!(
            mempool.read().await.payer_pending_usage(pulse).tx_count,
            pooled_before
        );
        assert!(mempool.read().await.contains(create.id()));
    }

    #[tokio::test]
    async fn recent_included_statuses_survive_controller_restart() {
        let (service, mempool, genesis_key, chain_id, temp) = service_with_genesis();
        let tx = newaccount_tx(&genesis_key, &genesis_key, "persisted", &chain_id);
        let tx_id = *tx.id();
        assert!(service.admit_transaction(tx).await.unwrap());
        let block = build_and_accept(&service, &mempool).await;
        let block_num = block.block_num();
        assert_eq!(
            service
                .get_transaction_status_compat(tx_id)
                .await
                .unwrap()
                .status,
            TransactionStatus::Included
        );
        drop(mempool);
        {
            service.controller.write().await.shutdown().unwrap();
        }
        drop(service);

        // Re-open the persisted controller from disk and seed a fresh RpcService.
        let mut reopened = Controller::new();
        let config_bytes = json!({
            "producer_name": "pulse",
            "producer_key": genesis_key.to_string(),
        })
        .to_string()
        .into_bytes();
        reopened
            .initialize_with_protocol_upgrades(
                &chain_id,
                &config_bytes,
                &genesis_bytes(&genesis_key),
                &[],
                temp.path().to_str().unwrap(),
            )
            .unwrap();
        let fresh_service = RpcService::new(
            Arc::new(RwLock::new(Mempool::new())),
            Arc::new(RwLock::new(reopened)),
            Arc::new(RwLock::new(NetworkManager::new())),
        );
        {
            let ctrl = fresh_service.controller.read().await;
            fresh_service.seed_statuses_from_controller(&ctrl);
        }
        let status = fresh_service
            .get_transaction_status_compat(tx_id)
            .await
            .unwrap();
        assert_eq!(status.status, TransactionStatus::Included);
        assert_eq!(status.block_num, Some(block_num));
    }

    // Paul, 2026-12-26: when ONLY_BILL_FIRST_AUTHORIZER is not active, a queued
    // transaction whose second authorizer is `alice` must count toward `alice`'s
    // pending resource window on subsequent admissions.
    #[tokio::test]
    async fn multi_authorizer_reserves_queued_usage_for_all_billed_authorizers() {
        use pulsevm_core::pulse_contract::SetCode;

        let (service, mempool, genesis_key, chain_id, _temp) = service_with_genesis();
        let contract = Name::from_str("multiauthcpu").unwrap();
        let alice = Name::from_str("alice").unwrap();
        let bob = Name::from_str("bob").unwrap();
        let alice_key = PrivateKey::random();
        let bob_key = PrivateKey::random();

        for (name, key) in [
            ("multiauthcpu", &genesis_key),
            ("alice", &alice_key),
            ("bob", &bob_key),
        ] {
            assert!(
                service
                    .admit_transaction(newaccount_tx_with_auth_key(
                        &genesis_key,
                        key,
                        name,
                        &chain_id
                    ))
                    .await
                    .unwrap()
            );
        }
        let _block = build_and_accept(&service, &mempool).await;

        let wat = r#"(module
            (import "env" "sha256" (func $sha256 (param i32 i32 i32)))
            (memory (export "memory") 1)
            (func (export "apply") (param i64 i64 i64)
                (local $i i32)
                (loop $l
                    (call $sha256 (i32.const 0) (i32.const 64) (i32.const 64))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $l (i32.lt_u (local.get $i) (i32.const 12000)))
                )
            )
        )"#;
        let wasm = pulsevm_core::wat2wasm(wat).unwrap();
        let exp = TimePointSec::new(TimePoint::now().sec_since_epoch() + 60);
        let setcode_trx = SignedTransaction::new(
            Transaction::new(
                TransactionHeader::new(exp, 0, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![Action::new(
                    PULSE_NAME,
                    Name::from_str("setcode").unwrap(),
                    SetCode {
                        account: contract,
                        vm_type: 0,
                        vm_version: 0,
                        code: std::sync::Arc::new(wasm.into()),
                    }
                    .pack()
                    .unwrap(),
                    vec![PermissionLevel::new(
                        contract.as_u64(),
                        ACTIVE_NAME.as_u64(),
                    )],
                )],
            ),
            vec![],
            vec![],
        )
        .sign(&genesis_key, &chain_id)
        .unwrap();
        assert!(
            service
                .admit_transaction(PackedTransaction::from_signed_transaction(setcode_trx).unwrap())
                .await
                .unwrap()
        );
        let _block = build_and_accept(&service, &mempool).await;

        let make_dual_tx = |nonce: u16| {
            let trx = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(exp, nonce, 0, 0u32.into(), 0, 0u32.into()),
                    vec![],
                    vec![Action::new(
                        contract,
                        Name::from_str("work").unwrap(),
                        vec![],
                        vec![
                            PermissionLevel::new(bob.as_u64(), ACTIVE_NAME.as_u64()),
                            PermissionLevel::new(alice.as_u64(), ACTIVE_NAME.as_u64()),
                        ],
                    )],
                ),
                vec![],
                vec![],
            )
            .sign(&bob_key, &chain_id)
            .unwrap()
            .sign(&alice_key, &chain_id)
            .unwrap();
            PackedTransaction::from_signed_transaction(trx).unwrap()
        };

        let make_alice_tx = |nonce: u16| {
            let trx = SignedTransaction::new(
                Transaction::new(
                    TransactionHeader::new(exp, nonce, 0, 0u32.into(), 0, 0u32.into()),
                    vec![],
                    vec![Action::new(
                        contract,
                        Name::from_str("work").unwrap(),
                        vec![],
                        vec![PermissionLevel::new(alice.as_u64(), ACTIVE_NAME.as_u64())],
                    )],
                ),
                vec![],
                vec![],
            )
            .sign(&alice_key, &chain_id)
            .unwrap();
            PackedTransaction::from_signed_transaction(trx).unwrap()
        };

        // Give bob ample CPU and alice enough CPU for only one heavy tx.
        let (measured_cpu, alice_limit) = {
            let mut controller = service.controller.write().await;
            let mut db = controller.database();
            db.set_account_limits(bob.as_u64(), 8 * 1024, 1_000_000, 1_000_000)
                .unwrap();
            db.set_account_limits(alice.as_u64(), 8 * 1024, 1_000_000, 1)
                .unwrap();
            pulsevm_core::resource_limits::ResourceLimitsManager::process_account_limit_updates(
                &mut db,
            )
            .unwrap();
            let measured = controller
                .preflight_direct_for_mempool_with_usage(
                    &make_dual_tx(0),
                    &TimePoint::now().into(),
                    None,
                )
                .unwrap();
            let (avail, _) =
                pulsevm_core::resource_limits::ResourceLimitsManager::get_account_cpu_limit(
                    &db,
                    &alice,
                    Some(pulsevm_constants::MAXIMUM_ELASTIC_RESOURCE_MULTIPLIER),
                )
                .unwrap();
            (measured, avail as u64)
        };
        let expected_fit = (alice_limit / measured_cpu) as usize;
        assert!(expected_fit >= 1);

        for i in 1..=expected_fit {
            assert!(
                service
                    .admit_transaction(make_dual_tx(i as u16))
                    .await
                    .unwrap()
            );
        }

        // Now alice's CPU window is exhausted by the queued transactions where
        // bob was first authorizer and alice was second authorizer.
        let (code, body) = nodeos_response(
            &service,
            "/v1/chain/push_transaction",
            &push_body(&make_alice_tx((expected_fit + 1) as u16)),
        )
        .await;
        assert_typed(code, &body, 500, 3_080_004, "tx_cpu_usage_exceeded");
    }

    // Paul, 2026-12-26: an unrecoverable signature payload sent to
    // `send_transaction2` must return HTTP 500 even with
    // `return_failure_trace: true`.
    #[tokio::test]
    async fn send_transaction2_rejects_unrecoverable_signature_with_500() {
        let (service, _mempool, _genesis_key, _chain_id, _temp) = service_with_genesis();
        let bad_signature =
            "SIG_K1_111111111111111111111111111111111111111111111111111111111111111116uk5ne";
        let unsigned = Transaction::new(
            TransactionHeader::new(
                TimePointSec::new(TimePoint::now().sec_since_epoch() + 60),
                0,
                0,
                0u32.into(),
                0,
                0u32.into(),
            ),
            vec![],
            vec![Action::new(
                PULSE_NAME,
                Name::from_str("newaccount").unwrap(),
                vec![],
                vec![PermissionLevel::new(
                    PULSE_NAME.as_u64(),
                    ACTIVE_NAME.as_u64(),
                )],
            )],
        );
        let packed = PackedTransaction::from_signed_transaction(SignedTransaction::new(
            unsigned,
            vec![Signature::from_str(bad_signature).unwrap()],
            vec![],
        ))
        .unwrap();
        let body = format!(
            r#"{{"return_failure_trace":true,"transaction":{}}}"#,
            push_body(&packed)
        );
        let (code, resp) = nodeos_response(&service, "/v1/chain/send_transaction2", &body).await;
        assert_typed(code, &resp, 500, 3_040_000, "transaction_exception");
    }
}
