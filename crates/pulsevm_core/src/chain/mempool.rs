use std::{
    collections::{
        BTreeMap,
        BTreeSet,
        HashMap,
        HashSet,
        VecDeque,
    },
    sync::Arc,
    time::{
        Duration,
        Instant,
    },
};

use crate::chain::{
    id::Id,
    time::{
        TimePoint,
        TimePointSec,
    },
    transaction::PackedTransaction,
};

const SYSTEM_AND_TOKEN_CONTRACTS: [u64; 4] = [
    pulsevm_name_macro::name!("eosio"),
    pulsevm_name_macro::name!("pulse"),
    pulsevm_name_macro::name!("eosio.token"),
    pulsevm_name_macro::name!("pulse.token"),
];

const ACCOUNT_OR_AUTH_MUTATIONS: [u64; 5] = [
    pulsevm_name_macro::name!("newaccount"),
    pulsevm_name_macro::name!("updateauth"),
    pulsevm_name_macro::name!("deleteauth"),
    pulsevm_name_macro::name!("linkauth"),
    pulsevm_name_macro::name!("unlinkauth"),
];

/// The system accounts recognized when the mempool has not been told the
/// chain's configured one. `eosio` is the imported-XPR system account and
/// `pulse` is PulseVM's default; a chain configured with any other
/// `system_account` must call [`Mempool::set_system_account`] so its
/// `newaccount` / `updateauth` / ... actions are still recognized.
pub const DEFAULT_SYSTEM_ACCOUNTS: [u64; 2] = [
    pulsevm_name_macro::name!("eosio"),
    pulsevm_name_macro::name!("pulse"),
];

/// Upper bound on the number of preflight keys one transaction may contribute.
/// The key index is a dependency hint, not a consensus input, so a transaction
/// that names more accounts than this simply stops contributing new keys: it
/// can still be matched by the keys already collected. This bounds both the
/// per-transaction extraction cost and the index growth a single push can
/// cause (Paul, 2026-12-30, finding 2.1).
const MAX_PREFLIGHT_KEYS_PER_TRANSACTION: usize = 64;

/// Scan budget for the account/authority-mutation priority pass. It is
/// independent of `max_scan` so a pool full of ordinary transfers cannot starve
/// it (Paul, 2026-12-30, finding 2.4).
const MAX_PREFLIGHT_MUTATION_SCAN: usize = 2_048;

/// The leading window of action data scanned for account names. Only 8-byte
/// aligned offsets are read (see [`extract_action_data_names`]), so this is a
/// bound on how far into a payload names are looked for, not a sliding window.
const DATA_SCAN_BYTES: usize = 512;

const ACTION_TRANSFER: u64 = pulsevm_name_macro::name!("transfer");
const ACTION_NEWACCOUNT: u64 = pulsevm_name_macro::name!("newaccount");
const ACTION_OPEN: u64 = pulsevm_name_macro::name!("open");

#[derive(Debug, Clone)]
pub enum MempoolError {
    InternalError(String),
    /// The pool holds `MAX_MEMPOOL_SIZE` transactions (live plus detached).
    Full,
}

impl std::fmt::Display for MempoolError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MempoolError::InternalError(msg) => write!(f, "internal error: {}", msg),
            MempoolError::Full => write!(f, "mempool is full ({} transactions)", MAX_MEMPOOL_SIZE),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PendingPayerUsage {
    pub tx_count: usize,
    /// Transactions whose CPU cost was never measured (a deferred or
    /// block-full transaction re-queued without its preflight cost). They still
    /// reserve at least `min_transaction_cpu_usage` each, so a pool that mixes
    /// measured and unmeasured entries must not let the measured total hide
    /// them.
    pub unmeasured_cpu_tx_count: usize,
    pub unprunable_bytes: u64,
    pub prunable_bytes: u64,
    pub cpu_points: u64,
}

impl PendingPayerUsage {
    fn add(&mut self, unprunable: u64, prunable: u64, cpu_points: u64) {
        self.tx_count = self.tx_count.saturating_add(1);
        if cpu_points == 0 {
            self.unmeasured_cpu_tx_count = self.unmeasured_cpu_tx_count.saturating_add(1);
        }
        self.unprunable_bytes = self.unprunable_bytes.saturating_add(unprunable);
        self.prunable_bytes = self.prunable_bytes.saturating_add(prunable);
        self.cpu_points = self.cpu_points.saturating_add(cpu_points);
    }

    fn sub(&mut self, unprunable: u64, prunable: u64, cpu_points: u64) {
        self.tx_count = self.tx_count.saturating_sub(1);
        if cpu_points == 0 {
            self.unmeasured_cpu_tx_count = self.unmeasured_cpu_tx_count.saturating_sub(1);
        }
        self.unprunable_bytes = self.unprunable_bytes.saturating_sub(unprunable);
        self.prunable_bytes = self.prunable_bytes.saturating_sub(prunable);
        self.cpu_points = self.cpu_points.saturating_sub(cpu_points);
    }

    /// The CPU this payer's queued transactions reserve: the measured total
    /// plus `min_cpu` for every entry whose cost was never measured, and never
    /// less than `min_cpu` per queued transaction. A pool holding one measured
    /// heavy transaction and one zero-costed deferred transaction therefore
    /// reserves `measured + min_cpu`, not just `measured`.
    pub fn queued_cpu_points(&self, min_cpu: u64) -> u64 {
        self.cpu_points
            .saturating_add((self.unmeasured_cpu_tx_count as u64).saturating_mul(min_cpu))
            .max((self.tx_count as u64).saturating_mul(min_cpu))
    }
}

#[derive(Clone)]
struct EntryMeta {
    seq: i64,
    tx: Arc<PackedTransaction>,
    keys: Vec<u64>,
    mutates_account_or_auth: bool,
    /// Every account a system-account `newaccount` / `updateauth` / ... action
    /// creates or changes. Indexing all of them (not just a single target) keeps
    /// a transaction with two mutations reachable from either one.
    mutation_targets: Vec<u64>,
    /// Whether ONLY_BILL_FIRST_AUTHORIZER was active when this entry was
    /// admitted. Requeue and index rebuilds must reproduce the same payer set,
    /// or a second authorizer's window is reduced by a transaction it will not
    /// pay for (Paul, 2026-12-30, 2.6).
    only_bill_first: bool,
    payers: Vec<u64>,
    unprunable_bytes: u64,
    prunable_bytes: u64,
    cpu_points: u64,
}

#[derive(Clone)]
struct DetachedBatchSnapshot {
    batch_id: u64,
    transactions_list: VecDeque<Arc<PackedTransaction>>,
    meta_by_id: HashMap<Id, EntryMeta>,
    key_index: HashMap<u64, BTreeSet<(i64, [u8; 32])>>,
    /// Index of only the account/authority-mutation entries, keyed by the
    /// account they create or change. Keeps the priority pass from scanning
    /// ordinary transfers (Paul, 2026-12-30, finding 2.4).
    mutation_index: HashMap<u64, BTreeSet<(i64, [u8; 32])>>,
    payer_pending: HashMap<u64, PendingPayerUsage>,
    account_or_auth_mutation_count: usize,
}

/// Whether `raw` could be an Antelope account name.
///
/// Every `u64` decodes to a syntactically valid name (the alphabet is
/// exhaustive over the 5-bit character space), so no check can tell a real
/// account from arbitrary text: `"https://"` and `"example."` both decode to
/// valid-looking names. The only cheap filter is the top 5 bits, which are
/// always non-zero for a name (the first character is `[a-z1-5]`) and reject
/// small integers, amounts and flags.
///
/// Because text cannot be excluded by validation, the scan below is limited to
/// aligned offsets and a small key cap, and the index is only a dependency
/// hint: a false match costs a bounded replay, never correctness (Paul,
/// 2026-12-30, finding 2.2).
fn is_valid_account_name(raw: u64) -> bool {
    raw != 0 && (raw >> 59) != 0
}

fn push_preflight_key(keys: &mut Vec<u64>, raw: u64) {
    if keys.len() >= MAX_PREFLIGHT_KEYS_PER_TRANSACTION {
        return;
    }
    if is_valid_account_name(raw)
        && !SYSTEM_AND_TOKEN_CONTRACTS.contains(&raw)
        && !keys.contains(&raw)
    {
        keys.push(raw);
    }
}

/// Collect candidate account names from the leading `DATA_SCAN_BYTES` window of
/// `data`, reading only 8-byte aligned offsets.
///
/// Aligned offsets are what keeps unrelated actions from being bucketed
/// together: a sliding window over arbitrary bytes matches asset symbols,
/// producer names and URL text, so 100 unrelated `delegatebw` or `voteproducer`
/// actions all matched each other (Paul, 2026-12-30, finding 2.2). Reading
/// aligned offsets and capping the key count keeps the index small and the
/// extraction bounded.
///
/// `transfer` and `open` are pinned to their fixed name offsets so memo text
/// inside a transfer cannot index unrelated accounts.
fn extract_action_data_names(action_name: u64, data: &[u8], keys: &mut Vec<u64>) {
    let read_u64 = |offset: usize| -> Option<u64> {
        data.get(offset..offset + 8)
            .and_then(|slice| slice.try_into().ok())
            .map(u64::from_le_bytes)
    };
    if action_name == ACTION_TRANSFER {
        if let Some(from) = read_u64(0) {
            push_preflight_key(keys, from);
        }
        if let Some(to) = read_u64(8) {
            push_preflight_key(keys, to);
        }
        return;
    }
    if action_name == ACTION_OPEN {
        if let Some(owner) = read_u64(0) {
            push_preflight_key(keys, owner);
        }
        if let Some(ram_payer) = read_u64(16) {
            push_preflight_key(keys, ram_payer);
        }
        return;
    }
    let limit = data.len().min(DATA_SCAN_BYTES);
    let mut offset = 0;
    while offset + 8 <= limit && keys.len() < MAX_PREFLIGHT_KEYS_PER_TRANSACTION {
        if let Some(raw) = read_u64(offset) {
            push_preflight_key(keys, raw);
        }
        offset += 8;
    }
}

fn unique_authorizers(packed: &PackedTransaction) -> Vec<u64> {
    let mut payers = Vec::new();
    for action in &packed.get_transaction().actions {
        for auth in action.authorization() {
            let actor = auth.actor();
            if !payers.contains(&actor) {
                payers.push(actor);
            }
        }
    }
    payers
}

/// Whether `action` is a real account/authority mutation: one of
/// `ACCOUNT_OR_AUTH_MUTATIONS` on the chain's system account.
///
/// An action merely *named* `updateauth` on any other contract is not an
/// authority change, so it must not be indexed as one (Paul, 2026-12-30:
/// `attackr::updateauth` with victim names in its data was flagged as a
/// mutation and starved the real dependency).
fn is_account_or_auth_mutation(
    action: &crate::chain::transaction::Action,
    system_account: u64,
) -> bool {
    action.account().as_u64() == system_account
        && ACCOUNT_OR_AUTH_MUTATIONS.contains(&action.name().as_u64())
}

pub fn extract_preflight_keys(packed: &PackedTransaction, system_account: u64) -> (Vec<u64>, bool) {
    let trx = packed.get_transaction();
    let mut keys = Vec::with_capacity(8);
    let mut mutates_account_or_auth = false;
    // Collect contracts and authorizers for every action first, then the names
    // found in action data. Data names are the speculative part of the index,
    // so they must not consume the key budget before the authorizers that a
    // dependent transaction actually needs (Paul, 2026-12-30, finding 3).
    for action in &trx.actions {
        let action_name = action.name().as_u64();
        // Token `transfer`/`open` and system actions share one contract across
        // unrelated users: indexing the contract name for those would bucket
        // unrelated transfers on any custom token contract together and hit the
        // 64-match replay cap, just as indexing `eosio.token` once did.
        if !matches!(action_name, ACTION_TRANSFER | ACTION_OPEN) {
            push_preflight_key(&mut keys, action.account().as_u64());
        }
        if is_account_or_auth_mutation(action, system_account) {
            mutates_account_or_auth = true;
        }
        for auth in action.authorization() {
            push_preflight_key(&mut keys, auth.actor());
        }
    }
    for action in &trx.context_free_actions {
        push_preflight_key(&mut keys, action.account().as_u64());
    }
    for action in &trx.actions {
        extract_action_data_names(action.name().as_u64(), &action.data(), &mut keys);
    }
    (keys, mutates_account_or_auth)
}

pub fn transaction_contains_account_or_auth_mutation(
    packed: &PackedTransaction,
    system_account: u64,
) -> bool {
    packed
        .get_transaction()
        .actions
        .iter()
        .any(|action| is_account_or_auth_mutation(action, system_account))
}

/// Target account (`u64`) created or whose authority is mutated by `action`,
/// when `action` is a system-account `ACCOUNT_OR_AUTH_MUTATIONS` action.
/// - `newaccount(creator, name, ...)` -> `name` (offset 8)
/// - `updateauth` / `deleteauth` / `linkauth` / `unlinkauth` -> `account` (offset 0)
fn action_account_or_auth_mutation_target(action_name: u64, data: &[u8]) -> Option<u64> {
    let offset = if action_name == ACTION_NEWACCOUNT {
        8
    } else if ACCOUNT_OR_AUTH_MUTATIONS.contains(&action_name) {
        0
    } else {
        return None;
    };
    data.get(offset..offset + 8)
        .and_then(|slice| slice.try_into().ok())
        .map(u64::from_le_bytes)
}

/// Every account a transaction's system-account authority mutations create or
/// change. Indexing all of them keeps a transaction with two mutations
/// reachable from either one.
fn transaction_mutation_targets(packed: &PackedTransaction, system_account: u64) -> Vec<u64> {
    let mut targets = Vec::new();
    for action in &packed.get_transaction().actions {
        if !is_account_or_auth_mutation(action, system_account) {
            continue;
        }
        if let Some(next) =
            action_account_or_auth_mutation_target(action.name().as_u64(), &action.data())
            && !targets.contains(&next)
        {
            targets.push(next);
        }
    }
    targets
}

/// Whether `packed` creates or mutates authority for `target_account` (or, if
/// `target_account` is `None`, contains any account/authority mutation).
pub fn transaction_mutates_account_or_auth_for(
    packed: &PackedTransaction,
    target_account: Option<u64>,
    system_account: u64,
) -> bool {
    packed.get_transaction().actions.iter().any(|action| {
        if !is_account_or_auth_mutation(action, system_account) {
            return false;
        }
        match target_account {
            Some(target) => {
                action_account_or_auth_mutation_target(action.name().as_u64(), &action.data())
                    == Some(target)
            }
            None => true,
        }
    })
}

pub struct Mempool {
    transactions_list: VecDeque<Arc<PackedTransaction>>,
    transactions_map: HashSet<Id>,
    // Ids currently owned by a detached build/verification batch. Reservations
    // keep the configured bound and duplicate suppression in force while the
    // batch executes outside this mempool's async lock.
    reserved_ids: HashSet<Id>,
    // The local removal deadline for each transaction. It is the earlier of
    // the signed expiration and the first-seen time plus the local TTL.
    expiration_by_id: HashMap<Id, u32>,
    // Counted by deadline so checking for due entries and removing a
    // transaction during block building are both cheap even when many entries
    // share the same five-minute deadline.
    expiration_counts: BTreeMap<u32, usize>,
    // Transactions that failed execution against unchanged state, and the
    // block height before which they must not be retried. A transaction that
    // fails after admission used to be re-executed on every block for its whole
    // lifetime (Paul, 2026-12-16: 250-305 attempts for one transaction, and a
    // tenfold block rate for ten minutes). Backing off bounds that work without
    // dropping the transaction: it stays pooled and is retried once the chain
    // has moved on, which is when the state it depends on may have changed.
    retry_not_before: HashMap<Id, u32>,
    // Consecutive failed attempts per transaction, used to size the next
    // backoff. Cleared with the deadline.
    retry_failures: HashMap<Id, u32>,
    // Per-entry metadata and inverted key index for O(1) preflight dependency
    // matching without scanning unrelated pooled traffic.
    meta_by_id: HashMap<Id, EntryMeta>,
    key_index: HashMap<u64, BTreeSet<(i64, [u8; 32])>>,
    mutation_index: HashMap<u64, BTreeSet<(i64, [u8; 32])>>,
    payer_pending: HashMap<u64, PendingPayerUsage>,
    account_or_auth_mutation_count: usize,
    /// The chain's system account, whose `newaccount` / `updateauth` / ...
    /// actions are the only real authority mutations. Defaults to the two
    /// well-known names until [`Mempool::set_system_account`] is called.
    system_account: u64,
    front_seq: i64,
    back_seq: i64,
    // Monotonic id for detached batches so `transactions()` can include in-flight
    // batches in execution order while `finish_batch` removes only its own.
    next_batch_id: u64,
    detached_batches: Vec<DetachedBatchSnapshot>,
}

/// Transactions detached from the live pool for block construction or
/// verification. `reservations` remains in the live pool until this batch is
/// finished, so concurrent admission cannot overfill the pool or re-admit an
/// in-flight transaction.
pub struct MempoolBatch {
    batch_id: u64,
    transactions: Mempool,
    reservations: HashSet<Id>,
}

impl MempoolBatch {
    pub fn transactions_mut(&mut self) -> &mut Mempool {
        &mut self.transactions
    }
}

pub const MAX_MEMPOOL_SIZE: usize = 10000;
/// Local, non-consensus retention bound. See `docs/mempool-admission.md` §6.
pub const DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS: u32 = 300;
/// Blocks a transaction waits after its first failed attempt before it is
/// retried. Doubles per consecutive failure up to
/// `MAX_RETRY_BACKOFF_DOUBLINGS`, so a transaction that keeps failing costs a
/// handful of attempts over its lifetime instead of one per block.
pub const RETRY_BACKOFF_BLOCKS: u32 = 2;
/// Cap on the doubling, so the backoff tops out at
/// `RETRY_BACKOFF_BLOCKS << MAX_RETRY_BACKOFF_DOUBLINGS` blocks.
pub const MAX_RETRY_BACKOFF_DOUBLINGS: u32 = 5;

impl Mempool {
    pub fn new() -> Self {
        Self {
            transactions_list: VecDeque::new(),
            transactions_map: HashSet::new(),
            reserved_ids: HashSet::new(),
            expiration_by_id: HashMap::new(),
            expiration_counts: BTreeMap::new(),
            retry_not_before: HashMap::new(),
            retry_failures: HashMap::new(),
            meta_by_id: HashMap::new(),
            key_index: HashMap::new(),
            mutation_index: HashMap::new(),
            payer_pending: HashMap::new(),
            account_or_auth_mutation_count: 0,
            system_account: DEFAULT_SYSTEM_ACCOUNTS[1],
            front_seq: 0,
            back_seq: 0,
            next_batch_id: 0,
            detached_batches: Vec::new(),
        }
    }

    /// Tell the pool which account is the chain's system account, so only its
    /// `newaccount` / `updateauth` / ... actions count as authority mutations.
    pub fn set_system_account(&mut self, system_account: u64) {
        self.system_account = system_account;
    }

    /// The system account this pool recognizes.
    pub fn system_account(&self) -> u64 {
        self.system_account
    }

    /// Admit a transaction, reporting a full pool as `false` like a duplicate.
    /// Callers that must tell the sender *why* the transaction was refused use
    /// [`Mempool::try_add_transaction`].
    pub fn add_transaction(&mut self, transaction: PackedTransaction) -> bool {
        self.add_transaction_at(transaction, TimePointSec::now())
    }

    /// Admit a transaction. `Ok(true)` if it was newly added, `Ok(false)` if it
    /// was already present (live or detached), `Err` if the pool refused it —
    /// in which case the transaction was not added and the caller should
    /// surface the refusal instead of treating it as accepted.
    pub fn try_add_transaction(
        &mut self,
        transaction: PackedTransaction,
    ) -> Result<bool, MempoolError> {
        self.try_add_transaction_at_with_cpu(transaction, TimePointSec::now(), 0, false)
    }

    /// Admit a transaction along with its preflighted CPU cost so the mempool
    /// payer window reserves the transaction's actual expected CPU instead of
    /// only the minimum floor.
    pub fn try_add_transaction_with_cpu(
        &mut self,
        transaction: PackedTransaction,
        cpu_points: u64,
        only_bill_first: bool,
    ) -> Result<bool, MempoolError> {
        self.try_add_transaction_at_with_cpu(
            transaction,
            TimePointSec::now(),
            cpu_points,
            only_bill_first,
        )
    }

    fn add_transaction_at(
        &mut self,
        transaction: PackedTransaction,
        received_at: TimePointSec,
    ) -> bool {
        self.try_add_transaction_at(transaction, received_at)
            .unwrap_or(false)
    }

    fn try_add_transaction_at(
        &mut self,
        transaction: PackedTransaction,
        received_at: TimePointSec,
    ) -> Result<bool, MempoolError> {
        self.try_add_transaction_at_with_cpu(transaction, received_at, 0, false)
    }

    fn try_add_transaction_at_with_cpu(
        &mut self,
        transaction: PackedTransaction,
        received_at: TimePointSec,
        cpu_points: u64,
        only_bill_first: bool,
    ) -> Result<bool, MempoolError> {
        let signed_expiration = transaction
            .get_transaction()
            .header
            .expiration()
            .sec_since_epoch();
        let expiration = signed_expiration.min(
            received_at
                .sec_since_epoch()
                .saturating_add(DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS),
        );
        self.try_insert_with_deadline_and_cpu(
            Arc::new(transaction),
            expiration,
            cpu_points,
            only_bill_first,
        )
    }

    fn insert_entry_meta_with_cpu(
        &mut self,
        transaction: Arc<PackedTransaction>,
        push_front: bool,
        cpu_points: u64,
        only_bill_first: bool,
    ) {
        let id = *transaction.id();
        let (keys, mutates_account_or_auth) =
            extract_preflight_keys(&transaction, self.system_account);
        let mutation_targets = if mutates_account_or_auth {
            transaction_mutation_targets(&transaction, self.system_account)
        } else {
            Vec::new()
        };
        let payers = if only_bill_first {
            transaction
                .get_transaction()
                .first_authorizer()
                .into_iter()
                .collect()
        } else {
            unique_authorizers(&transaction)
        };
        let unprunable_bytes = transaction.get_unprunable_size().unwrap_or(0);
        let prunable_bytes = transaction.get_prunable_size().unwrap_or(0);
        let seq = if push_front {
            self.front_seq -= 1;
            self.front_seq
        } else {
            let seq = self.back_seq;
            self.back_seq += 1;
            seq
        };
        for &key in &keys {
            self.key_index.entry(key).or_default().insert((seq, id.0.0));
        }
        if mutates_account_or_auth {
            self.account_or_auth_mutation_count += 1;
            for &target in &mutation_targets {
                self.mutation_index
                    .entry(target)
                    .or_default()
                    .insert((seq, id.0.0));
            }
        }
        for &payer in &payers {
            self.payer_pending.entry(payer).or_default().add(
                unprunable_bytes,
                prunable_bytes,
                cpu_points,
            );
        }
        self.meta_by_id.insert(
            id,
            EntryMeta {
                seq,
                tx: transaction,
                keys,
                mutates_account_or_auth,
                mutation_targets,
                only_bill_first,
                payers,
                unprunable_bytes,
                prunable_bytes,
                cpu_points,
            },
        );
    }

    fn remove_entry_meta(&mut self, id: &Id, _popped_from_front: bool) {
        let Some(meta) = self.meta_by_id.remove(id) else {
            return;
        };
        // The index is keyed by `(seq, id)`, so an entry is removed exactly
        // wherever it sits. The old front-only pop left stale ids behind for
        // every removal that was not the queue head, and those stale ids then
        // consumed `matching_pending_for_preflight`'s scan budget.
        for key in &meta.keys {
            if let Some(bucket) = self.key_index.get_mut(key) {
                bucket.remove(&(meta.seq, id.0.0));
                if bucket.is_empty() {
                    self.key_index.remove(key);
                }
            }
        }
        if meta.mutates_account_or_auth {
            self.account_or_auth_mutation_count =
                self.account_or_auth_mutation_count.saturating_sub(1);
            for target in &meta.mutation_targets {
                if let Some(bucket) = self.mutation_index.get_mut(target) {
                    bucket.remove(&(meta.seq, id.0.0));
                    if bucket.is_empty() {
                        self.mutation_index.remove(target);
                    }
                }
            }
        }
        for payer in meta.payers {
            if let Some(usage) = self.payer_pending.get_mut(&payer) {
                usage.sub(meta.unprunable_bytes, meta.prunable_bytes, meta.cpu_points);
                if usage.tx_count == 0 {
                    self.payer_pending.remove(&payer);
                }
            }
        }
    }

    fn try_insert_with_deadline_and_cpu(
        &mut self,
        transaction: Arc<PackedTransaction>,
        expiration: u32,
        cpu_points: u64,
        only_bill_first: bool,
    ) -> Result<bool, MempoolError> {
        // A transaction we already hold is "already present" whether or not
        // the pool is full: re-gossip of an in-flight transaction must never
        // surface as a refusal to the sender.
        if self.reserved_ids.contains(transaction.id())
            || self.transactions_map.contains(transaction.id())
        {
            return Ok(false);
        }
        if self.transactions_list.len() + self.reserved_ids.len() >= MAX_MEMPOOL_SIZE {
            return Err(MempoolError::Full);
        }
        self.transactions_map.insert(transaction.id().clone());
        let signed_expiration = transaction
            .get_transaction()
            .header
            .expiration()
            .sec_since_epoch();
        let bounded_expiration = signed_expiration.min(expiration);
        self.expiration_by_id
            .insert(transaction.id().clone(), bounded_expiration);
        self.insert_entry_meta_with_cpu(
            Arc::clone(&transaction),
            false,
            cpu_points,
            only_bill_first,
        );
        self.transactions_list.push_back(transaction);
        self.record_expiration(bounded_expiration);
        Ok(true)
    }

    pub fn pop_transaction(&mut self) -> Option<PackedTransaction> {
        self.pop_transaction_with_deadline().map(|(tx, _)| tx)
    }

    /// Pop the next queued transaction along with its original local removal
    /// deadline so a block builder that defers it can re-enqueue it without
    /// extending its local TTL.
    pub fn pop_transaction_with_deadline(&mut self) -> Option<(PackedTransaction, Option<u32>)> {
        self.pop_transaction_with_deadline_and_cpu()
            .map(|(transaction, expiration, _)| (transaction, expiration))
    }

    /// As [`Self::pop_transaction_with_deadline`], also returning the CPU cost
    /// the transaction was admitted with. A builder that defers the transaction
    /// hands that cost back to [`Self::requeue_deferred_with_cpu`] so the
    /// payer's measured reservation survives the deferral instead of decaying
    /// to the `min_transaction_cpu_usage` floor.
    pub fn pop_transaction_with_deadline_and_cpu(
        &mut self,
    ) -> Option<(PackedTransaction, Option<u32>, u64)> {
        if let Some(transaction) = self.transactions_list.pop_front() {
            let id = *transaction.id();
            self.transactions_map.remove(&id);
            let cpu_points = self.meta_by_id.get(&id).map_or(0, |meta| meta.cpu_points);
            self.remove_entry_meta(&id, true);
            let expiration = self.expiration_by_id.remove(&id);
            if let Some(expiration) = expiration {
                self.remove_expiration(expiration);
            }
            let packed = Arc::unwrap_or_clone(transaction);
            return Some((packed, expiration, cpu_points));
        }

        None
    }

    /// Re-insert a deferred transaction while preserving its prior local expiry
    /// deadline instead of resetting the five-minute TTL on every build attempt.
    pub fn requeue_deferred(
        &mut self,
        transaction: PackedTransaction,
        original_expiration: Option<u32>,
    ) -> bool {
        self.requeue_deferred_with_cpu(transaction, original_expiration, 0)
    }

    /// As [`Self::requeue_deferred`], restoring the CPU cost the transaction was
    /// admitted with so a deferral does not shrink the payer's reservation.
    pub fn requeue_deferred_with_cpu(
        &mut self,
        transaction: PackedTransaction,
        original_expiration: Option<u32>,
        cpu_points: u64,
    ) -> bool {
        self.requeue_deferred_with_cpu_and_billing(
            transaction,
            original_expiration,
            cpu_points,
            false,
        )
    }

    /// Requeue a deferred transaction, preserving whether
    /// ONLY_BILL_FIRST_AUTHORIZER was active when it was admitted so the same
    /// payer set is reserved (Paul, 2026-12-30, 2.6).
    pub fn requeue_deferred_with_cpu_and_billing(
        &mut self,
        transaction: PackedTransaction,
        original_expiration: Option<u32>,
        cpu_points: u64,
        only_bill_first: bool,
    ) -> bool {
        let expiration = original_expiration.unwrap_or_else(|| {
            TimePointSec::now()
                .sec_since_epoch()
                .saturating_add(DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS)
        });
        self.try_insert_with_deadline_and_cpu(
            Arc::new(transaction),
            expiration,
            cpu_points,
            only_bill_first,
        )
        .unwrap_or(false)
    }

    pub fn remove_transaction(&mut self, tx_id: &Id) {
        if let Some(index) = self.transactions_list.iter().position(|x| x.id() == tx_id) {
            let transaction = self.transactions_list.remove(index).unwrap();
            self.transactions_map.remove(tx_id);
            self.remove_entry_meta(tx_id, index == 0);
            self.retry_not_before.remove(tx_id);
            self.retry_failures.remove(tx_id);
            let expiration = self.expiration_by_id.remove(transaction.id());
            if let Some(expiration) = expiration {
                self.remove_expiration(expiration);
            }
        }
    }

    pub fn has_transactions(&self) -> bool {
        self.transactions_list.len() > 0
    }

    /// Whether any live or detached transaction creates an account or mutates an
    /// authority (`newaccount`, `updateauth`, `deleteauth`, `linkauth`, `unlinkauth`).
    pub fn has_account_or_auth_mutations(&self) -> bool {
        self.account_or_auth_mutation_count > 0
            || self
                .detached_batches
                .iter()
                .any(|batch| batch.account_or_auth_mutation_count > 0)
    }

    /// Aggregate pending transaction count and packed NET byte totals currently
    /// queued (live + detached) in which `payer` appears as an authorizer.
    pub fn payer_pending_usage(&self, payer: u64) -> PendingPayerUsage {
        let mut total = self.payer_pending.get(&payer).copied().unwrap_or_default();
        for batch in &self.detached_batches {
            if let Some(usage) = batch.payer_pending.get(&payer) {
                total.tx_count = total.tx_count.saturating_add(usage.tx_count);
                total.unmeasured_cpu_tx_count = total
                    .unmeasured_cpu_tx_count
                    .saturating_add(usage.unmeasured_cpu_tx_count);
                total.unprunable_bytes = total
                    .unprunable_bytes
                    .saturating_add(usage.unprunable_bytes);
                total.prunable_bytes = total.prunable_bytes.saturating_add(usage.prunable_bytes);
                total.cpu_points = total.cpu_points.saturating_add(usage.cpu_points);
            }
        }
        total
    }

    /// Pending usage maps for each unique authorizer in `transaction`. When
    /// `only_bill_first_authorizer` is active on the chain, only the first
    /// authorizer is queried at admission/preflight; collecting all unique
    /// authorizers lets `check_payer_resource_window` enforce queued usage
    /// across all billed authorizers before activation too.
    pub fn pending_usages_for_transaction(
        &self,
        transaction: &crate::chain::transaction::Transaction,
        only_bill_first: bool,
    ) -> BTreeMap<u64, PendingPayerUsage> {
        let mut usages = BTreeMap::new();
        if only_bill_first {
            if let Some(first) = transaction.first_authorizer() {
                usages.insert(first, self.payer_pending_usage(first));
            }
            return usages;
        }
        for action in &transaction.actions {
            for auth in action.authorization() {
                let actor = auth.actor();
                usages
                    .entry(actor)
                    .or_insert_with(|| self.payer_pending_usage(actor));
            }
        }
        usages
    }

    /// The pooled transactions in execution order, including any currently
    /// detached build/verify batches ahead of live arrivals. Used by push
    /// preflight so a transaction that depends on one already admitted (even if
    /// that predecessor is currently detached in a block build/verify) is not
    /// refused against stale state.
    pub fn transactions(&self) -> impl Iterator<Item = &PackedTransaction> {
        self.detached_batches
            .iter()
            .flat_map(|batch| batch.transactions_list.iter().map(Arc::as_ref))
            .chain(self.transactions_list.iter().map(Arc::as_ref))
    }

    /// Collect pooled transactions (via O(1) inverted-index lookups, capped at
    /// `max_scan` candidates inspected, `max_matches` matched, and a tight
    /// wall-clock budget) that may establish state needed by `target`, returned
    /// in chronological execution order.
    ///
    /// Unrelated transactions (for example, unrelated `eosio.token::transfer`
    /// traffic) are never scanned, while matching actor/account/contract
    /// dependencies (including `newaccount X` followed by `eosio.token::transfer`
    /// to `X`) are expanded transitively across both live and detached batches.
    pub fn matching_pending_for_preflight(
        &self,
        target: &PackedTransaction,
        max_scan: usize,
        max_matches: usize,
    ) -> Vec<PackedTransaction> {
        const SCAN_BUDGET: Duration = Duration::from_millis(5);

        if max_scan == 0 || max_matches == 0 {
            return Vec::new();
        }
        if self.transactions_list.is_empty() && self.detached_batches.is_empty() {
            return Vec::new();
        }

        let (initial_keys, _) = extract_preflight_keys(target, self.system_account);
        if initial_keys.is_empty() {
            return Vec::new();
        }

        let started = Instant::now();
        let mut expanded_keys: HashSet<u64> = HashSet::with_capacity(initial_keys.len() * 2);
        let mut key_queue: VecDeque<u64> = VecDeque::new();
        for &key in &initial_keys {
            if expanded_keys.insert(key) {
                key_queue.push_back(key);
            }
        }

        let mut matched_ids: HashSet<Id> = HashSet::new();
        // Order key `(batch_rank, seq)` preserves exact chronological order
        // across detached batches (ranks `0..detached_batches.len()`) and the
        // live pool (`usize::MAX`).
        let mut matched: Vec<((usize, i64), Arc<PackedTransaction>)> = Vec::new();
        let mut inspected = 0usize;

        // First collect account/authority mutations (`newaccount`, `updateauth`,
        // `deleteauth`, `linkauth`, `unlinkauth`) across every initial key so
        // >= 64 ordinary transfers from a busy payer cannot exhaust `max_matches`
        // before a `newaccount` / `updateauth` on another initial key is seen.
        //
        // This pass has its own scan budget: counting non-mutation entries
        // against `max_scan` let 2,048 pooled transfers starve it completely
        // (Paul, 2026-12-30, finding 2.4). Mutations whose target is one of the
        // target's own keys are collected first, so 64 `newaccount`s by the same
        // creator cannot push the one that resolves the failure out of
        // `max_matches`.
        let try_insert_candidate =
            |candidate_bytes: &[u8; 32],
             meta: &EntryMeta,
             batch_rank: usize,
             matched_ids: &mut HashSet<Id>,
             matched: &mut Vec<((usize, i64), Arc<PackedTransaction>)>,
             expanded_keys: &mut HashSet<u64>,
             key_queue: &mut VecDeque<u64>| {
                let candidate_id = Id::new(*candidate_bytes);
                if &candidate_id == target.id() || matched_ids.contains(&candidate_id) {
                    return;
                }
                matched_ids.insert(candidate_id);
                matched.push(((batch_rank, meta.seq), Arc::clone(&meta.tx)));
                for &next_key in &meta.keys {
                    if expanded_keys.insert(next_key) {
                        key_queue.push_back(next_key);
                    }
                }
            };

        if self.has_account_or_auth_mutations() {
            let initial_key_set: HashSet<u64> = initial_keys.iter().copied().collect();
            let mut targeted: Vec<((usize, i64), Arc<PackedTransaction>)> = Vec::new();
            let mut other: Vec<((usize, i64), Arc<PackedTransaction>)> = Vec::new();
            let mut mutation_inspected = 0usize;
            let mutation_budget = max_scan.max(MAX_PREFLIGHT_MUTATION_SCAN);

            let collect_mutation =
                |candidate_bytes: &[u8; 32],
                 meta: &EntryMeta,
                 batch_rank: usize,
                 matched_ids: &mut HashSet<Id>,
                 targeted: &mut Vec<((usize, i64), Arc<PackedTransaction>)>,
                 other: &mut Vec<((usize, i64), Arc<PackedTransaction>)>,
                 expanded_keys: &mut HashSet<u64>,
                 key_queue: &mut VecDeque<u64>| {
                    let candidate_id = Id::new(*candidate_bytes);
                    if &candidate_id == target.id() || matched_ids.contains(&candidate_id) {
                        return;
                    }
                    matched_ids.insert(candidate_id);
                    let entry = ((batch_rank, meta.seq), Arc::clone(&meta.tx));
                    let is_targeted = meta
                        .mutation_targets
                        .iter()
                        .any(|t| initial_key_set.contains(t));
                    if is_targeted {
                        targeted.push(entry);
                    } else {
                        other.push(entry);
                    }
                    for &next_key in &meta.keys {
                        if expanded_keys.insert(next_key) {
                            key_queue.push_back(next_key);
                        }
                    }
                };

            // Look up mutations by the account they create or change, so the
            // pass never walks ordinary transfers (Paul, 2026-12-30, 2.4).
            for &key in &initial_keys {
                if mutation_inspected >= mutation_budget {
                    break;
                }
                if let Some(bucket) = self.mutation_index.get(&key) {
                    for (_, candidate_bytes) in bucket.iter().rev() {
                        if mutation_inspected >= mutation_budget {
                            break;
                        }
                        mutation_inspected += 1;
                        let candidate_id = Id::new(*candidate_bytes);
                        let Some(meta) = self.meta_by_id.get(&candidate_id) else {
                            continue;
                        };
                        collect_mutation(
                            candidate_bytes,
                            meta,
                            usize::MAX,
                            &mut matched_ids,
                            &mut targeted,
                            &mut other,
                            &mut expanded_keys,
                            &mut key_queue,
                        );
                    }
                }
                for (batch_rank, batch) in self.detached_batches.iter().enumerate().rev() {
                    if mutation_inspected >= mutation_budget {
                        break;
                    }
                    let Some(bucket) = batch.mutation_index.get(&key) else {
                        continue;
                    };
                    for (_, candidate_bytes) in bucket.iter().rev() {
                        if mutation_inspected >= mutation_budget {
                            break;
                        }
                        mutation_inspected += 1;
                        let candidate_id = Id::new(*candidate_bytes);
                        let Some(meta) = batch.meta_by_id.get(&candidate_id) else {
                            continue;
                        };
                        collect_mutation(
                            candidate_bytes,
                            meta,
                            batch_rank,
                            &mut matched_ids,
                            &mut targeted,
                            &mut other,
                            &mut expanded_keys,
                            &mut key_queue,
                        );
                    }
                }
            }

            // Targeted mutations first, then the rest, up to `max_matches`.
            for entry in targeted.into_iter().chain(other.into_iter()) {
                if matched.len() >= max_matches {
                    break;
                }
                matched.push(entry);
            }
        }

        while let Some(key) = key_queue.pop_front() {
            if inspected >= max_scan
                || matched.len() >= max_matches
                || (inspected & 63 == 0 && inspected > 0 && started.elapsed() >= SCAN_BUDGET)
            {
                break;
            }

            // Search live pool newest-first, then detached batches newest-first.
            if let Some(bucket) = self.key_index.get(&key) {
                for (_, candidate_bytes) in bucket.iter().rev() {
                    if inspected >= max_scan || matched.len() >= max_matches {
                        break;
                    }
                    inspected += 1;
                    let candidate_id = Id::new(*candidate_bytes);
                    let Some(meta) = self.meta_by_id.get(&candidate_id) else {
                        continue;
                    };
                    try_insert_candidate(
                        candidate_bytes,
                        meta,
                        usize::MAX,
                        &mut matched_ids,
                        &mut matched,
                        &mut expanded_keys,
                        &mut key_queue,
                    );
                }
            }

            for (batch_rank, batch) in self.detached_batches.iter().enumerate().rev() {
                if inspected >= max_scan || matched.len() >= max_matches {
                    break;
                }
                let Some(bucket) = batch.key_index.get(&key) else {
                    continue;
                };
                for (_, candidate_bytes) in bucket.iter().rev() {
                    if inspected >= max_scan || matched.len() >= max_matches {
                        break;
                    }
                    inspected += 1;
                    let candidate_id = Id::new(*candidate_bytes);
                    let Some(meta) = batch.meta_by_id.get(&candidate_id) else {
                        continue;
                    };
                    try_insert_candidate(
                        candidate_bytes,
                        meta,
                        batch_rank,
                        &mut matched_ids,
                        &mut matched,
                        &mut expanded_keys,
                        &mut key_queue,
                    );
                }
            }
        }

        matched.sort_by_key(|(order, _)| *order);
        matched
            .into_iter()
            .map(|(_, tx)| Arc::unwrap_or_clone(tx))
            .collect()
    }

    /// Whether the pool holds a transaction that is due to be retried at
    /// `block_num`. A transaction backing off after a failed attempt is still
    /// pooled, but waking the builder for it would only re-run it against the
    /// same state and fail again.
    pub fn has_retryable_transactions(&self, block_num: u32) -> bool {
        self.transactions_list
            .iter()
            .any(|transaction| self.is_retryable(transaction.id(), block_num))
    }

    /// Whether `tx_id` may be executed in the block at `block_num`. A
    /// transaction with no recorded failure is always retryable.
    pub fn is_retryable(&self, tx_id: &Id, block_num: u32) -> bool {
        self.retry_not_before
            .get(tx_id)
            .is_none_or(|not_before| block_num >= *not_before)
    }

    /// Record that `tx_id` failed execution against the state at `block_num`,
    /// so it is not retried until the chain has advanced past it. The delay
    /// grows with consecutive failures, capped so a transaction is still
    /// retried well inside its lifetime. The transaction stays pooled: this
    /// bounds the work a failing transaction can cause, it does not drop it.
    pub fn defer_retry(&mut self, tx_id: &Id, block_num: u32) {
        let failures = self
            .retry_failures
            .get(tx_id)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.retry_failures.insert(*tx_id, failures);
        // The first failure waits the base delay; each further one doubles it,
        // up to the cap.
        let doublings = failures.saturating_sub(1).min(MAX_RETRY_BACKOFF_DOUBLINGS);
        let delay = RETRY_BACKOFF_BLOCKS.saturating_mul(1u32 << doublings);
        self.retry_not_before
            .insert(*tx_id, block_num.saturating_add(delay));
    }

    /// Forget any backoff for `tx_id`, so a transaction that is re-admitted
    /// after being dropped starts fresh.
    pub fn clear_retry_backoff(&mut self, tx_id: &Id) {
        self.retry_not_before.remove(tx_id);
        self.retry_failures.remove(tx_id);
    }

    pub fn contains(&self, tx_id: &Id) -> bool {
        self.transactions_map.contains(tx_id) || self.reserved_ids.contains(tx_id)
    }

    /// Whether any transaction has passed its effective local expiry. This is
    /// intentionally read-only so routine admission and timer checks can share
    /// the pool lock; callers only need an exclusive lock when this is true.
    pub fn has_expired(&self, now: &TimePoint) -> bool {
        self.expiration_counts
            .first_key_value()
            .is_some_and(|(expiration, _)| *expiration < now.sec_since_epoch())
    }

    /// Move the current queue into an independent batch. Producers and
    /// validators can execute that batch without holding the shared mempool
    /// lock, allowing new transactions to be admitted concurrently.
    pub fn take_all(&mut self) -> MempoolBatch {
        let batch_id = self.next_batch_id;
        self.next_batch_id = self.next_batch_id.wrapping_add(1);
        if !self.transactions_list.is_empty() {
            self.detached_batches.push(DetachedBatchSnapshot {
                batch_id,
                transactions_list: self.transactions_list.iter().map(Arc::clone).collect(),
                meta_by_id: self.meta_by_id.clone(),
                key_index: self.key_index.clone(),
                mutation_index: self.mutation_index.clone(),
                payer_pending: self.payer_pending.clone(),
                account_or_auth_mutation_count: self.account_or_auth_mutation_count,
            });
        }
        let transactions = Mempool {
            transactions_list: std::mem::take(&mut self.transactions_list),
            transactions_map: std::mem::take(&mut self.transactions_map),
            reserved_ids: HashSet::new(),
            expiration_by_id: std::mem::take(&mut self.expiration_by_id),
            expiration_counts: std::mem::take(&mut self.expiration_counts),
            retry_not_before: std::mem::take(&mut self.retry_not_before),
            retry_failures: std::mem::take(&mut self.retry_failures),
            meta_by_id: std::mem::take(&mut self.meta_by_id),
            key_index: std::mem::take(&mut self.key_index),
            mutation_index: std::mem::take(&mut self.mutation_index),
            payer_pending: std::mem::take(&mut self.payer_pending),
            account_or_auth_mutation_count: std::mem::take(
                &mut self.account_or_auth_mutation_count,
            ),
            system_account: self.system_account,
            front_seq: std::mem::take(&mut self.front_seq),
            back_seq: std::mem::take(&mut self.back_seq),
            next_batch_id: 0,
            detached_batches: Vec::new(),
        };
        let reservations = transactions.transactions_map.clone();
        self.reserved_ids.extend(reservations.iter().cloned());
        MempoolBatch {
            batch_id,
            transactions,
            reservations,
        }
    }

    /// Put transactions from an older, detached batch ahead of transactions
    /// admitted while that batch was executing. Existing ids win, so a
    /// re-gossiped transaction cannot be duplicated. The original local expiry
    /// deadline and retry backoff state are retained instead of extending its
    /// TTL or resetting its failure backoff on every merge.
    fn prepend_missing(&mut self, mut older: Self) {
        while let Some(transaction) = older.transactions_list.pop_back() {
            let id = *transaction.id();
            // A detached batch can race with block acceptance removing an
            // already-considered transaction. Do not let a stale auxiliary
            // expiry index panic the consensus worker; reconstruct a bounded
            // deadline for the surviving transaction instead.
            let expiration = older.expiration_by_id.remove(&id).unwrap_or_else(|| {
                let now = TimePointSec::now().sec_since_epoch();
                transaction
                    .get_transaction()
                    .header
                    .expiration()
                    .sec_since_epoch()
                    .min(now.saturating_add(DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS))
            });
            let (cpu_points, only_bill_first) = older
                .meta_by_id
                .remove(&id)
                .map_or((0, false), |meta| (meta.cpu_points, meta.only_bill_first));
            let retry_not_before = older.retry_not_before.remove(&id);
            let retry_failures = older.retry_failures.remove(&id);
            if self.transactions_list.len() + self.reserved_ids.len() < MAX_MEMPOOL_SIZE
                && self.transactions_map.insert(id)
            {
                self.expiration_by_id.insert(id, expiration);
                self.insert_entry_meta_with_cpu(
                    Arc::clone(&transaction),
                    true,
                    cpu_points,
                    only_bill_first,
                );
                self.transactions_list.push_front(transaction);
                self.record_expiration(expiration);
                if let Some(not_before) = retry_not_before {
                    self.retry_not_before.insert(id, not_before);
                }
                if let Some(failures) = retry_failures {
                    self.retry_failures.insert(id, failures);
                }
            }
        }
    }

    /// Complete a detached batch. Releasing its reservations before merging
    /// restores the capacity consumed by the same transactions, so deferred
    /// entries return without being silently displaced by arrivals that occurred
    /// during execution.
    pub fn finish_batch(&mut self, batch: MempoolBatch) {
        self.detached_batches
            .retain(|snapshot| snapshot.batch_id != batch.batch_id);
        for id in &batch.reservations {
            self.reserved_ids.remove(id);
        }
        self.prepend_missing(batch.transactions);
    }

    /// Remove transactions whose effective mempool lifetime is before `now`.
    ///
    /// A transaction is retained only until the earlier of its signed
    /// expiration and [`DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS`] after it first
    /// arrived. This prevents an excessively long signed expiration from
    /// holding capacity indefinitely. The comparison has second precision, so
    /// a transaction remains eligible for its entire expiration second.
    pub fn prune_expired(&mut self, now: &TimePoint) -> usize {
        if !self.has_expired(now) {
            return 0;
        }
        let now = now.sec_since_epoch();

        let old_len = self.transactions_list.len();
        let expiration_by_id = &self.expiration_by_id;
        self.transactions_list.retain(|tx| {
            expiration_by_id
                .get(tx.id())
                .is_some_and(|expiration| *expiration >= now)
        });
        self.refresh_index();
        old_len - self.transactions_list.len()
    }

    // Prune transactions that are included in a new block.
    pub fn prune(&mut self, pending_ids: &HashSet<Id>) {
        self.transactions_list
            .retain(|tx| !pending_ids.contains(tx.id()));
        self.refresh_index();
    }

    fn refresh_index(&mut self) {
        self.transactions_map = self.transactions_list.iter().map(|tx| *tx.id()).collect();
        self.expiration_by_id
            .retain(|id, _| self.transactions_map.contains(id));
        self.retry_not_before
            .retain(|id, _| self.transactions_map.contains(id));
        self.retry_failures
            .retain(|id, _| self.transactions_map.contains(id));
        self.expiration_counts.clear();
        let expirations: Vec<u32> = self.expiration_by_id.values().copied().collect();
        for expiration in expirations {
            self.record_expiration(expiration);
        }

        let old_meta = std::mem::take(&mut self.meta_by_id);
        self.key_index.clear();
        self.mutation_index.clear();
        self.payer_pending.clear();
        self.account_or_auth_mutation_count = 0;
        self.front_seq = 0;
        self.back_seq = 0;
        let entries: Vec<(Arc<PackedTransaction>, u64, bool)> = self
            .transactions_list
            .iter()
            .map(|tx| {
                let (cpu_points, only_bill_first) = old_meta
                    .get(tx.id())
                    .map_or((0, false), |meta| (meta.cpu_points, meta.only_bill_first));
                (Arc::clone(tx), cpu_points, only_bill_first)
            })
            .collect();
        for (tx, cpu_points, only_bill_first) in entries {
            self.insert_entry_meta_with_cpu(tx, false, cpu_points, only_bill_first);
        }
    }

    fn record_expiration(&mut self, expiration: u32) {
        *self.expiration_counts.entry(expiration).or_default() += 1;
    }

    fn remove_expiration(&mut self, expiration: u32) {
        if let Some(count) = self.expiration_counts.get_mut(&expiration) {
            if *count > 1 {
                *count -= 1;
            } else {
                self.expiration_counts.remove(&expiration);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::transaction::{
        Transaction,
        TransactionCompression,
        TransactionHeader,
    };
    use pulsevm_serialization::Write;

    // A distinct, unsigned transaction per `seed`. The mempool keys on the
    // transaction id (its digest), so varying the header is enough to get a
    // different id; no signing or execution is involved.
    fn tx_with_expiration(expiration: TimePointSec, seed: u16) -> PackedTransaction {
        let trx = Transaction::new(
            TransactionHeader::new(expiration, seed, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![],
        );
        PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            trx.pack().unwrap().into(),
        )
        .unwrap()
    }

    fn tx(seed: u16) -> PackedTransaction {
        tx_with_expiration(TimePointSec::maximum(), seed)
    }

    #[test]
    fn add_transaction_reports_newly_added_then_duplicate() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let t = tx(1);
        // First insert is new; the caller relays on this signal.
        assert!(mempool.add_transaction(t.clone()));
        // The same transaction (re-gossiped) is a duplicate and must not relay.
        assert!(!mempool.add_transaction(t.clone()));
        // A different transaction is new again.
        assert!(mempool.add_transaction(tx(2)));
    }

    #[test]
    fn contains_tracks_membership() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let t = tx(7);
        assert!(!mempool.contains(t.id()));
        mempool.add_transaction(t.clone());
        assert!(mempool.contains(t.id()));
    }

    #[test]
    fn pop_transaction_allows_readmission() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let t = tx(3);
        mempool.add_transaction(t.clone());
        let popped = mempool.pop_transaction().unwrap();
        assert_eq!(popped.id(), t.id());
        // Popping clears the id, so the same transaction can be admitted again.
        assert!(!mempool.contains(t.id()));
        assert!(mempool.add_transaction(t.clone()));
    }

    #[test]
    fn remove_transaction_clears_membership() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let t = tx(4);
        mempool.add_transaction(t.clone());
        mempool.remove_transaction(t.id());
        assert!(!mempool.contains(t.id()));
        assert!(!mempool.has_transactions());
    }

    #[test]
    fn prune_removes_included_transactions() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let kept = tx(5);
        let included = tx(6);
        mempool.add_transaction(kept.clone());
        mempool.add_transaction(included.clone());

        let mut ids = HashSet::new();
        ids.insert(included.id().clone());
        mempool.prune(&ids);

        assert!(!mempool.contains(included.id()));
        assert!(mempool.contains(kept.id()));
    }

    #[test]
    fn prune_expired_removes_only_transactions_past_their_signed_expiration() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let expired = tx_with_expiration(TimePointSec::new(9), 8);
        let current = tx_with_expiration(TimePointSec::new(10), 9);
        let future = tx_with_expiration(TimePointSec::new(11), 10);
        let received_at = TimePointSec::new(0);
        mempool.add_transaction_at(expired.clone(), received_at);
        mempool.add_transaction_at(current.clone(), received_at);
        mempool.add_transaction_at(future.clone(), received_at);

        // Expirations have second precision. A transaction remains eligible for
        // the entire second named by its expiration, matching block execution.
        let now = TimePoint::new(pulsevm_database::Microseconds::new(10_999_999));
        assert_eq!(mempool.prune_expired(&now), 1);
        assert!(!mempool.contains(expired.id()));
        assert!(mempool.contains(current.id()));
        assert!(mempool.contains(future.id()));
    }

    #[test]
    fn prune_expired_caps_an_excessively_long_signed_lifetime() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let long_lived = tx_with_expiration(TimePointSec::maximum(), 11);
        mempool.add_transaction_at(long_lived.clone(), TimePointSec::new(100));

        let before_ttl: TimePoint =
            TimePointSec::new(100 + DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS).into();
        assert_eq!(mempool.prune_expired(&before_ttl), 0);

        let after_ttl: TimePoint =
            TimePointSec::new(101 + DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS).into();
        assert_eq!(mempool.prune_expired(&after_ttl), 1);
        assert!(!mempool.contains(long_lived.id()));
    }

    #[test]
    fn detached_batch_merges_before_new_arrivals_without_extending_ttl() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let older = tx_with_expiration(TimePointSec::maximum(), 12);
        mempool.add_transaction_at(older.clone(), TimePointSec::new(100));

        let detached = mempool.take_all();
        assert!(!mempool.has_transactions());
        assert!(mempool.contains(older.id()));

        let newer = tx(13);
        // The detached transaction still reserves capacity and its id, while
        // unrelated arrivals consume only unused capacity.
        assert!(mempool.add_transaction(newer.clone()));
        mempool.finish_batch(detached);

        assert_eq!(mempool.pop_transaction().unwrap().id(), older.id());
        assert_eq!(mempool.pop_transaction().unwrap().id(), newer.id());

        // The detached transaction's effective deadline was 400, not five
        // minutes after it was merged back into the live pool.
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        mempool.add_transaction_at(older.clone(), TimePointSec::new(100));
        let detached = mempool.take_all();
        mempool.finish_batch(detached);
        let after_original_ttl: TimePoint =
            TimePointSec::new(101 + DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS).into();
        assert_eq!(mempool.prune_expired(&after_original_ttl), 1);
    }

    #[test]
    fn detached_batch_reserves_its_capacity_and_transaction_ids() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let detached_transaction = tx(0);
        assert!(mempool.add_transaction(detached_transaction.clone()));
        let batch = mempool.take_all();

        // Re-gossip cannot re-admit a transaction that is currently being
        // considered by the block builder.
        assert!(!mempool.add_transaction(detached_transaction.clone()));
        for index in 1..MAX_MEMPOOL_SIZE {
            assert!(mempool.add_transaction(tx(index as u16)));
        }
        assert!(!mempool.add_transaction(tx(MAX_MEMPOOL_SIZE as u16)));

        // Releasing the batch's reservation makes exactly enough space for its
        // deferred transaction; it is not silently dropped or displaced.
        mempool.finish_batch(batch);
        assert!(mempool.contains(detached_transaction.id()));
        assert!(!mempool.add_transaction(tx(MAX_MEMPOOL_SIZE as u16)));
    }

    #[test]
    fn detached_batch_recovers_from_a_missing_expiry_entry() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let transaction = tx_with_expiration(TimePointSec::maximum(), 99);
        assert!(mempool.add_transaction(transaction.clone()));
        let mut batch = mempool.take_all();
        batch.transactions.expiration_by_id.clear();

        mempool.finish_batch(batch);

        assert!(mempool.contains(transaction.id()));
        assert_eq!(mempool.pop_transaction().unwrap().id(), transaction.id());
    }

    #[test]
    fn add_transaction_rejects_when_full() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        for i in 0..MAX_MEMPOOL_SIZE {
            assert!(mempool.add_transaction(tx(i as u16)));
        }
        // A new, distinct transaction is refused once the mempool is full.
        assert!(!mempool.add_transaction(tx(MAX_MEMPOOL_SIZE as u16)));
    }

    #[test]
    fn try_add_transaction_reports_a_full_pool_as_an_error() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        for i in 0..MAX_MEMPOOL_SIZE {
            assert!(mempool.try_add_transaction(tx(i as u16)).unwrap());
        }
        assert!(matches!(
            mempool.try_add_transaction(tx(MAX_MEMPOOL_SIZE as u16)),
            Err(MempoolError::Full)
        ));
        // A duplicate is still "already present", not a refusal.
        assert_eq!(mempool.try_add_transaction(tx(0)).unwrap(), false);
    }

    #[test]
    fn a_failed_transaction_backs_off_and_is_not_retried_every_block() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let failing = tx(200);
        mempool.add_transaction(failing.clone());

        // A transaction with no recorded failure is retryable at any height.
        assert!(mempool.is_retryable(failing.id(), 1));
        assert!(mempool.has_retryable_transactions(1));

        // After a failure at block 10 it is not retried until the backoff
        // elapses, and the timer sees nothing to wake the builder for.
        mempool.defer_retry(failing.id(), 10);
        assert!(!mempool.is_retryable(failing.id(), 10));
        assert!(!mempool.is_retryable(failing.id(), 11));
        assert!(!mempool.has_retryable_transactions(11));
        assert!(mempool.is_retryable(failing.id(), 12));
        assert!(mempool.has_retryable_transactions(12));

        // The transaction is still pooled: backing off bounds the work, it
        // does not drop the transaction.
        assert!(mempool.contains(failing.id()));
    }

    #[test]
    fn consecutive_failures_grow_the_backoff_up_to_the_cap() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let failing = tx(201);
        mempool.add_transaction(failing.clone());

        let mut height = 10;
        let mut delays = Vec::new();
        for _ in 0..(MAX_RETRY_BACKOFF_DOUBLINGS + 3) {
            mempool.defer_retry(failing.id(), height);
            let next = (height..height + 1_000)
                .find(|candidate| mempool.is_retryable(failing.id(), *candidate))
                .expect("the backoff is bounded");
            delays.push(next - height);
            height = next;
        }
        // The first delay is the base, then it doubles, then it stops growing.
        assert_eq!(delays[0], RETRY_BACKOFF_BLOCKS);
        assert_eq!(delays[1], RETRY_BACKOFF_BLOCKS * 2);
        let cap = RETRY_BACKOFF_BLOCKS << MAX_RETRY_BACKOFF_DOUBLINGS;
        assert_eq!(*delays.last().unwrap(), cap);
        assert!(delays.windows(2).all(|pair| pair[1] >= pair[0]));
    }

    #[test]
    fn removing_a_transaction_clears_its_backoff() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let failing = tx(202);
        mempool.add_transaction(failing.clone());
        mempool.defer_retry(failing.id(), 10);
        mempool.remove_transaction(failing.id());

        // Re-admitted later, it starts fresh rather than inheriting the old
        // failure count.
        mempool.add_transaction(failing.clone());
        assert!(mempool.is_retryable(failing.id(), 10));
    }

    // Paul, 2026-12-21: `take_all` / `finish_batch` must preserve the backoff
    // recorded inside a detached batch, otherwise a failing transaction is
    // retried on every block despite `defer_retry`.
    #[test]
    fn backoff_survives_take_all_and_finish_batch() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let failing = tx(203);
        mempool.add_transaction(failing.clone());

        let mut batch = mempool.take_all();
        let popped = batch.transactions_mut().pop_transaction().unwrap();
        batch.transactions_mut().defer_retry(popped.id(), 10);
        assert!(batch.transactions_mut().add_transaction(popped));
        mempool.finish_batch(batch);

        assert!(!mempool.is_retryable(failing.id(), 11));
        assert!(!mempool.has_retryable_transactions(11));
        assert!(mempool.is_retryable(failing.id(), 12));

        // Second failure in another detached batch doubles the delay (2 -> 4).
        let mut batch2 = mempool.take_all();
        let popped2 = batch2.transactions_mut().pop_transaction().unwrap();
        batch2.transactions_mut().defer_retry(popped2.id(), 12);
        assert!(batch2.transactions_mut().add_transaction(popped2));
        mempool.finish_batch(batch2);

        assert!(!mempool.is_retryable(failing.id(), 15));
        assert!(mempool.is_retryable(failing.id(), 16));
    }

    fn action_tx(contract: &str, actor: &str, data: Vec<u8>, seed: u16) -> PackedTransaction {
        use crate::chain::{
            authority::PermissionLevel,
            name::Name,
            transaction::Action,
        };
        use std::str::FromStr;

        let action = Action::new(
            Name::from_str(contract).unwrap(),
            Name::from_str("transfer").unwrap(),
            data,
            vec![PermissionLevel::new(
                Name::from_str(actor).unwrap().as_u64(),
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let trx = Transaction::new(
            TransactionHeader::new(
                TimePointSec::maximum(),
                seed,
                0,
                0u32.into(),
                0,
                0u32.into(),
            ),
            vec![],
            vec![action],
        );
        PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            trx.pack().unwrap().into(),
        )
        .unwrap()
    }

    #[test]
    fn matching_pending_sees_detached_batches_and_skips_unrelated_traffic() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let y_bytes = Name::from_str("y").unwrap().as_u64().to_le_bytes().to_vec();
        let x_bytes = Name::from_str("x").unwrap().as_u64().to_le_bytes().to_vec();

        // Hop 1: funder -> x (inside a detached build batch).
        let a1 = action_tx("eosio.token", "funder", x_bytes, 1);
        // Hop 2: x -> y (with 30 unrelated transfers after it).
        let a2 = action_tx("eosio.token", "x", y_bytes, 2);

        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        mempool.add_transaction(a1.clone());
        let batch = mempool.take_all();

        mempool.add_transaction(a2.clone());
        for i in 0..30u16 {
            mempool.add_transaction(action_tx("eosio.token", "alice", vec![1, 2, 3, 4], 100 + i));
        }

        // Dependent target (y -> z) finds both a1 (detached) and a2 across 30
        // unrelated transfers, in chronological order.
        let target = action_tx("eosio.token", "y", vec![], 999);
        let matched = mempool.matching_pending_for_preflight(&target, 1_000, 32);
        let ids: Vec<_> = matched.iter().map(|t| *t.id()).collect();
        assert_eq!(ids, vec![*a1.id(), *a2.id()]);

        // An unrelated failing push (mallory -> nobody) matches zero pooled
        // transactions so it does not replay the pool.
        let unrelated = action_tx("eosio.token", "mallory", vec![], 1000);
        assert!(
            mempool
                .matching_pending_for_preflight(&unrelated, 1_000, 32)
                .is_empty()
        );

        mempool.finish_batch(batch);
    }

    #[test]
    fn requeue_deferred_preserves_original_local_expiry_deadline() {
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let t = tx(42);
        let first_seen = TimePointSec::new(1_700_000_000);
        assert!(
            mempool
                .try_add_transaction_at(t.clone(), first_seen)
                .unwrap()
        );
        let expected_deadline = first_seen.sec_since_epoch() + DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS;

        let mut batch = mempool.take_all();
        let (popped, deadline) = batch
            .transactions_mut()
            .pop_transaction_with_deadline()
            .unwrap();
        assert_eq!(deadline, Some(expected_deadline));
        assert!(batch.transactions_mut().requeue_deferred(popped, deadline));
        mempool.finish_batch(batch);

        assert!(!mempool.has_expired(&TimePoint::from(TimePointSec::new(expected_deadline))));
        assert!(mempool.has_expired(&TimePoint::from(TimePointSec::new(expected_deadline + 1))));
    }

    #[test]
    fn newaccount_followed_by_token_transfer_matches_target_account_in_index() {
        use crate::chain::{
            authority::PermissionLevel,
            name::Name,
            transaction::Action,
        };
        use std::str::FromStr;

        // eosio::newaccount(creator="eosio", name="newacct")
        let mut newacct_data = Vec::new();
        newacct_data.extend_from_slice(&Name::from_str("eosio").unwrap().as_u64().to_le_bytes());
        newacct_data.extend_from_slice(&Name::from_str("newacct").unwrap().as_u64().to_le_bytes());
        let newacct_action = Action::new(
            Name::from_str("eosio").unwrap(),
            Name::from_str("newaccount").unwrap(),
            newacct_data,
            vec![PermissionLevel::new(
                Name::from_str("eosio").unwrap().as_u64(),
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let newacct_tx = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            Transaction::new(
                TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
                vec![],
                vec![newacct_action],
            )
            .pack()
            .unwrap()
            .into(),
        )
        .unwrap();

        // eosio.token::transfer(from="funder", to="newacct", 1 XPR, "")
        let mut transfer_data = Vec::new();
        transfer_data.extend_from_slice(&Name::from_str("funder").unwrap().as_u64().to_le_bytes());
        transfer_data.extend_from_slice(&Name::from_str("newacct").unwrap().as_u64().to_le_bytes());
        transfer_data.extend_from_slice(&10_000i64.to_le_bytes());
        transfer_data.extend_from_slice(&0x0000_0000_5250_5804u64.to_le_bytes());
        let transfer_tx = action_tx("eosio.token", "funder", transfer_data, 2);

        // Unrelated eosio.token::transfer traffic with the same asset symbol must
        // neither match nor pollute the dependency lookup.
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        mempool.add_transaction(newacct_tx.clone());
        for i in 0..250u16 {
            let mut unrelated_data = Vec::new();
            unrelated_data
                .extend_from_slice(&Name::from_str("alice").unwrap().as_u64().to_le_bytes());
            unrelated_data
                .extend_from_slice(&Name::from_str("bob").unwrap().as_u64().to_le_bytes());
            unrelated_data.extend_from_slice(&10_000i64.to_le_bytes());
            unrelated_data.extend_from_slice(&0x0000_0000_5250_5804u64.to_le_bytes());
            mempool.add_transaction(action_tx("eosio.token", "alice", unrelated_data, 100 + i));
        }

        let matched = mempool.matching_pending_for_preflight(&transfer_tx, 2_048, 64);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id(), newacct_tx.id());
        assert!(mempool.has_account_or_auth_mutations());

        // An unrelated transfer sharing the same `4,XPR` symbol matches nothing.
        let mut other_data = Vec::new();
        other_data.extend_from_slice(&Name::from_str("charlie").unwrap().as_u64().to_le_bytes());
        other_data.extend_from_slice(&Name::from_str("dave").unwrap().as_u64().to_le_bytes());
        other_data.extend_from_slice(&10_000i64.to_le_bytes());
        other_data.extend_from_slice(&0x0000_0000_5250_5804u64.to_le_bytes());
        let other = action_tx("eosio.token", "charlie", other_data, 999);
        assert!(
            mempool
                .matching_pending_for_preflight(&other, 2_048, 64)
                .is_empty()
        );
    }

    #[test]
    fn custom_token_transfers_between_unrelated_accounts_do_not_exhaust_pair_cap() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        // Paul, 2026-12-21 #3: 200 unrelated transfers on a non-system token
        // contract between pair A -> B must not share a key with A -> B.
        let funder_to_a_data = Name::from_str("alice")
            .unwrap()
            .as_u64()
            .to_le_bytes()
            .into_iter()
            .chain(Name::from_str("bob").unwrap().as_u64().to_le_bytes())
            .collect::<Vec<_>>();
        let tx_a = action_tx("my.token", "alice", funder_to_a_data, 1);

        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        mempool.add_transaction(tx_a.clone());
        for i in 0..200u16 {
            let mut unrelated = Vec::new();
            unrelated.extend_from_slice(&Name::from_str("charlie").unwrap().as_u64().to_le_bytes());
            unrelated.extend_from_slice(&Name::from_str("dave").unwrap().as_u64().to_le_bytes());
            mempool.add_transaction(action_tx("my.token", "charlie", unrelated, 100 + i));
        }

        let b_to_eve = Name::from_str("bob")
            .unwrap()
            .as_u64()
            .to_le_bytes()
            .into_iter()
            .chain(Name::from_str("eve").unwrap().as_u64().to_le_bytes())
            .collect::<Vec<_>>();
        let tx_b = action_tx("my.token", "bob", b_to_eve, 2);

        let matched = mempool.matching_pending_for_preflight(&tx_b, 2_048, 64);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id(), tx_a.id());
    }

    #[test]
    fn payer_pending_usage_tracks_live_detached_and_removed_entries() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let alice = Name::from_str("alice").unwrap().as_u64();
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let t1 = action_tx("eosio.token", "alice", vec![0; 16], 1);
        let t2 = action_tx("eosio.token", "alice", vec![0; 16], 2);
        mempool.add_transaction(t1.clone());
        mempool
            .try_add_transaction_with_cpu(t2.clone(), 250_000, false)
            .unwrap();

        let usage = mempool.payer_pending_usage(alice);
        assert_eq!(usage.tx_count, 2);
        assert!(usage.unprunable_bytes > 0);
        assert_eq!(usage.cpu_points, 250_000);

        let mut batch = mempool.take_all();
        assert_eq!(mempool.payer_pending_usage(alice).tx_count, 2);
        assert_eq!(mempool.payer_pending_usage(alice).cpu_points, 250_000);
        assert_eq!(
            batch.transactions_mut().pop_transaction().unwrap().id(),
            t1.id()
        );
        mempool.finish_batch(batch);

        assert_eq!(mempool.payer_pending_usage(alice).tx_count, 1);
        assert_eq!(mempool.payer_pending_usage(alice).cpu_points, 250_000);
        mempool.remove_transaction(t2.id());
        assert_eq!(mempool.payer_pending_usage(alice).tx_count, 0);
        assert_eq!(mempool.payer_pending_usage(alice).cpu_points, 0);
    }

    #[test]
    fn extract_preflight_keys_still_indexes_non_transfer_contract_accounts() {
        use crate::chain::{
            authority::PermissionLevel,
            name::Name,
            transaction::Action,
        };
        use std::str::FromStr;

        let action = Action::new(
            Name::from_str("my.contract").unwrap(),
            Name::from_str("setconfig").unwrap(),
            vec![],
            vec![PermissionLevel::new(
                Name::from_str("alice").unwrap().as_u64(),
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 9, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![action],
        );
        let packed = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            trx.pack().unwrap().into(),
        )
        .unwrap();
        let (keys, _) = extract_preflight_keys(&packed, DEFAULT_SYSTEM_ACCOUNTS[1]);
        assert!(keys.contains(&Name::from_str("my.contract").unwrap().as_u64()));
        assert!(keys.contains(&Name::from_str("alice").unwrap().as_u64()));
    }

    // Paul, 2026-12-22: a deferred transaction re-queued without its measured
    // CPU used to decay to the `min_transaction_cpu_usage` floor, so a payer
    // whose window was already reserved by measured transactions could admit
    // more work than it could ever execute.
    #[test]
    fn pop_and_requeue_with_cpu_preserves_the_payers_measured_reservation() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let alice = Name::from_str("alice").unwrap().as_u64();
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let t = action_tx("eosio.token", "alice", vec![0; 16], 1);
        assert!(
            mempool
                .try_add_transaction_with_cpu(t.clone(), 250_000, false)
                .unwrap()
        );
        assert_eq!(mempool.payer_pending_usage(alice).cpu_points, 250_000);

        let mut batch = mempool.take_all();
        let (popped, deadline, cpu_points) = batch
            .transactions_mut()
            .pop_transaction_with_deadline_and_cpu()
            .unwrap();
        assert_eq!(cpu_points, 250_000);
        assert_eq!(
            batch.transactions_mut().payer_pending_usage(alice).tx_count,
            0
        );
        assert!(
            batch
                .transactions_mut()
                .requeue_deferred_with_cpu(popped, deadline, cpu_points)
        );
        mempool.finish_batch(batch);

        let usage = mempool.payer_pending_usage(alice);
        assert_eq!(usage.tx_count, 1);
        assert_eq!(usage.cpu_points, 250_000);
        assert_eq!(usage.unmeasured_cpu_tx_count, 0);
    }

    // A pool mixing one measured heavy transaction with one zero-costed
    // (deferred or block-full) transaction must reserve `measured + min_cpu`,
    // not just `measured`: the old `cpu_points.max(tx_count * min_cpu)` let the
    // measured total hide the unmeasured entry.
    #[test]
    fn mixed_measured_and_unmeasured_pool_reserves_measured_plus_min_cpu() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        const MIN_CPU: u64 = 100_000;
        let alice = Name::from_str("alice").unwrap().as_u64();
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let heavy = action_tx("eosio.token", "alice", vec![0; 16], 1);
        let unmeasured = action_tx("eosio.token", "alice", vec![0; 16], 2);
        assert!(
            mempool
                .try_add_transaction_with_cpu(heavy.clone(), 900_000, false)
                .unwrap()
        );
        assert!(mempool.try_add_transaction(unmeasured.clone()).unwrap());

        let usage = mempool.payer_pending_usage(alice);
        assert_eq!(usage.tx_count, 2);
        assert_eq!(usage.cpu_points, 900_000);
        assert_eq!(usage.unmeasured_cpu_tx_count, 1);
        assert_eq!(usage.queued_cpu_points(MIN_CPU), 900_000 + MIN_CPU);

        // Removing the unmeasured entry releases exactly its floor.
        mempool.remove_transaction(unmeasured.id());
        let usage = mempool.payer_pending_usage(alice);
        assert_eq!(usage.unmeasured_cpu_tx_count, 0);
        assert_eq!(usage.queued_cpu_points(MIN_CPU), 900_000);
    }

    // The inverted key index used to keep stale ids for every removal that was
    // not the queue head, and `matching_pending_for_preflight` charged those
    // stale ids against its scan budget.
    #[test]
    fn removing_a_transaction_at_a_non_zero_index_leaves_no_stale_key_index_entries() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let y_bytes = Name::from_str("y").unwrap().as_u64().to_le_bytes().to_vec();
        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let first = action_tx("eosio.token", "funder", y_bytes.clone(), 1);
        let second = action_tx("eosio.token", "funder", y_bytes.clone(), 2);
        assert!(mempool.add_transaction(first.clone()));
        assert!(mempool.add_transaction(second.clone()));

        // `second` sits at index 1, so the old front-only pop left it indexed.
        mempool.remove_transaction(second.id());
        let funder = Name::from_str("funder").unwrap().as_u64();
        let bucket = mempool
            .key_index
            .get(&funder)
            .expect("the surviving transaction is still indexed");
        assert_eq!(bucket.len(), 1);
        assert_eq!(
            bucket.iter().next().map(|(_, bytes)| *bytes),
            Some(first.id().0.0)
        );

        // A dependent target finds the survivor with a one-candidate budget:
        // a stale id would have consumed it.
        let target = action_tx("eosio.token", "y", vec![], 3);
        let matched = mempool.matching_pending_for_preflight(&target, 1, 8);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id(), first.id());
    }

    // Paul, 2026-12-26: when `funder` creates `newacct` and then queues >= 64
    // transfers ahead of `funder -> newacct`, the 64-match cap used to fill
    // with transfers and miss `newaccount newacct`.
    #[test]
    fn account_or_auth_mutation_is_found_behind_sixty_four_transfers_from_same_funder() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let funder = Name::from_str("funder").unwrap().as_u64();
        let newacct = Name::from_str("newacct").unwrap().as_u64();
        let other = Name::from_str("other").unwrap().as_u64();

        let mut newacct_data = Vec::new();
        newacct_data.extend_from_slice(&funder.to_le_bytes());
        newacct_data.extend_from_slice(&newacct.to_le_bytes());
        // Build a real `newaccount` action name so `mutates_account_or_auth` is set.
        let create_action = crate::chain::transaction::Action::new(
            Name::from_str("eosio").unwrap(),
            Name::from_str("newaccount").unwrap(),
            newacct_data,
            vec![crate::chain::authority::PermissionLevel::new(
                funder,
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let create_trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![create_action],
        );
        let create_packed = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            create_trx.pack().unwrap().into(),
        )
        .unwrap();
        assert!(mempool.add_transaction(create_packed.clone()));

        let mut transfer_data = Vec::new();
        transfer_data.extend_from_slice(&funder.to_le_bytes());
        transfer_data.extend_from_slice(&other.to_le_bytes());
        transfer_data.extend_from_slice(&100i64.to_le_bytes());
        transfer_data.extend_from_slice(&0x0000_0000_5250_5804u64.to_le_bytes());
        for i in 0..100u16 {
            let transfer = crate::chain::transaction::Action::new(
                Name::from_str("eosio.token").unwrap(),
                Name::from_str("transfer").unwrap(),
                transfer_data.clone(),
                vec![crate::chain::authority::PermissionLevel::new(
                    funder,
                    Name::from_str("active").unwrap().as_u64(),
                )],
            );
            let trx = Transaction::new(
                TransactionHeader::new(
                    TimePointSec::maximum(),
                    10 + i,
                    0,
                    0u32.into(),
                    0,
                    0u32.into(),
                ),
                vec![],
                vec![transfer],
            );
            let packed = PackedTransaction::new(
                Vec::new(),
                TransactionCompression::None,
                pulsevm_crypto::Bytes::default(),
                trx.pack().unwrap().into(),
            )
            .unwrap();
            assert!(mempool.add_transaction(packed));
        }

        let mut target_data = Vec::new();
        target_data.extend_from_slice(&funder.to_le_bytes());
        target_data.extend_from_slice(&newacct.to_le_bytes());
        let target_action = crate::chain::transaction::Action::new(
            Name::from_str("eosio.token").unwrap(),
            Name::from_str("transfer").unwrap(),
            target_data,
            vec![crate::chain::authority::PermissionLevel::new(
                funder,
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let target_trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 999, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![target_action],
        );
        let target = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            target_trx.pack().unwrap().into(),
        )
        .unwrap();

        let matched = mempool.matching_pending_for_preflight(&target, 2_048, 64);
        assert!(
            matched.iter().any(|t| t.id() == create_packed.id()),
            "newaccount newacct must not be starved behind 100 transfers from funder"
        );
    }

    // Paul, 2026-12-26: contract actions carrying an account name past offsets
    // 0/8/16 (within the leading 512-byte window) must still be matched.
    #[test]
    fn custom_action_data_name_past_offset_sixteen_matches_in_512_byte_window() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let target_acct = Name::from_str("customacct").unwrap().as_u64();
        let funder = Name::from_str("funder").unwrap().as_u64();

        let mut data = vec![0u8; 40];
        data[32..40].copy_from_slice(&target_acct.to_le_bytes());

        let setup_action = crate::chain::transaction::Action::new(
            Name::from_str("customapp").unwrap(),
            Name::from_str("register").unwrap(),
            data,
            vec![crate::chain::authority::PermissionLevel::new(
                funder,
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let setup_trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![setup_action],
        );
        let setup_packed = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            setup_trx.pack().unwrap().into(),
        )
        .unwrap();
        assert!(mempool.add_transaction(setup_packed.clone()));

        let target = action_tx("eosio.token", "customacct", vec![], 2);
        let matched = mempool.matching_pending_for_preflight(&target, 2_048, 64);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id(), setup_packed.id());
    }

    // Paul, 2026-12-30, finding 2.1: the 512-byte scan used a sliding window
    // and `Vec::contains` de-duplication, so extraction was quadratic and ran
    // under the mempool read lock. Extraction is now bounded by a key cap and
    // reads only aligned offsets.
    #[test]
    fn preflight_key_extraction_is_bounded_for_large_action_data() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        // 64 DISTINCT valid names, so de-duplication cannot collapse them and
        // the cap is actually exercised.
        let mut data = Vec::with_capacity(512);
        // Antelope names use [a-z1-5] only, so encode the index in base-5.
        let digits = b"12345";
        for i in 0..64u64 {
            let mut n = i;
            let mut suffix = [b'1'; 4];
            for slot in suffix.iter_mut().rev() {
                *slot = digits[(n % 5) as usize];
                n /= 5;
            }
            let name = Name::from_str(&format!(
                "acct{}{}{}{}",
                suffix[0] as char, suffix[1] as char, suffix[2] as char, suffix[3] as char
            ))
            .unwrap()
            .as_u64();
            data.extend_from_slice(&name.to_le_bytes());
        }
        let action = crate::chain::transaction::Action::new(
            Name::from_str("customapp").unwrap(),
            Name::from_str("bulk").unwrap(),
            data,
            vec![crate::chain::authority::PermissionLevel::new(
                Name::from_str("funder").unwrap().as_u64(),
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![action],
        );
        let packed = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            trx.pack().unwrap().into(),
        )
        .unwrap();
        let (keys, _) = extract_preflight_keys(&packed, DEFAULT_SYSTEM_ACCOUNTS[1]);
        assert_eq!(
            keys.len(),
            MAX_PREFLIGHT_KEYS_PER_TRANSACTION,
            "64 distinct names must fill the cap exactly"
        );
    }

    // Paul, 2026-12-30, finding 2.2: a sliding window over arbitrary bytes
    // matched asset symbols, producer names and URL text, so 100 unrelated
    // `delegatebw` actions all matched each other. Aligned offsets plus name
    // validation keep the index to real account names.
    #[test]
    fn unrelated_delegatebw_actions_do_not_match_each_other() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        for i in 0..100u64 {
            // Each action has a different amount; the asset symbol bytes are
            // shared across all of them.
            let mut data = Vec::new();
            data.extend_from_slice(&Name::from_str("funder").unwrap().as_u64().to_le_bytes());
            data.extend_from_slice(&Name::from_str("other").unwrap().as_u64().to_le_bytes());
            data.extend_from_slice(&(i + 1).to_le_bytes());
            data.extend_from_slice(&0x0000_0000_5250_5804u64.to_le_bytes());
            let action = crate::chain::transaction::Action::new(
                Name::from_str("eosio").unwrap(),
                Name::from_str("delegatebw").unwrap(),
                data,
                vec![crate::chain::authority::PermissionLevel::new(
                    Name::from_str("funder").unwrap().as_u64(),
                    Name::from_str("active").unwrap().as_u64(),
                )],
            );
            let trx = Transaction::new(
                TransactionHeader::new(
                    TimePointSec::maximum(),
                    10 + i as u16,
                    0,
                    0u32.into(),
                    0,
                    0u32.into(),
                ),
                vec![],
                vec![action],
            );
            let packed = PackedTransaction::new(
                Vec::new(),
                TransactionCompression::None,
                pulsevm_crypto::Bytes::default(),
                trx.pack().unwrap().into(),
            )
            .unwrap();
            assert!(mempool.add_transaction(packed));
        }

        // A target whose only possible link to the pooled actions is the shared
        // asset-symbol bytes: it names a different account and a different
        // contract. An empty result proves the aligned-offset scan does not
        // index the symbol (a sliding window did, matching all 100).
        let target = action_tx("othercntrct", "unrelated", vec![], 999);
        let matched = mempool.matching_pending_for_preflight(&target, 2_048, 64);
        assert!(
            matched.is_empty(),
            "the shared asset symbol must not match unrelated actions, got {}",
            matched.len()
        );
    }

    // Paul, 2026-12-30, finding 2.3: an action merely *named* `updateauth` on
    // any contract was treated as an authority change. Only the system account
    // can change authority.
    #[test]
    fn updateauth_on_a_non_system_contract_is_not_an_authority_mutation() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let mut data = Vec::new();
        data.extend_from_slice(&Name::from_str("victim").unwrap().as_u64().to_le_bytes());
        let action = crate::chain::transaction::Action::new(
            Name::from_str("attackr").unwrap(),
            Name::from_str("updateauth").unwrap(),
            data,
            vec![crate::chain::authority::PermissionLevel::new(
                Name::from_str("attacker").unwrap().as_u64(),
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![action],
        );
        let packed = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            trx.pack().unwrap().into(),
        )
        .unwrap();
        let (_, mutates) = extract_preflight_keys(&packed, DEFAULT_SYSTEM_ACCOUNTS[1]);
        assert!(
            !mutates,
            "updateauth on a non-system contract must not count as an authority mutation"
        );
        assert!(!transaction_contains_account_or_auth_mutation(
            &packed,
            DEFAULT_SYSTEM_ACCOUNTS[1]
        ));
    }

    // Paul, 2026-12-30, finding 2.4: the priority pass counted non-mutation
    // entries against `max_scan`, so 2,048 pooled transfers starved it.
    #[test]
    fn mutation_priority_pass_is_not_starved_by_two_thousand_transfers() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let funder = Name::from_str("funder").unwrap().as_u64();
        let newacct = Name::from_str("newacct").unwrap().as_u64();
        let other = Name::from_str("other").unwrap().as_u64();

        let mut newacct_data = Vec::new();
        newacct_data.extend_from_slice(&funder.to_le_bytes());
        newacct_data.extend_from_slice(&newacct.to_le_bytes());
        let create_action = crate::chain::transaction::Action::new(
            Name::from_str("eosio").unwrap(),
            Name::from_str("newaccount").unwrap(),
            newacct_data,
            vec![crate::chain::authority::PermissionLevel::new(
                funder,
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let create_trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![create_action],
        );
        let create_packed = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            create_trx.pack().unwrap().into(),
        )
        .unwrap();
        assert!(mempool.add_transaction(create_packed.clone()));

        let mut transfer_data = Vec::new();
        transfer_data.extend_from_slice(&funder.to_le_bytes());
        transfer_data.extend_from_slice(&other.to_le_bytes());
        transfer_data.extend_from_slice(&100i64.to_le_bytes());
        transfer_data.extend_from_slice(&0x0000_0000_5250_5804u64.to_le_bytes());
        for i in 0..2_048u16 {
            let transfer = crate::chain::transaction::Action::new(
                Name::from_str("eosio.token").unwrap(),
                Name::from_str("transfer").unwrap(),
                transfer_data.clone(),
                vec![crate::chain::authority::PermissionLevel::new(
                    funder,
                    Name::from_str("active").unwrap().as_u64(),
                )],
            );
            let trx = Transaction::new(
                TransactionHeader::new(
                    TimePointSec::maximum(),
                    10 + i,
                    0,
                    0u32.into(),
                    0,
                    0u32.into(),
                ),
                vec![],
                vec![transfer],
            );
            let packed = PackedTransaction::new(
                Vec::new(),
                TransactionCompression::None,
                pulsevm_crypto::Bytes::default(),
                trx.pack().unwrap().into(),
            )
            .unwrap();
            assert!(mempool.add_transaction(packed));
        }

        let mut target_data = Vec::new();
        target_data.extend_from_slice(&funder.to_le_bytes());
        target_data.extend_from_slice(&newacct.to_le_bytes());
        let target_action = crate::chain::transaction::Action::new(
            Name::from_str("eosio.token").unwrap(),
            Name::from_str("transfer").unwrap(),
            target_data,
            vec![crate::chain::authority::PermissionLevel::new(
                funder,
                Name::from_str("active").unwrap().as_u64(),
            )],
        );
        let target_trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 999, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![target_action],
        );
        let target = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            target_trx.pack().unwrap().into(),
        )
        .unwrap();

        let matched = mempool.matching_pending_for_preflight(&target, 2_048, 64);
        assert!(
            matched.iter().any(|t| t.id() == create_packed.id()),
            "newaccount must not be starved behind 2,048 transfers"
        );
    }

    // Paul, 2026-12-30, finding 2.6: with ONLY_BILL_FIRST_AUTHORIZER active a
    // second authorizer is not billed, so its own window must not be reduced by
    // pooled transactions it will not pay for.
    #[test]
    fn only_bill_first_authorizer_reserves_usage_only_for_the_first_authorizer() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let alice = Name::from_str("alice").unwrap().as_u64();
        let bob = Name::from_str("bob").unwrap().as_u64();
        let active = Name::from_str("active").unwrap().as_u64();

        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        // A pooled transaction billed to alice (first authorizer) with bob as
        // second authorizer.
        let action = crate::chain::transaction::Action::new(
            Name::from_str("contract").unwrap(),
            Name::from_str("work").unwrap(),
            vec![],
            vec![
                crate::chain::authority::PermissionLevel::new(alice, active),
                crate::chain::authority::PermissionLevel::new(bob, active),
            ],
        );
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![action],
        );
        let packed = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            trx.pack().unwrap().into(),
        )
        .unwrap();
        assert!(
            mempool
                .try_add_transaction_with_cpu(packed, 500_000, false)
                .unwrap()
        );

        // A follow-up transaction with the same two authorizers.
        let follow_action = crate::chain::transaction::Action::new(
            Name::from_str("contract").unwrap(),
            Name::from_str("work").unwrap(),
            vec![],
            vec![
                crate::chain::authority::PermissionLevel::new(alice, active),
                crate::chain::authority::PermissionLevel::new(bob, active),
            ],
        );
        let follow = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 2, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![follow_action],
        );

        // With ONLY_BILL_FIRST_AUTHORIZER active, only alice's usage is
        // reserved; bob's window is untouched.
        let usages = mempool.pending_usages_for_transaction(&follow, true);
        assert_eq!(usages.len(), 1);
        assert!(usages.contains_key(&alice));
        assert!(!usages.contains_key(&bob));

        // Without the feature, both authorizers are reserved.
        let usages = mempool.pending_usages_for_transaction(&follow, false);
        assert_eq!(usages.len(), 2);
        assert!(usages.contains_key(&alice));
        assert!(usages.contains_key(&bob));
    }

    // GLM review of 9ebd9dba, finding 1: requeue and index rebuilds hardcoded
    // `only_bill_first = false`, so a deferred transaction re-reserved the
    // second authorizer's window.
    #[test]
    fn only_bill_first_survives_requeue_and_prune() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let alice = Name::from_str("alice").unwrap().as_u64();
        let bob = Name::from_str("bob").unwrap().as_u64();
        let active = Name::from_str("active").unwrap().as_u64();

        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let action = crate::chain::transaction::Action::new(
            Name::from_str("contract").unwrap(),
            Name::from_str("work").unwrap(),
            vec![],
            vec![
                crate::chain::authority::PermissionLevel::new(alice, active),
                crate::chain::authority::PermissionLevel::new(bob, active),
            ],
        );
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![action],
        );
        let packed = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            trx.pack().unwrap().into(),
        )
        .unwrap();
        assert!(
            mempool
                .try_add_transaction_with_cpu(packed, 500_000, true)
                .unwrap()
        );
        assert_eq!(mempool.payer_pending_usage(alice).tx_count, 1);
        assert_eq!(mempool.payer_pending_usage(bob).tx_count, 0);

        // Requeue (deferral) must keep bob unreserved.
        let (tx, expiration, cpu) = mempool.pop_transaction_with_deadline_and_cpu().unwrap();
        mempool.requeue_deferred_with_cpu_and_billing(tx, expiration, cpu, true);
        assert_eq!(mempool.payer_pending_usage(alice).tx_count, 1);
        assert_eq!(
            mempool.payer_pending_usage(bob).tx_count,
            0,
            "requeue must not reserve the second authorizer"
        );

        // A prune (which runs after every accepted block) must too.
        mempool.prune(&HashSet::new());
        assert_eq!(mempool.payer_pending_usage(alice).tx_count, 1);
        assert_eq!(
            mempool.payer_pending_usage(bob).tx_count,
            0,
            "prune must not reserve the second authorizer"
        );
    }

    // GLM review of 9ebd9dba, finding 2: a transaction with two mutation
    // targets was not indexed at all, so it was starved behind transfers.
    #[test]
    fn multi_target_mutation_is_indexed_under_every_target() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let mut mempool = Mempool::new();
        mempool.set_system_account(pulsevm_name_macro::name!("eosio"));
        let funder = Name::from_str("funder").unwrap().as_u64();
        let active = Name::from_str("active").unwrap().as_u64();
        let target_a = Name::from_str("targetaa").unwrap().as_u64();
        let target_b = Name::from_str("targetbb").unwrap().as_u64();

        let make_newaccount = |name: u64, nonce: u16| {
            let mut data = Vec::new();
            data.extend_from_slice(&funder.to_le_bytes());
            data.extend_from_slice(&name.to_le_bytes());
            let action = crate::chain::transaction::Action::new(
                Name::from_str("eosio").unwrap(),
                Name::from_str("newaccount").unwrap(),
                data,
                vec![crate::chain::authority::PermissionLevel::new(
                    funder, active,
                )],
            );
            let trx = Transaction::new(
                TransactionHeader::new(
                    TimePointSec::maximum(),
                    nonce,
                    0,
                    0u32.into(),
                    0,
                    0u32.into(),
                ),
                vec![],
                vec![action],
            );
            PackedTransaction::new(
                Vec::new(),
                TransactionCompression::None,
                pulsevm_crypto::Bytes::default(),
                trx.pack().unwrap().into(),
            )
            .unwrap()
        };

        // One transaction creating two accounts.
        let mut data_a = Vec::new();
        data_a.extend_from_slice(&funder.to_le_bytes());
        data_a.extend_from_slice(&target_a.to_le_bytes());
        let mut data_b = Vec::new();
        data_b.extend_from_slice(&funder.to_le_bytes());
        data_b.extend_from_slice(&target_b.to_le_bytes());
        let dual = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![
                crate::chain::transaction::Action::new(
                    Name::from_str("eosio").unwrap(),
                    Name::from_str("newaccount").unwrap(),
                    data_a,
                    vec![crate::chain::authority::PermissionLevel::new(
                        funder, active,
                    )],
                ),
                crate::chain::transaction::Action::new(
                    Name::from_str("eosio").unwrap(),
                    Name::from_str("newaccount").unwrap(),
                    data_b,
                    vec![crate::chain::authority::PermissionLevel::new(
                        funder, active,
                    )],
                ),
            ],
        );
        let dual_packed = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            dual.pack().unwrap().into(),
        )
        .unwrap();
        assert!(mempool.add_transaction(dual_packed.clone()));

        // Fill with transfers from the same funder.
        let other = Name::from_str("other").unwrap().as_u64();
        let mut transfer_data = Vec::new();
        transfer_data.extend_from_slice(&funder.to_le_bytes());
        transfer_data.extend_from_slice(&other.to_le_bytes());
        transfer_data.extend_from_slice(&100i64.to_le_bytes());
        transfer_data.extend_from_slice(&0x0000_0000_5250_5804u64.to_le_bytes());
        for i in 0..2_048u16 {
            let action = crate::chain::transaction::Action::new(
                Name::from_str("eosio.token").unwrap(),
                Name::from_str("transfer").unwrap(),
                transfer_data.clone(),
                vec![crate::chain::authority::PermissionLevel::new(
                    funder, active,
                )],
            );
            let trx = Transaction::new(
                TransactionHeader::new(
                    TimePointSec::maximum(),
                    10 + i,
                    0,
                    0u32.into(),
                    0,
                    0u32.into(),
                ),
                vec![],
                vec![action],
            );
            let packed = PackedTransaction::new(
                Vec::new(),
                TransactionCompression::None,
                pulsevm_crypto::Bytes::default(),
                trx.pack().unwrap().into(),
            )
            .unwrap();
            assert!(mempool.add_transaction(packed));
        }

        // A target naming either created account must find the dual mutation.
        for target_name in [target_a, target_b] {
            let mut target_data = Vec::new();
            target_data.extend_from_slice(&funder.to_le_bytes());
            target_data.extend_from_slice(&target_name.to_le_bytes());
            let action = crate::chain::transaction::Action::new(
                Name::from_str("eosio.token").unwrap(),
                Name::from_str("transfer").unwrap(),
                target_data,
                vec![crate::chain::authority::PermissionLevel::new(
                    funder, active,
                )],
            );
            let trx = Transaction::new(
                TransactionHeader::new(
                    TimePointSec::maximum(),
                    999,
                    0,
                    0u32.into(),
                    0,
                    0u32.into(),
                ),
                vec![],
                vec![action],
            );
            let target = PackedTransaction::new(
                Vec::new(),
                TransactionCompression::None,
                pulsevm_crypto::Bytes::default(),
                trx.pack().unwrap().into(),
            )
            .unwrap();
            let matched = mempool.matching_pending_for_preflight(&target, 2_048, 64);
            assert!(
                matched.iter().any(|t| t.id() == dual_packed.id()),
                "dual-target mutation must be found behind 2,048 transfers"
            );
        }
        let _ = make_newaccount;
    }

    // GLM review of 9ebd9dba, finding 3: a first action whose data filled the
    // 64-key cap dropped every later action's authorizers.
    #[test]
    fn key_cap_does_not_drop_later_action_authorizers() {
        use crate::chain::name::Name;
        use std::str::FromStr;

        let active = Name::from_str("active").unwrap().as_u64();
        let dependson = Name::from_str("dependson").unwrap().as_u64();

        // Action 0: 512 bytes of distinct valid-looking names.
        let mut filler = Vec::new();
        for i in 0..64u64 {
            let raw = 0x3000_0000_0000_0000u64 | (i << 40) | 0x0101_0101_0101;
            filler.extend_from_slice(&raw.to_le_bytes());
        }
        let action0 = crate::chain::transaction::Action::new(
            Name::from_str("filler").unwrap(),
            Name::from_str("bulk").unwrap(),
            filler,
            vec![crate::chain::authority::PermissionLevel::new(
                Name::from_str("filler").unwrap().as_u64(),
                active,
            )],
        );
        // Action 1: authorized by `dependson`.
        let action1 = crate::chain::transaction::Action::new(
            Name::from_str("somecontract").unwrap(),
            Name::from_str("work").unwrap(),
            vec![],
            vec![crate::chain::authority::PermissionLevel::new(
                dependson, active,
            )],
        );
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
            vec![],
            vec![action0, action1],
        );
        let packed = PackedTransaction::new(
            Vec::new(),
            TransactionCompression::None,
            pulsevm_crypto::Bytes::default(),
            trx.pack().unwrap().into(),
        )
        .unwrap();
        let (keys, _) = extract_preflight_keys(&packed, DEFAULT_SYSTEM_ACCOUNTS[1]);
        assert!(
            keys.contains(&dependson),
            "a later action's authorizer must survive the key cap"
        );
        assert!(
            keys.contains(&Name::from_str("somecontract").unwrap().as_u64()),
            "a later action's contract must survive the key cap"
        );
    }
}
