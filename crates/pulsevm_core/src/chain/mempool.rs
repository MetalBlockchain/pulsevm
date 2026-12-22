use std::{
    collections::{
        BTreeMap,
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
    // Monotonic id for detached batches so `transactions()` can include in-flight
    // batches in execution order while `finish_batch` removes only its own.
    next_batch_id: u64,
    detached_batches: Vec<(u64, Vec<Arc<PackedTransaction>>)>,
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
            next_batch_id: 0,
            detached_batches: Vec::new(),
        }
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
        self.try_add_transaction_at(transaction, TimePointSec::now())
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
        self.try_insert_with_deadline(Arc::new(transaction), expiration)
    }

    fn try_insert_with_deadline(
        &mut self,
        transaction: Arc<PackedTransaction>,
        expiration: u32,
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
        if let Some(transaction) = self.transactions_list.pop_front() {
            self.transactions_map.remove(transaction.id());
            let expiration = self.expiration_by_id.remove(transaction.id());
            if let Some(expiration) = expiration {
                self.remove_expiration(expiration);
            }
            let packed = Arc::unwrap_or_clone(transaction);
            return Some((packed, expiration));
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
        let expiration = original_expiration.unwrap_or_else(|| {
            TimePointSec::now()
                .sec_since_epoch()
                .saturating_add(DEFAULT_MEMPOOL_TRANSACTION_TTL_SECS)
        });
        self.try_insert_with_deadline(Arc::new(transaction), expiration)
            .unwrap_or(false)
    }

    pub fn remove_transaction(&mut self, tx_id: &Id) {
        if let Some(index) = self.transactions_list.iter().position(|x| x.id() == tx_id) {
            let transaction = self.transactions_list.remove(index).unwrap();
            self.transactions_map.remove(tx_id);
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

    /// The pooled transactions in execution order, including any currently
    /// detached build/verify batches ahead of live arrivals. Used by push
    /// preflight so a transaction that depends on one already admitted (even if
    /// that predecessor is currently detached in a block build/verify) is not
    /// refused against stale state.
    pub fn transactions(&self) -> impl Iterator<Item = &PackedTransaction> {
        self.detached_batches
            .iter()
            .flat_map(|(_, batch)| batch.iter().map(Arc::as_ref))
            .chain(self.transactions_list.iter().map(Arc::as_ref))
    }

    /// Collect pooled transactions (newest-first scan up to `max_scan`, capped
    /// at `max_matches` and a tight wall-clock budget) that may establish state
    /// needed by `target`, returned in chronological execution order.
    ///
    /// Unrelated transactions (for example, unrelated `eosio.token::transfer`
    /// traffic) are skipped while matching actor/account/contract dependencies
    /// are expanded transitively. An unrelated failing push therefore matches
    /// nothing and pays zero pool replays, while a dependent pair stays visible
    /// across hundreds of unrelated pooled transactions or a detached batch.
    pub fn matching_pending_for_preflight(
        &self,
        target: &PackedTransaction,
        max_scan: usize,
        max_matches: usize,
    ) -> Vec<PackedTransaction> {
        const SYSTEM_AND_TOKEN_CONTRACTS: [u64; 4] = [
            pulsevm_name_macro::name!("eosio"),
            pulsevm_name_macro::name!("pulse"),
            pulsevm_name_macro::name!("eosio.token"),
            pulsevm_name_macro::name!("pulse.token"),
        ];
        // Scan only the leading action-data window where target account/name
        // parameters sit, avoiding large payloads such as 200 KB msig memos.
        const DATA_SCAN_BYTES: usize = 512;
        const SCAN_BUDGET: Duration = Duration::from_millis(5);

        if max_scan == 0 || max_matches == 0 {
            return Vec::new();
        }
        if self.transactions_list.is_empty() && self.detached_batches.is_empty() {
            return Vec::new();
        }

        let target_trx = target.get_transaction();
        let mut relevant_names: Vec<u64> = Vec::with_capacity(8);
        let mut relevant_contracts: Vec<u64> = Vec::with_capacity(4);
        let push_unique = |list: &mut Vec<u64>, val: u64| {
            if !list.contains(&val) {
                list.push(val);
            }
        };
        for action in &target_trx.actions {
            let contract = action.account().as_u64();
            if !SYSTEM_AND_TOKEN_CONTRACTS.contains(&contract) {
                push_unique(&mut relevant_names, contract);
                push_unique(&mut relevant_contracts, contract);
            }
            for auth in action.authorization() {
                push_unique(&mut relevant_names, auth.actor());
            }
        }
        for action in &target_trx.context_free_actions {
            let contract = action.account().as_u64();
            if !SYSTEM_AND_TOKEN_CONTRACTS.contains(&contract) {
                push_unique(&mut relevant_names, contract);
                push_unique(&mut relevant_contracts, contract);
            }
        }
        if relevant_names.is_empty() && relevant_contracts.is_empty() {
            return Vec::new();
        }

        let started = Instant::now();
        let mut matched: Vec<Arc<PackedTransaction>> = Vec::new();
        let mut scanned = 0usize;
        let candidates = self.transactions_list.iter().rev().chain(
            self.detached_batches
                .iter()
                .rev()
                .flat_map(|(_, b)| b.iter().rev()),
        );

        for candidate in candidates {
            if scanned >= max_scan
                || matched.len() >= max_matches
                || (scanned & 63 == 0 && scanned > 0 && started.elapsed() >= SCAN_BUDGET)
            {
                break;
            }
            scanned += 1;
            if candidate.id() == target.id() {
                continue;
            }

            let candidate_trx = candidate.get_transaction();
            let matches = candidate_trx.actions.iter().any(|action| {
                let contract = action.account().as_u64();
                if relevant_contracts.contains(&contract) {
                    return true;
                }
                if action
                    .authorization()
                    .iter()
                    .any(|auth| relevant_names.contains(&auth.actor()))
                {
                    return true;
                }
                let data = action.data();
                let prefix = &data[..data.len().min(DATA_SCAN_BYTES)];
                prefix.windows(8).any(|chunk| {
                    let raw = u64::from_le_bytes(chunk.try_into().expect("8-byte window"));
                    relevant_names.contains(&raw)
                })
            });

            if matches {
                for action in &candidate_trx.actions {
                    let contract = action.account().as_u64();
                    if !SYSTEM_AND_TOKEN_CONTRACTS.contains(&contract) {
                        push_unique(&mut relevant_contracts, contract);
                    }
                    for auth in action.authorization() {
                        push_unique(&mut relevant_names, auth.actor());
                    }
                }
                matched.push(Arc::clone(candidate));
            }
        }

        matched.reverse();
        matched.into_iter().map(Arc::unwrap_or_clone).collect()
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
        let detached_snapshot: Vec<Arc<PackedTransaction>> =
            self.transactions_list.iter().map(Arc::clone).collect();
        if !detached_snapshot.is_empty() {
            self.detached_batches.push((batch_id, detached_snapshot));
        }
        let transactions = Mempool {
            transactions_list: std::mem::take(&mut self.transactions_list),
            transactions_map: std::mem::take(&mut self.transactions_map),
            reserved_ids: HashSet::new(),
            expiration_by_id: std::mem::take(&mut self.expiration_by_id),
            expiration_counts: std::mem::take(&mut self.expiration_counts),
            retry_not_before: std::mem::take(&mut self.retry_not_before),
            retry_failures: std::mem::take(&mut self.retry_failures),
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
            let id = transaction.id().clone();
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
            let retry_not_before = older.retry_not_before.remove(&id);
            let retry_failures = older.retry_failures.remove(&id);
            if self.transactions_list.len() + self.reserved_ids.len() < MAX_MEMPOOL_SIZE
                && self.transactions_map.insert(id)
            {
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
            .retain(|(id, _)| *id != batch.batch_id);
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
        self.transactions_map = self
            .transactions_list
            .iter()
            .map(|tx| tx.id().clone())
            .collect();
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
        let t = tx(7);
        assert!(!mempool.contains(t.id()));
        mempool.add_transaction(t.clone());
        assert!(mempool.contains(t.id()));
    }

    #[test]
    fn pop_transaction_allows_readmission() {
        let mut mempool = Mempool::new();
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
        let t = tx(4);
        mempool.add_transaction(t.clone());
        mempool.remove_transaction(t.id());
        assert!(!mempool.contains(t.id()));
        assert!(!mempool.has_transactions());
    }

    #[test]
    fn prune_removes_included_transactions() {
        let mut mempool = Mempool::new();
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
        for i in 0..MAX_MEMPOOL_SIZE {
            assert!(mempool.add_transaction(tx(i as u16)));
        }
        // A new, distinct transaction is refused once the mempool is full.
        assert!(!mempool.add_transaction(tx(MAX_MEMPOOL_SIZE as u16)));
    }

    #[test]
    fn try_add_transaction_reports_a_full_pool_as_an_error() {
        let mut mempool = Mempool::new();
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
}
