use std::{
    sync::{
        Arc,
        atomic::{
            AtomicBool,
            Ordering,
        },
    },
    time::Duration,
};

use pulsevm_core::{
    mempool::Mempool,
    time::TimePoint,
};
use tokio::{
    sync::{
        Notify,
        RwLock,
    },
    task::JoinHandle,
    time::interval,
};

/// The `empty_block_interval_ms` default, for a timer nobody configured.
const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);

/// One block slot: how often the timer looks at the pool and the head.
const SLOT: Duration = Duration::from_millis(500);

/// Age of the block the next build would sit on, in whole slots as the builder
/// counts them. `None` means "can't tell right now" (controller busy, parent
/// unknown); the timer then skips the slot rather than wait for a lock.
pub type HeadAgeProbe = Arc<dyn Fn() -> Option<Duration> + Send + Sync>;

/// Height of the block the next build would produce. `None` means "can't tell
/// right now"; the timer then treats every pooled transaction as retryable
/// rather than risk never waking the builder.
pub type NextBlockHeightProbe = Arc<dyn Fn() -> Option<u32> + Send + Sync>;

/// Whether the node is currently sealed at H awaiting an activation COMMIT
/// certificate (#113) and must not wake the block builder.
pub type SealedStartProbe = Arc<dyn Fn() -> bool + Send + Sync>;

#[derive(Clone)]
pub struct BlockTimer {
    pub production_enabled: bool,
    pub mempool: Arc<RwLock<Mempool>>,
    pub notify_block_build: Arc<Notify>,
    // Set when the wake-up does not depend on the pool having transactions
    // (the quiet-chain heartbeat), so the waiter must not second-guess it.
    unconditional_build: Arc<AtomicBool>,
    pub server_address: Arc<RwLock<Option<String>>>,
    pub block_timer: Arc<RwLock<Option<JoinHandle<()>>>>,
    /// The `empty_block_interval_ms` the builder enforces, set before `start`.
    /// The heartbeat asks for an empty block once the head is this old.
    pub heartbeat_interval: Duration,
    /// Without one the timer never asks for an empty block.
    pub head_age: Option<HeadAgeProbe>,
    /// The height the next build would produce, so the timer can skip waking
    /// the builder for transactions still backing off after a failed attempt.
    pub next_block_height: Option<NextBlockHeightProbe>,
    /// Sealed-start gate probe: returns true while awaiting the COMMIT cert.
    pub sealed_gate: Option<SealedStartProbe>,
}

impl BlockTimer {
    pub fn new(mempool: Arc<RwLock<Mempool>>) -> Self {
        BlockTimer {
            production_enabled: true,
            mempool,
            notify_block_build: Arc::new(Notify::new()),
            unconditional_build: Arc::new(AtomicBool::new(false)),
            server_address: Arc::new(RwLock::new(None)),
            block_timer: Arc::new(RwLock::new(None)),
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
            head_age: None,
            next_block_height: None,
            sealed_gate: None,
        }
    }

    fn is_sealed(&self) -> bool {
        self.sealed_gate.as_ref().is_some_and(|probe| probe())
    }

    /// Whether an empty build would pass the builder's interval check right
    /// now; `None` when there is no probe or it cannot tell. The heartbeat
    /// treats unknown as "not yet", a wake already pending as "let it through".
    fn head_is_old_enough(&self) -> Option<bool> {
        let probe = self.head_age.as_ref()?;
        Some(probe()? >= self.heartbeat_interval)
    }

    /// The quiet-chain heartbeat, run every slot. It used to fire on its own
    /// fixed period, but the builder measures the interval from the parent
    /// block, so a heartbeat landing just short of the boundary was refused
    /// and the chain idled a second full interval (121 s at 60000). Asking
    /// only once the parent is old enough keeps the gap within one slot of
    /// the setting.
    async fn check_heartbeat(&self) {
        if self.production_enabled && !self.is_sealed() && self.head_is_old_enough() == Some(true) {
            self.request_block_build().await;
        }
    }

    pub async fn start(&mut self, address: String) {
        let mut server_address = self.server_address.write().await;
        *server_address = Some(address);

        let mut block_timer = self.block_timer.write().await;

        if block_timer.is_none() {
            *block_timer = Some(build_block_timer(self.clone()).await);
        }
    }

    /// Ask for a build that is wanted whether or not the pool has anything,
    /// such as the heartbeat that keeps head time moving on a quiet chain.
    pub async fn request_block_build(&self) {
        if self.production_enabled {
            self.unconditional_build.store(true, Ordering::SeqCst);
            self.notify_block_build.notify_one();
        }
    }

    async fn request_transaction_build(&self) {
        if self.production_enabled {
            self.notify_block_build.notify_one();
        }
    }

    pub async fn check_block_build(&self) {
        // Do not wake the block builder for a pool containing only expired
        // transactions. This also reclaims entries when no new gossip arrives.
        let now = TimePoint::now();
        let expires_present = {
            let mempool = self.mempool.read().await;
            mempool.has_expired(&now)
        };
        let has_transactions = if expires_present {
            let mut mempool = self.mempool.write().await;
            mempool.prune_expired(&now);
            mempool.has_transactions()
        } else {
            self.mempool.read().await.has_transactions()
        };

        if has_transactions && !self.is_sealed() && self.has_retryable_transactions().await {
            self.request_transaction_build().await;
        }
    }

    /// Whether the pool holds a transaction the next build would actually run.
    /// A transaction backing off after a failed attempt is still pooled, but
    /// waking the builder for it only re-runs it against unchanged state: that
    /// is what turned one failing transaction into a block every 500 ms for ten
    /// minutes (Paul, 2026-12-16). Without a height probe every pooled
    /// transaction counts, so the builder is never starved.
    async fn has_retryable_transactions(&self) -> bool {
        let Some(height) = self.next_block_height.as_ref().and_then(|probe| probe()) else {
            return true;
        };
        self.mempool.read().await.has_retryable_transactions(height)
    }

    pub async fn wait_for_block_build(&self) {
        loop {
            self.notify_block_build.notified().await;
            // A heartbeat stored before some other producer's block arrived
            // is stale the same way: the builder would refuse it.
            if self.unconditional_build.swap(false, Ordering::SeqCst)
                && self.head_is_old_enough() != Some(false)
            {
                return;
            }
            // A wake-up stored while the pool still held transactions goes
            // stale once another producer's block takes them or every remaining
            // transaction is backing off after a failure. Keep waiting instead.
            if self.mempool.read().await.has_transactions()
                && self.has_retryable_transactions().await
            {
                return;
            }
        }
    }
}

async fn build_block_timer(timer: BlockTimer) -> JoinHandle<()> {
    return tokio::spawn(async move {
        let mut ticker = interval(SLOT);
        loop {
            ticker.tick().await;
            timer.check_block_build().await;
            // Refresh head time on quiet chains so head-relative client
            // expirations remain usable.
            timer.check_heartbeat().await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;

    #[tokio::test]
    async fn observers_do_not_request_heartbeat_or_transaction_builds() {
        let mut timer = BlockTimer::new(Arc::new(RwLock::new(Mempool::new())));
        timer.production_enabled = false;
        timer.request_block_build().await;
        assert!(timer.wait_for_block_build().now_or_never().is_none());
        timer.production_enabled = true;
        timer.request_block_build().await;
        assert!(timer.wait_for_block_build().now_or_never().is_some());
    }

    #[tokio::test]
    async fn stale_transaction_wake_is_dropped_once_the_pool_is_empty() {
        let timer = BlockTimer::new(Arc::new(RwLock::new(Mempool::new())));
        // A transaction-driven wake whose transactions another block already took.
        timer.request_transaction_build().await;
        assert!(
            timer.wait_for_block_build().now_or_never().is_none(),
            "a wake with nothing left to build must not reach the engine"
        );
    }

    #[tokio::test]
    async fn transaction_wake_reaches_the_engine_while_the_pool_has_transactions() {
        use pulsevm_core::{
            time::TimePointSec,
            transaction::{
                PackedTransaction,
                Transaction,
                TransactionCompression,
                TransactionHeader,
            },
        };
        let trx = Transaction::new(
            TransactionHeader::new(TimePointSec::maximum(), 1, 0, 0u32.into(), 0, 0u32.into()),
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
        let mempool = Arc::new(RwLock::new(Mempool::new()));
        mempool.write().await.add_transaction(packed);
        let timer = BlockTimer::new(mempool);
        timer.request_transaction_build().await;
        assert!(timer.wait_for_block_build().now_or_never().is_some());
    }

    /// A chain built the way the controller builds: an empty block only once
    /// the parent is `interval` old, counted in 500 ms slots. The slots run
    /// 300 ms ahead of the timers' ticks, as nothing lines them up on a node.
    struct FakeChain {
        origin: tokio::time::Instant,
        interval_slots: u64,
        parent_slot: std::sync::Mutex<u64>,
        // (slot, gap to the parent in slots, built as soon as woken)
        blocks: std::sync::Mutex<Vec<(u64, u64, bool)>>,
        refused: std::sync::atomic::AtomicUsize,
    }

    impl FakeChain {
        fn new(interval: Duration) -> Arc<Self> {
            Arc::new(FakeChain {
                origin: tokio::time::Instant::now(),
                interval_slots: (interval.as_millis() / SLOT.as_millis()) as u64,
                parent_slot: std::sync::Mutex::new(0),
                blocks: Default::default(),
                refused: Default::default(),
            })
        }

        fn slot(&self) -> u64 {
            ((self.origin.elapsed() + Duration::from_millis(300)).as_millis() / SLOT.as_millis())
                as u64
        }

        fn age_slots(&self) -> u64 {
            self.slot() - *self.parent_slot.lock().unwrap()
        }

        fn build_empty(&self, prompt: bool) {
            let now = self.slot();
            let mut parent = self.parent_slot.lock().unwrap();
            if now - *parent < self.interval_slots {
                self.refused.fetch_add(1, Ordering::SeqCst);
                return;
            }
            self.blocks
                .lock()
                .unwrap()
                .push((now, now - *parent, prompt));
            *parent = now;
        }

        async fn producer(self: &Arc<Self>, interval: Duration) -> BlockTimer {
            let mut timer = BlockTimer::new(Arc::new(RwLock::new(Mempool::new())));
            timer.heartbeat_interval = interval;
            let chain = self.clone();
            timer.head_age = Some(Arc::new(move || {
                Some(Duration::from_millis(chain.age_slots() * 500))
            }));
            timer.start("127.0.0.1:0".into()).await;
            timer
        }
    }

    // Paul's rehearsal at 60000 saw one idle gap of 121.5 s: the old fixed
    // heartbeat fired a little before the parent was a full interval old, was
    // refused, and the next try came a whole interval later. Every third
    // block here waits on its proposer window first, so it lands off any
    // fixed rhythm. 500 ms is in the list because that setting once got one
    // block every five seconds.
    #[tokio::test(start_paused = true)]
    async fn an_empty_block_follows_its_parent_within_one_slot_of_the_interval() {
        for interval in [
            Duration::from_millis(500),
            Duration::from_secs(5),
            Duration::from_secs(60),
        ] {
            let chain = FakeChain::new(interval);
            let timer = chain.producer(interval).await;
            for round in 0..30u64 {
                timer.wait_for_block_build().await;
                let delayed = round % 3 == 1;
                if delayed {
                    tokio::time::sleep(Duration::from_millis(1_300 + 70 * round)).await;
                }
                chain.build_empty(!delayed);
            }
            timer.block_timer.write().await.take().unwrap().abort();

            let blocks = chain.blocks.lock().unwrap();
            assert_eq!(blocks.len(), 30, "{interval:?}: every wake should build");
            assert_eq!(chain.refused.load(Ordering::SeqCst), 0, "{interval:?}");
            for &(slot, gap, prompt) in blocks.iter().skip(1) {
                if prompt {
                    assert!(
                        gap <= chain.interval_slots + 1,
                        "{interval:?}: block at slot {slot} came {gap} slots after its parent"
                    );
                }
            }
        }
    }

    // Five producers on one chain, started out of step. Each wakes only for
    // a head old enough, so the gap stays within a slot of the interval and
    // the losers are not woken for builds the controller would refuse (the
    // fixed heartbeat woke all five every interval and four were refused).
    #[tokio::test(start_paused = true)]
    async fn several_producers_keep_the_gap_without_refused_builds() {
        let interval = Duration::from_secs(5);
        let chain = FakeChain::new(interval);
        let mut producers = Vec::new();
        for _ in 0..5 {
            let timer = chain.producer(interval).await;
            let engine_chain = chain.clone();
            let engine_timer = timer.clone();
            let engine = tokio::spawn(async move {
                loop {
                    engine_timer.wait_for_block_build().await;
                    engine_chain.build_empty(true);
                }
            });
            producers.push((timer, engine));
            tokio::time::sleep(Duration::from_millis(110)).await;
        }
        tokio::time::sleep(Duration::from_secs(600)).await;
        for (timer, engine) in producers {
            engine.abort();
            timer.block_timer.write().await.take().unwrap().abort();
        }

        let blocks = chain.blocks.lock().unwrap();
        assert!(
            blocks.len() >= 600 / 6,
            "{} blocks in ten minutes",
            blocks.len()
        );
        assert!(
            blocks
                .iter()
                .all(|&(_, gap, _)| gap <= chain.interval_slots + 1),
            "{blocks:?}"
        );
        assert_eq!(chain.refused.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_heartbeat_wake_is_dropped_once_another_block_refreshed_the_head() {
        let mut timer = BlockTimer::new(Arc::new(RwLock::new(Mempool::new())));
        // None stands for a probe that cannot tell (controller busy).
        let age = Arc::new(std::sync::Mutex::new(None));
        let probe_age = age.clone();
        timer.head_age = Some(Arc::new(move || *probe_age.lock().unwrap()));
        let set_age = |value: Option<Duration>| *age.lock().unwrap() = value;

        // A young head is not even a wake, so the waiter is not stirred every
        // slot; nor is a head the probe cannot read.
        for young_or_unknown in [Some(Duration::from_millis(4_500)), None] {
            set_age(young_or_unknown);
            timer.check_heartbeat().await;
            set_age(None);
            assert!(timer.wait_for_block_build().now_or_never().is_none());
        }

        // Another producer's block lands before the engine asks.
        set_age(Some(Duration::from_secs(6)));
        timer.check_heartbeat().await;
        set_age(Some(Duration::from_secs(1)));
        assert!(timer.wait_for_block_build().now_or_never().is_none());

        // A pending wake whose head the probe cannot read is left to the builder.
        set_age(Some(Duration::from_secs(6)));
        timer.check_heartbeat().await;
        set_age(None);
        assert!(timer.wait_for_block_build().now_or_never().is_some());
    }

    #[tokio::test]
    async fn heartbeat_wake_reaches_the_engine_with_an_empty_pool() {
        let timer = BlockTimer::new(Arc::new(RwLock::new(Mempool::new())));
        timer.request_block_build().await;
        assert!(timer.wait_for_block_build().now_or_never().is_some());
        // The flag is consumed: the next stale wake is dropped again.
        timer.request_transaction_build().await;
        assert!(timer.wait_for_block_build().now_or_never().is_none());
    }
}
