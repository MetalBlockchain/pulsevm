use std::{
    collections::{
        HashMap,
        HashSet,
        VecDeque,
    },
    sync::{
        Arc,
        Mutex,
        MutexGuard,
    },
};

use pulsevm_constants::RATE_LIMITING_PRECISION;

/// Node-local resource usage retained after a transaction is rolled back.
///
/// Failed input transactions cannot write their resource usage to consensus
/// state because they do not appear in the produced block. This ledger keeps
/// the charge local to the node that did the speculative work and applies the
/// same decay used by the chain resource accumulators.
const MAX_BILLED_FAILURE_TXIDS: usize = 100_000;

#[derive(Default)]
pub(super) struct SubjectiveBilling {
    accounts: HashMap<u64, AccountBill>,
    billed_failures: HashSet<[u8; 32]>,
    billed_failure_order: VecDeque<[u8; 32]>,
}

/// The ledger behind a lock, shared by the controller (which records failures
/// and applies the bill while executing) and mempool admission (which must apply
/// the same bill). If admission ignored it, a payer whose failed transactions
/// left a bill larger than its available CPU would have every later transaction
/// admitted and then dropped at block build with "CPU limit of 0 exhausted".
#[derive(Clone, Default)]
pub(super) struct SharedSubjectiveBilling(Arc<Mutex<SubjectiveBilling>>);

impl SharedSubjectiveBilling {
    /// The ledger holds only decaying counters, so a panic elsewhere cannot
    /// leave it in a state worth refusing to read; recover it.
    fn lock(&self) -> MutexGuard<'_, SubjectiveBilling> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn get_bill(
        &self,
        account: u64,
        ordinal: u32,
        cpu_window: u32,
        net_window: u32,
    ) -> SubjectiveBill {
        self.lock()
            .get_bill(account, ordinal, cpu_window, net_window)
    }

    #[cfg(test)]
    pub fn bill_failure(
        &self,
        account: u64,
        cpu_usage: u64,
        net_usage: u64,
        ordinal: u32,
        cpu_window: u32,
        net_window: u32,
    ) {
        self.lock().bill_failure(
            account, cpu_usage, net_usage, ordinal, cpu_window, net_window,
        );
    }

    /// Bill a transaction's first failed attempt only. A transaction kept
    /// pooled and retried in later blocks must not charge its payer again for
    /// each block it waits.
    pub fn bill_failure_once(
        &self,
        tx_id: [u8; 32],
        account: u64,
        cpu_usage: u64,
        net_usage: u64,
        ordinal: u32,
        cpu_window: u32,
        net_window: u32,
    ) {
        self.lock().bill_failure_once(
            tx_id, account, cpu_usage, net_usage, ordinal, cpu_window, net_window,
        );
    }

    pub fn clear(&self) {
        self.lock().clear();
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SubjectiveBill {
    pub cpu: u64,
    pub net: u64,
}

#[derive(Clone, Copy, Default)]
struct AccountBill {
    cpu: DecayingUsage,
    net: DecayingUsage,
}

#[derive(Clone, Copy, Default)]
struct DecayingUsage {
    value_ex: u64,
    last_ordinal: u32,
}

impl SubjectiveBilling {
    pub fn get_bill(
        &mut self,
        account: u64,
        ordinal: u32,
        cpu_window: u32,
        net_window: u32,
    ) -> SubjectiveBill {
        let Some(bill) = self.accounts.get_mut(&account) else {
            return SubjectiveBill::default();
        };

        let result = SubjectiveBill {
            cpu: bill.cpu.used_at(ordinal, cpu_window),
            net: bill.net.used_at(ordinal, net_window),
        };
        if result == SubjectiveBill::default() {
            self.accounts.remove(&account);
        }
        result
    }

    pub fn bill_failure(
        &mut self,
        account: u64,
        cpu_usage: u64,
        net_usage: u64,
        ordinal: u32,
        cpu_window: u32,
        net_window: u32,
    ) {
        let bill = self.accounts.entry(account).or_default();
        bill.cpu.add(cpu_usage, ordinal, cpu_window);
        bill.net.add(net_usage, ordinal, net_window);
    }

    pub fn bill_failure_once(
        &mut self,
        tx_id: [u8; 32],
        account: u64,
        cpu_usage: u64,
        net_usage: u64,
        ordinal: u32,
        cpu_window: u32,
        net_window: u32,
    ) {
        if !self.billed_failures.insert(tx_id) {
            return;
        }
        self.billed_failure_order.push_back(tx_id);
        if self.billed_failure_order.len() > MAX_BILLED_FAILURE_TXIDS
            && let Some(oldest) = self.billed_failure_order.pop_front()
        {
            self.billed_failures.remove(&oldest);
        }
        self.bill_failure(
            account, cpu_usage, net_usage, ordinal, cpu_window, net_window,
        );
    }

    pub fn clear(&mut self) {
        self.accounts.clear();
        self.billed_failures.clear();
        self.billed_failure_order.clear();
    }
}

impl DecayingUsage {
    fn decay_to(&mut self, ordinal: u32, window: u32) {
        let window = window.max(1);
        if self.value_ex == 0 {
            self.last_ordinal = ordinal;
            return;
        }
        if self.last_ordinal == ordinal {
            return;
        }

        // Block-timestamp slots are u32 and eventually wrap. A small wrapping
        // delta is forward progress across that boundary; a delta over half the
        // range is an older speculative timestamp and must not erase the bill.
        let delta = ordinal.wrapping_sub(self.last_ordinal);
        if delta > i32::MAX as u32 {
            return;
        }
        if delta >= window {
            self.value_ex = 0;
        } else {
            self.value_ex =
                ((self.value_ex as u128 * (window - delta) as u128) / window as u128) as u64;
        }
        self.last_ordinal = ordinal;
    }

    fn used_at(&mut self, ordinal: u32, window: u32) -> u64 {
        let window = window.max(1);
        self.decay_to(ordinal, window);
        divide_ceil(
            self.value_ex as u128 * window as u128,
            RATE_LIMITING_PRECISION as u128,
        )
        .min(u64::MAX as u128) as u64
    }

    fn add(&mut self, units: u64, ordinal: u32, window: u32) {
        let window = window.max(1);
        self.decay_to(ordinal, window);
        let contribution = divide_ceil(
            units as u128 * RATE_LIMITING_PRECISION as u128,
            window as u128,
        );
        self.value_ex = (self.value_ex as u128 + contribution).min(u64::MAX as u128) as u64;
    }
}

fn divide_ceil(num: u128, den: u128) -> u128 {
    num / den + u128::from(!num.is_multiple_of(den))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_bills_are_isolated_and_decay() {
        let mut billing = SubjectiveBilling::default();
        billing.bill_failure(7, 1_000, 400, 10, 100, 50);

        assert_eq!(
            billing.get_bill(7, 10, 100, 50),
            SubjectiveBill {
                cpu: 1_000,
                net: 400,
            }
        );
        assert_eq!(
            billing.get_bill(7, 35, 100, 50),
            SubjectiveBill { cpu: 750, net: 200 }
        );
        assert_eq!(billing.get_bill(8, 35, 100, 50), SubjectiveBill::default());
        assert_eq!(billing.get_bill(7, 135, 100, 50), SubjectiveBill::default());
    }

    #[test]
    fn repeated_failures_accumulate_for_the_same_authorizer() {
        let mut billing = SubjectiveBilling::default();
        billing.bill_failure(7, 100, 40, 10, 100, 100);
        billing.bill_failure(7, 200, 60, 10, 100, 100);

        assert_eq!(
            billing.get_bill(7, 10, 100, 100),
            SubjectiveBill { cpu: 300, net: 100 }
        );
    }

    #[test]
    fn a_pooled_transaction_is_billed_once_not_every_block() {
        let mut billing = SubjectiveBilling::default();
        let tx = [9u8; 32];
        billing.bill_failure_once(tx, 7, 100, 40, 10, 100, 100);
        billing.bill_failure_once(tx, 7, 100, 40, 11, 100, 100);
        billing.bill_failure_once(tx, 7, 100, 40, 12, 100, 100);

        assert_eq!(
            billing.get_bill(7, 12, 100, 100),
            billing.get_bill(7, 10, 100, 100)
        );

        // A different transaction still accumulates for the same payer, and
        // clear() resets the once-only tracking as well.
        billing.bill_failure_once([10u8; 32], 7, 100, 40, 12, 100, 100);
        assert!(billing.get_bill(7, 12, 100, 100).cpu > SubjectiveBill { cpu: 100, net: 40 }.cpu);
        billing.clear();
        billing.bill_failure_once(tx, 7, 100, 40, 12, 100, 100);
        assert_eq!(
            billing.get_bill(7, 12, 100, 100),
            SubjectiveBill { cpu: 100, net: 40 }
        );
    }
}
