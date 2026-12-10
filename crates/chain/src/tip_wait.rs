//! Parking and settled response capture for the authoritative applied tip.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::chain::{ActiveTipWait, TipSnapshot, TipWaitCondition};
use bitcoin_rs_consensus::latch::LatchReader;
use parking_lot::{Condvar, Mutex};

use crate::Chainstate;

#[derive(Default)]
pub(crate) struct TipNotification {
    pub(crate) gate: Mutex<()>,
    pub(crate) changed: Condvar,
}

impl ActiveTipWait for Chainstate {
    fn wait_for_tip(
        &self,
        mut condition: TipWaitCondition,
        deadline: Option<Instant>,
        cancellation: &LatchReader,
    ) -> Option<Arc<TipSnapshot>> {
        let stopped = || {
            self.shutdown.reader().is_triggered()
                || cancellation.is_triggered()
                || deadline.is_some_and(|end| Instant::now() >= end)
        };
        let stable = self.chain_transition.stable_read();
        let settled_transition = || loop {
            if stopped() {
                return None;
            }
            let remaining = deadline.map_or(Duration::from_millis(50), |end| {
                end.saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(50))
            });
            if let Some(guard) = stable.try_lock_for(remaining) {
                return Some(guard);
            }
        };
        let starting_transition = if matches!(condition, TipWaitCondition::Changed(None)) {
            let Some(guard) = settled_transition() else {
                return self.applied_tip.load_full();
            };
            Some(guard)
        } else {
            None
        };
        let mut gate = self.tip_notification.gate.lock();
        if matches!(condition, TipWaitCondition::Changed(None)) {
            condition = TipWaitCondition::Changed(Some(self.applied_tip.load_full()?.hash));
        }
        drop(starting_transition);
        loop {
            let tip = self.applied_tip.load_full()?;
            if stopped() {
                return Some(tip);
            }
            if condition.matches(&tip) {
                drop(gate);
                let Some(transition) = settled_transition() else {
                    return self.applied_tip.load_full();
                };
                gate = self.tip_notification.gate.lock();
                let settled = self.applied_tip.load_full()?;
                if condition.matches(&settled) || stopped() {
                    return Some(settled);
                }
                drop(transition);
            }
            if let Some(end) = deadline {
                self.tip_notification.changed.wait_until(&mut gate, end);
            } else {
                self.tip_notification.changed.wait(&mut gate);
            }
        }
    }

    fn wake_waiters(&self) {
        let _gate = self.tip_notification.gate.lock();
        self.tip_notification.changed.notify_all();
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::chain::regtest_fixture::mined_regtest_child_at;
    use bitcoin_rs_consensus::latch::LatchWriter;
    use bitcoin_rs_consensus::primitives::{BlockImage, Hash256, Network};
    use bitcoin_rs_storage::utxo::UtxoSet;
    use std::sync::mpsc;

    fn owner() -> Chainstate {
        let owner = crate::test_fixtures::handles(Network::Regtest, Arc::new(UtxoSet::new()));
        let genesis_payload = BlockImage::from_local(Network::Regtest.genesis_block());
        owner.apply_block(&genesis_payload).expect("genesis");
        owner
    }

    fn spawn_wait(
        owner: &Chainstate,
        condition: TipWaitCondition,
        stop: LatchReader,
    ) -> (
        mpsc::Receiver<Option<Arc<TipSnapshot>>>,
        std::thread::JoinHandle<()>,
    ) {
        let owner = owner.clone();
        let (tx, rx) = mpsc::channel();
        let task = std::thread::spawn(move || {
            tx.send(owner.wait_for_tip(
                condition,
                Some(Instant::now() + Duration::from_secs(10)),
                &stop,
            ))
            .expect("result receiver");
        });
        (rx, task)
    }

    #[test]
    fn registration_races_never_lose_durable_publication() {
        for _ in 0..20 {
            let owner = owner();
            let genesis = owner.applied_tip.load_full().expect("genesis");
            let (rx, task) = spawn_wait(
                &owner,
                TipWaitCondition::Changed(Some(genesis.hash)),
                LatchReader::fixture_never(),
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            while owner.tip_notification.changed.notify_all() == 0 {
                assert!(
                    Instant::now() < deadline,
                    "waiter must park before publication"
                );
                std::thread::yield_now();
            }
            let child = mined_regtest_child_at(Network::Regtest.genesis_block().block_hash(), 1)
                .expect("child");
            let child_payload = BlockImage::from_local(child.clone());
            owner.apply_block(&child_payload).expect("durable connect");
            let observed = rx
                .recv_timeout(Duration::from_secs(5))
                .expect("publication wake")
                .expect("tip");
            assert_eq!(observed.hash, Hash256::from(child.block_hash()));
            task.join().expect("waiter");
        }
    }

    #[test]
    fn all_owner_shutdown_paths_and_external_cancellation_wake_observers() {
        for mode in 0..4 {
            let owner = owner();
            let stop = LatchWriter::new();
            let genesis = owner.applied_tip.load_full().expect("genesis");
            let (rx, task) = spawn_wait(&owner, TipWaitCondition::Height(1), stop.reader());
            let deadline = Instant::now() + Duration::from_secs(2);
            while owner.tip_notification.changed.notify_all() == 0 {
                assert!(Instant::now() < deadline, "waiter must park before wake");
                std::thread::yield_now();
            }
            match mode {
                0 => owner.request_shutdown(),
                1 => owner.fail_closed_for_recovery(),
                2 => {
                    drop(owner.close());
                }
                _ => {
                    stop.trigger();
                    owner.wake_waiters();
                }
            }
            assert_eq!(
                rx.recv_timeout(Duration::from_secs(5))
                    .expect("shutdown wake")
                    .expect("tip")
                    .hash,
                genesis.hash
            );
            task.join().expect("waiter");
        }
    }

    #[test]
    fn external_cancellation_does_not_wait_for_a_busy_transition() {
        let owner = owner();
        let transition = owner.chain_transition.lock();
        let stop = LatchWriter::new();
        let (rx, task) = spawn_wait(&owner, TipWaitCondition::Height(0), stop.reader());
        assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
        stop.trigger();
        owner.wake_waiters();
        assert!(
            rx.recv_timeout(Duration::from_secs(5))
                .expect("cancel during transition")
                .is_some()
        );
        drop(transition);
        task.join().expect("waiter");
    }

    #[test]
    fn grouped_publication_returns_settled_tip_and_transient_round_trip_keeps_waiting() {
        let owner = owner();
        let genesis = owner.applied_tip.load_full().expect("genesis");
        let first = mined_regtest_child_at(Network::Regtest.genesis_block().block_hash(), 1)
            .expect("first");
        let second = mined_regtest_child_at(first.block_hash(), 2).expect("second");
        let (rx, task) = spawn_wait(
            &owner,
            TipWaitCondition::Height(1),
            LatchReader::fixture_never(),
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while owner.tip_notification.changed.notify_all() == 0 {
            assert!(
                Instant::now() < deadline,
                "waiter must park before publication"
            );
            std::thread::yield_now();
        }
        {
            let transition = owner.begin_transition().expect("transition");
            let first_payload = BlockImage::from_local(first.clone());
            transition.connect(&first_payload).expect("first commit");
            assert!(rx.recv_timeout(Duration::from_millis(20)).is_err());
            let second_payload = BlockImage::from_local(second.clone());
            transition.connect(&second_payload).expect("second commit");
        }
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5))
                .expect("settled wake")
                .expect("tip")
                .height,
            2
        );
        task.join().expect("waiter");

        let (rx, task) = spawn_wait(
            &owner,
            TipWaitCondition::Hash(genesis.hash),
            LatchReader::fixture_never(),
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while owner.tip_notification.changed.notify_all() == 0 {
            assert!(
                Instant::now() < deadline,
                "waiter must park before rollback"
            );
            std::thread::yield_now();
        }
        {
            let transition = owner.begin_transition().expect("transition");
            transition.disconnect(&second).expect("disconnect second");
            transition.disconnect(&first).expect("disconnect first");
            let first_payload = BlockImage::from_local(first);
            transition.connect(&first_payload).expect("reconnect first");
        }
        assert!(
            rx.recv_timeout(Duration::from_millis(30)).is_err(),
            "transient ancestor must not satisfy current-tip wait"
        );
        owner.request_shutdown();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5))
                .expect("shutdown")
                .expect("tip")
                .height,
            1
        );
        task.join().expect("waiter");
    }

    #[test]
    fn headers_spurious_wakes_and_other_chainstates_do_not_change_active_tip() {
        let owner = owner();
        let historical = self::owner();
        let genesis = owner.applied_tip.load_full().expect("genesis");
        let (rx, task) = spawn_wait(
            &owner,
            TipWaitCondition::Changed(Some(genesis.hash)),
            LatchReader::fixture_never(),
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while owner.tip_notification.changed.notify_all() == 0 {
            assert!(Instant::now() < deadline, "waiter must park before headers");
            std::thread::yield_now();
        }
        let child = mined_regtest_child_at(Network::Regtest.genesis_block().block_hash(), 1)
            .expect("child");
        owner
            .admit_headers(&[child.header])
            .expect("header admission");
        let historical_payload = BlockImage::from_local(child);
        historical
            .apply_block(&historical_payload)
            .expect("separate chainstate");
        historical.request_shutdown();
        owner.wake_waiters();
        assert!(rx.recv_timeout(Duration::from_millis(30)).is_err());
        owner.request_shutdown();
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5))
                .expect("shutdown")
                .expect("tip")
                .hash,
            genesis.hash
        );
        task.join().expect("waiter");
    }

    #[test]
    fn rejection_and_spurious_wakes_do_not_extend_absolute_deadline() {
        let owner = owner();
        let genesis = owner.applied_tip.load_full().expect("genesis");
        let mut invalid = mined_regtest_child_at(Network::Regtest.genesis_block().block_hash(), 1)
            .expect("child");
        invalid.txs.clear();
        let invalid_payload = BlockImage::from_local(invalid.clone());
        assert!(owner.apply_block(&invalid_payload).is_err());
        let notifier = owner.clone();
        let noise = std::thread::spawn(move || {
            for _ in 0..100 {
                notifier.wake_waiters();
                std::thread::sleep(Duration::from_millis(1));
            }
        });
        let start = Instant::now();
        let answer = owner
            .wait_for_tip(
                TipWaitCondition::Height(1),
                Some(start + Duration::from_millis(30)),
                &LatchReader::fixture_never(),
            )
            .expect("tip");
        assert_eq!(answer.hash, genesis.hash);
        assert!(start.elapsed() < Duration::from_millis(500));
        noise.join().expect("notifier");
    }
    #[test]
    fn timeout_and_cancellation_return_a_durable_reorg_prefix_without_waiting_for_completion() {
        let owner = owner();
        let first = mined_regtest_child_at(Network::Regtest.genesis_block().block_hash(), 1)
            .expect("first");
        let first_payload = BlockImage::from_local(first.clone());
        owner.apply_block(&first_payload).expect("first commit");
        let transition = owner.begin_transition().expect("transition");
        transition
            .disconnect(&first)
            .expect("durable rollback prefix");
        let committed = owner
            .durable_head
            .load()
            .expect("durable head")
            .expect("head");
        assert_eq!(committed.height, 0);
        assert_eq!(
            committed.tip,
            owner
                .applied_tip
                .load_full()
                .expect("published prefix")
                .hash
        );
        let start = Instant::now();
        let tip = owner
            .wait_for_tip(
                TipWaitCondition::Height(2),
                Some(start + Duration::from_millis(20)),
                &LatchReader::fixture_never(),
            )
            .expect("published prefix");
        assert_eq!(tip.height, 0);
        assert!(start.elapsed() < Duration::from_secs(1));
        let stopped_writer = LatchWriter::new();
        stopped_writer.trigger();
        let stopped = stopped_writer.reader();
        assert_eq!(
            owner
                .wait_for_tip(TipWaitCondition::Height(2), None, &stopped)
                .expect("cancelled prefix")
                .height,
            0
        );
        drop(transition);
    }
    #[test]
    fn shutdown_and_recovery_wake_parked_waiters_at_the_committed_reorg_prefix() {
        for recovery in [false, true] {
            let owner = owner();
            let first = mined_regtest_child_at(Network::Regtest.genesis_block().block_hash(), 1)
                .expect("first");
            let first_payload = BlockImage::from_local(first.clone());
            owner.apply_block(&first_payload).expect("first commit");
            let observer = owner.clone();
            let (tx, rx) = mpsc::channel();
            let waiter = std::thread::spawn(move || {
                tx.send(observer.wait_for_tip(
                    TipWaitCondition::Height(2),
                    None,
                    &LatchReader::fixture_never(),
                ))
                .expect("receiver");
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            while owner.tip_notification.changed.notify_all() == 0 {
                assert!(
                    Instant::now() < deadline,
                    "waiter must park before rollback"
                );
                std::thread::yield_now();
            }
            let transition = owner.begin_transition().expect("transition");
            transition.disconnect(&first).expect("durable rollback");
            let committed = owner
                .durable_head
                .load()
                .expect("durable head")
                .expect("head");
            assert_eq!(committed.height, 0);
            assert_eq!(
                committed.tip,
                owner.applied_tip.load_full().expect("prefix").hash
            );
            if recovery {
                owner.fail_closed_for_recovery();
            } else {
                owner.request_shutdown();
            }
            let answer = rx
                .recv_timeout(Duration::from_secs(5))
                .expect("shutdown must not wait for held transition")
                .expect("tip");
            assert_eq!(answer.hash, committed.tip);
            assert_eq!(answer.height, committed.height);
            drop(transition);
            waiter.join().expect("waiter");
        }
    }

    // ARCH-07
    #[test]
    fn matched_tip_wait_takes_a_stable_read_but_a_cancelled_wait_does_not() {
        let owner = owner();
        let expected = owner.applied_tip.load_full().expect("genesis");
        let stable = owner.chain_transition.stable_read();
        let stop = LatchWriter::new();
        stop.trigger();
        {
            let _transition = owner.chain_transition.lock();
            let cancelled = owner
                .wait_for_tip(TipWaitCondition::Height(0), None, &stop.reader())
                .expect("durable tip");
            assert_eq!(cancelled.hash, expected.hash);
        }
        assert_eq!(stable.lock_acquisitions(), 0);

        let settled = owner
            .wait_for_tip(
                TipWaitCondition::Height(0),
                None,
                &LatchReader::fixture_never(),
            )
            .expect("settled tip");
        assert_eq!(settled.hash, expected.hash);
        assert_eq!(stable.lock_acquisitions(), 1);
    }

    #[test]
    fn omitted_current_tip_captures_after_an_in_flight_transition() {
        let owner = owner();
        let first = mined_regtest_child_at(Network::Regtest.genesis_block().block_hash(), 1)
            .expect("first");
        let second = mined_regtest_child_at(first.block_hash(), 2).expect("second");
        let third = mined_regtest_child_at(second.block_hash(), 3).expect("third");
        let transition = owner.begin_transition().expect("transition");
        let first_payload = BlockImage::from_local(first);
        transition.connect(&first_payload).expect("first");
        let (rx, task) = spawn_wait(
            &owner,
            TipWaitCondition::Changed(None),
            LatchReader::fixture_never(),
        );
        assert!(rx.recv_timeout(Duration::from_millis(20)).is_err());
        let second_payload = BlockImage::from_local(second);
        transition.connect(&second_payload).expect("second");
        drop(transition);
        let deadline = Instant::now() + Duration::from_secs(1);
        while owner.tip_notification.changed.notify_all() == 0 {
            assert!(Instant::now() < deadline, "waiter must capture then park");
            std::thread::yield_now();
        }
        assert!(rx.recv_timeout(Duration::from_millis(20)).is_err());
        let third_payload = BlockImage::from_local(third);
        owner.apply_block(&third_payload).expect("third");
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5))
                .expect("next publication")
                .expect("tip")
                .height,
            3
        );
        task.join().expect("waiter");
    }

    #[test]
    fn cancellation_wakes_a_settled_waiter_within_one_poll_interval() {
        let owner = owner();
        let transition = owner.chain_transition.lock();
        let stop = LatchWriter::new();
        let (rx, task) = spawn_wait(&owner, TipWaitCondition::Height(0), stop.reader());
        let deadline = Instant::now() + Duration::from_secs(2);
        while owner.chain_transition.try_lock_attempts() == 0 {
            assert!(
                Instant::now() < deadline,
                "waiter must enter settled waiting before cancellation"
            );
            std::thread::yield_now();
        }
        let parked_attempts = owner.chain_transition.try_lock_attempts();
        stop.trigger();
        let answer = rx
            .recv_timeout(Duration::from_millis(25))
            .expect("cancellation must wake a settled waiter within one poll interval");
        assert_eq!(
            answer.map(|tip| tip.hash),
            owner.applied_tip.load_full().map(|tip| tip.hash)
        );
        assert_eq!(
            owner.chain_transition.try_lock_attempts(),
            parked_attempts,
            "a cancelled settled waiter must return without another transition attempt"
        );
        drop(transition);
        task.join().expect("waiter");
    }

    #[test]
    fn transition_end_wakes_a_settled_waiter() {
        let owner = owner();
        let transition = owner.chain_transition.lock();
        let (rx, task) = spawn_wait(
            &owner,
            TipWaitCondition::Height(0),
            LatchReader::fixture_never(),
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while owner.tip_notification.changed.notify_all() == 0 {
            assert!(
                Instant::now() < deadline,
                "waiter must park before guard drop"
            );
            std::thread::yield_now();
        }
        drop(transition);
        let answer = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("guard drop must wake a settled waiter");
        assert_eq!(
            answer.map(|tip| tip.hash),
            owner.applied_tip.load_full().map(|tip| tip.hash)
        );
        task.join().expect("waiter");
    }
}
