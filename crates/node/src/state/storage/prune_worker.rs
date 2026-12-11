use bitcoin_rs_wire::context::PruneService;
use parking_lot::{Condvar, Mutex};
use std::sync::{Arc, Weak};

#[derive(Default)]
struct Pending {
    requested: bool,
    closed: bool,
}

#[derive(Default)]
struct Signal {
    pending: Mutex<Pending>,
    wake: Condvar,
}

pub(in crate::state) struct AutomaticPruneTrigger {
    signal: Arc<Signal>,
}

impl AutomaticPruneTrigger {
    pub(in crate::state) fn spawn(service: Weak<dyn PruneService>) -> std::io::Result<Self> {
        let signal = Arc::new(Signal::default());
        let worker_signal = Arc::clone(&signal);
        std::thread::Builder::new()
            .name("automatic-prune".to_owned())
            .spawn(move || run(&worker_signal, &service))?;
        Ok(Self { signal })
    }

    pub(in crate::state) fn request(&self) {
        let mut pending = self.signal.pending.lock();
        pending.requested = true;
        self.signal.wake.notify_one();
    }
}

impl Drop for AutomaticPruneTrigger {
    fn drop(&mut self) {
        let mut pending = self.signal.pending.lock();
        pending.closed = true;
        self.signal.wake.notify_one();
    }
}

fn run(signal: &Signal, service: &Weak<dyn PruneService>) {
    loop {
        {
            let mut pending = signal.pending.lock();
            while !pending.requested && !pending.closed {
                signal.wake.wait(&mut pending);
            }
            if pending.closed {
                return;
            }
            pending.requested = false;
        }
        let Some(service) = service.upgrade() else {
            return;
        };
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| service.prune_to_target())) {
            Ok(Ok(_)) => {}
            Ok(Err(error)) => {
                log::warn!("automatic prune to target failed: {error}");
            }
            Err(_) => {
                log::error!("automatic prune pass panicked; worker continues");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{TestError, TestResult};
    use bitcoin_rs_wire::context::{PruneResult, PruneService, PruneServiceError, PruneStatus};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    struct PanicOncePruneService {
        calls: AtomicUsize,
    }

    impl PruneService for PanicOncePruneService {
        fn prune_to_height(
            &self,
            _requested_height: u32,
        ) -> Result<PruneResult, PruneServiceError> {
            Ok(PruneResult { pruneheight: 0 })
        }

        fn prune_to_target(&self) -> Result<Option<PruneResult>, PruneServiceError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                panic!("simulated prune failure");
            }
            Ok(None)
        }

        fn status(&self) -> PruneStatus {
            PruneStatus {
                pruned: false,
                pruneheight: None,
                automatic_pruning: None,
                prune_target_size: None,
            }
        }
    }

    fn wait_for_calls(calls: &AtomicUsize, want: usize) -> TestResult {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if calls.load(Ordering::SeqCst) >= want {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(TestError::Timeout(
                    "prune worker stopped after a failed pass",
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn worker_survives_a_panicking_pass() -> TestResult {
        let service = Arc::new(PanicOncePruneService {
            calls: AtomicUsize::new(0),
        });
        let service_dyn: Arc<dyn PruneService> = service.clone();
        let trigger = AutomaticPruneTrigger::spawn(Arc::downgrade(&service_dyn))?;
        trigger.request();
        wait_for_calls(&service.calls, 1)?;
        trigger.request();
        wait_for_calls(&service.calls, 2)?;
        drop(trigger);
        assert_eq!(service.calls.load(Ordering::SeqCst), 2);
        Ok(())
    }
}
