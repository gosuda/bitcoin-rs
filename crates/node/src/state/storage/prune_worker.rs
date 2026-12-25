use bitcoin_rs_wire::context::PruneService;
use parking_lot::{Condvar, Mutex};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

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

#[derive(Debug, thiserror::Error)]
pub(crate) enum PruneWorkerError {
    #[error("automatic prune worker panicked")]
    Panicked,
    #[error("timed out joining automatic prune worker within the shutdown deadline")]
    JoinTimeout,
}

pub(in crate::state) struct AutomaticPruneTrigger {
    signal: Arc<Signal>,
    worker: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl AutomaticPruneTrigger {
    pub(in crate::state) fn spawn(service: Weak<dyn PruneService>) -> std::io::Result<Self> {
        let signal = Arc::new(Signal::default());
        let worker_signal = Arc::clone(&signal);
        let worker = std::thread::Builder::new()
            .name("automatic-prune".to_owned())
            .spawn(move || run(&worker_signal, &service))?;
        Ok(Self {
            signal,
            worker: Mutex::new(Some(worker)),
        })
    }

    pub(in crate::state) fn request(&self) {
        let mut pending = self.signal.pending.lock();
        pending.requested = true;
        self.signal.wake.notify_one();
    }

    pub(in crate::state) fn request_close(&self) {
        let mut pending = self.signal.pending.lock();
        pending.closed = true;
        self.signal.wake.notify_one();
    }

    pub(in crate::state) fn close_and_join(
        &self,
        deadline: Instant,
    ) -> Result<(), PruneWorkerError> {
        self.request_close();
        let worker = self.worker.lock().take();
        let Some(worker) = worker else {
            return Ok(());
        };
        loop {
            if worker.is_finished() {
                return match worker.join() {
                    Ok(()) => Ok(()),
                    Err(_) => Err(PruneWorkerError::Panicked),
                };
            }
            if Instant::now() >= deadline {
                log::warn!(
                    "worker automatic prune worker did not exit within the shutdown deadline; retaining its join handle"
                );
                *self.worker.lock() = Some(worker);
                return Err(PruneWorkerError::JoinTimeout);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for AutomaticPruneTrigger {
    fn drop(&mut self) {
        self.request_close();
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

    struct BlockingPruneService {
        calls: AtomicUsize,
        entered_tx: crossbeam_channel::Sender<()>,
        release_rx: crossbeam_channel::Receiver<()>,
    }

    impl PruneService for BlockingPruneService {
        fn prune_to_height(
            &self,
            _requested_height: u32,
        ) -> Result<PruneResult, PruneServiceError> {
            Ok(PruneResult { pruneheight: 0 })
        }

        fn prune_to_target(&self) -> Result<Option<PruneResult>, PruneServiceError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let _ = self.entered_tx.send(());
            let _ = self.release_rx.recv();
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

    #[test]
    fn close_and_join_stops_the_worker() -> TestResult {
        let (entered_tx, entered_rx) = crossbeam_channel::unbounded::<()>();
        let (release_tx, release_rx) = crossbeam_channel::unbounded::<()>();
        let service = Arc::new(BlockingPruneService {
            calls: AtomicUsize::new(0),
            entered_tx,
            release_rx,
        });
        let service_dyn: Arc<dyn PruneService> = service.clone();
        let trigger = AutomaticPruneTrigger::spawn(Arc::downgrade(&service_dyn))?;
        trigger.request();
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|error| match error {
                crossbeam_channel::RecvTimeoutError::Timeout => {
                    TestError::Timeout("prune pass did not start")
                }
                crossbeam_channel::RecvTimeoutError::Disconnected => {
                    TestError::Missing("prune pass did not start")
                }
            })?;
        release_tx
            .send(())
            .map_err(|_| TestError::message("prune pass is not blocked"))?;
        trigger
            .close_and_join(Instant::now() + Duration::from_secs(5))
            .map_err(|error| TestError::message(format!("prune worker did not stop: {error}")))?;
        trigger.request();
        assert_eq!(service.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn close_and_join_waits_for_an_in_flight_pass() -> TestResult {
        let (entered_tx, entered_rx) = crossbeam_channel::unbounded::<()>();
        let (release_tx, release_rx) = crossbeam_channel::unbounded::<()>();
        let service = Arc::new(BlockingPruneService {
            calls: AtomicUsize::new(0),
            entered_tx,
            release_rx,
        });
        let service_dyn: Arc<dyn PruneService> = service.clone();
        let trigger = Arc::new(AutomaticPruneTrigger::spawn(Arc::downgrade(&service_dyn))?);
        trigger.request();
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|error| match error {
                crossbeam_channel::RecvTimeoutError::Timeout => {
                    TestError::Timeout("prune pass did not start")
                }
                crossbeam_channel::RecvTimeoutError::Disconnected => {
                    TestError::Missing("prune pass did not start")
                }
            })?;

        let (done_tx, done_rx) = crossbeam_channel::unbounded::<Result<(), PruneWorkerError>>();
        let closer = Arc::clone(&trigger);
        let deadline = Instant::now() + Duration::from_secs(5);
        std::thread::spawn(move || {
            let _ = done_tx.send(closer.close_and_join(deadline));
        });
        if !matches!(
            done_rx.recv_timeout(Duration::from_millis(200)),
            Err(crossbeam_channel::RecvTimeoutError::Timeout)
        ) {
            return Err(TestError::ExpectationFailed(
                "close_and_join returned while a prune pass was still in flight",
            ));
        }

        release_tx
            .send(())
            .map_err(|_| TestError::message("prune pass is not blocked"))?;
        let result = done_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|error| match error {
                crossbeam_channel::RecvTimeoutError::Timeout => TestError::Timeout(
                    "close_and_join did not return after the prune pass was released",
                ),
                crossbeam_channel::RecvTimeoutError::Disconnected => TestError::Missing(
                    "close_and_join did not return after the prune pass was released",
                ),
            })?;
        assert!(matches!(result, Ok(())));
        assert_eq!(service.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[test]
    fn timed_out_join_can_be_retried_after_release() -> TestResult {
        let (entered_tx, entered_rx) = crossbeam_channel::unbounded::<()>();
        let (release_tx, release_rx) = crossbeam_channel::unbounded::<()>();
        let service = Arc::new(BlockingPruneService {
            calls: AtomicUsize::new(0),
            entered_tx,
            release_rx,
        });
        let service_dyn: Arc<dyn PruneService> = service.clone();
        let trigger = AutomaticPruneTrigger::spawn(Arc::downgrade(&service_dyn))?;
        trigger.request();
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|error| match error {
                crossbeam_channel::RecvTimeoutError::Timeout => {
                    TestError::Timeout("prune pass did not start")
                }
                crossbeam_channel::RecvTimeoutError::Disconnected => {
                    TestError::Missing("prune pass did not start")
                }
            })?;
        assert!(matches!(
            trigger.close_and_join(Instant::now()),
            Err(PruneWorkerError::JoinTimeout)
        ));
        release_tx
            .send(())
            .map_err(|_| TestError::message("prune pass is not blocked"))?;
        trigger
            .close_and_join(Instant::now() + Duration::from_secs(5))
            .map_err(|error| {
                TestError::message(format!(
                    "released prune worker could not be rejoined: {error}"
                ))
            })?;
        assert_eq!(service.calls.load(Ordering::SeqCst), 1);
        Ok(())
    }
}
