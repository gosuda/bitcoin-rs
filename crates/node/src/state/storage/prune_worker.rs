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
        if let Err(error) = service.prune_to_target() {
            log::warn!("automatic prune to target failed: {error}");
        }
    }
}
