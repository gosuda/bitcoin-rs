use std::thread::{self, JoinHandle};
use std::time::Duration;

use bitcoin_rs_p2p::service::{JoinOutcome, join_with_deadline};
use signal_hook::{
    consts::signal::{SIGINT, SIGTERM},
    iterator::Signals,
};

use crate::run::RunError;

const DROP_JOIN_BUDGET: Duration = Duration::from_secs(5);

pub(crate) struct ShutdownHandler {
    handle: signal_hook::iterator::Handle,
    thread: Option<JoinHandle<()>>,
}

impl ShutdownHandler {
    pub(crate) fn install(request_shutdown: impl Fn() + Send + 'static) -> std::io::Result<Self> {
        let mut signals = Signals::new([SIGTERM, SIGINT])?;
        let handle = signals.handle();
        let thread = thread::spawn(move || {
            for _signal in signals.forever() {
                request_shutdown();
            }
        });
        #[cfg(test)]
        testing::note_installed();
        Ok(Self {
            handle,
            thread: Some(thread),
        })
    }

    pub(crate) fn request_shutdown(&self) {
        self.handle.close();
    }

    pub(crate) fn close_and_join(&mut self, deadline: std::time::Instant) -> Result<(), RunError> {
        self.request_shutdown();
        self.join(deadline)
    }

    pub(crate) fn join(&mut self, deadline: std::time::Instant) -> Result<(), RunError> {
        match self.thread.take() {
            Some(thread) => {
                #[cfg(test)]
                testing::note_closed();
                match join_with_deadline(thread, deadline, "signal forwarding") {
                    JoinOutcome::Joined(Ok(())) => Ok(()),
                    JoinOutcome::Joined(Err(_)) => Err(RunError::SignalForwardingPanicked),
                    JoinOutcome::TimedOut => Err(RunError::ShutdownJoinTimeout {
                        worker: "signal forwarding",
                    }),
                }
            }
            None => Ok(()),
        }
    }
}

impl Drop for ShutdownHandler {
    fn drop(&mut self) {
        if self.thread.is_some() {
            let _ = self.close_and_join(std::time::Instant::now() + DROP_JOIN_BUDGET);
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use core::cell::Cell;

    thread_local! {
        static INSTALLED: Cell<usize> = const { Cell::new(0) };
        static CLOSED: Cell<usize> = const { Cell::new(0) };
    }

    pub(crate) fn note_installed() {
        INSTALLED.with(|count| count.set(count.get() + 1));
    }

    pub(crate) fn note_closed() {
        CLOSED.with(|count| count.set(count.get() + 1));
    }

    pub(crate) fn installed_total() -> usize {
        INSTALLED.with(Cell::get)
    }

    pub(crate) fn closed_total() -> usize {
        CLOSED.with(Cell::get)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestError;
    type TestResult<T> = core::result::Result<T, TestError>;

    #[test]
    fn close_and_join_releases_the_forwarding_thread() -> TestResult<()> {
        let mut handler = ShutdownHandler::install(|| {})?;
        assert!(handler.thread.is_some(), "the forwarding thread is running");

        handler.close_and_join(std::time::Instant::now() + std::time::Duration::from_secs(10))?;

        assert!(
            handler.thread.is_none(),
            "close_and_join must join and release the forwarding thread"
        );
        Ok(())
    }

    #[test]
    fn signal_handler_supports_repeated_lifecycles() -> TestResult<()> {
        let installed_before = testing::installed_total();
        let closed_before = testing::closed_total();

        for _ in 0..2 {
            let mut handler = ShutdownHandler::install(|| {})?;
            handler
                .close_and_join(std::time::Instant::now() + std::time::Duration::from_secs(10))?;
        }

        assert_eq!(
            testing::installed_total(),
            installed_before + 2,
            "each lifecycle installs exactly one handler"
        );
        assert_eq!(
            testing::closed_total(),
            closed_before + 2,
            "each lifecycle must close and join its handler"
        );
        Ok(())
    }
}
