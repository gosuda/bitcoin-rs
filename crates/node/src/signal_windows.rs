use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use bitcoin_rs_p2p::service::{JoinOutcome, join_with_deadline};
use crossbeam_channel::Sender;

use crate::run::RunError;
use signal_hook::consts::signal::{SIGBREAK, SIGINT, SIGTERM};

const DROP_JOIN_BUDGET: Duration = Duration::from_secs(5);

pub(crate) struct ShutdownHandler {
    registrations: Vec<signal_hook::SigId>,
    stop: Sender<()>,
    thread: Option<JoinHandle<()>>,
}

impl ShutdownHandler {
    pub(crate) fn install(request_shutdown: impl Fn() + Send + 'static) -> std::io::Result<Self> {
        let received = Arc::new(AtomicBool::new(false));
        let mut registrations = Vec::new();
        for signal in [SIGINT, SIGTERM, SIGBREAK] {
            match signal_hook::flag::register(signal, Arc::clone(&received)) {
                Ok(id) => registrations.push(id),
                Err(error) => {
                    for id in registrations {
                        signal_hook::low_level::unregister(id);
                    }
                    return Err(error);
                }
            }
        }
        let (stop, stopped) = crossbeam_channel::bounded(1);
        let thread = std::thread::spawn(move || {
            while matches!(
                stopped.recv_timeout(Duration::from_millis(50)),
                Err(crossbeam_channel::RecvTimeoutError::Timeout)
            ) {
                if received.swap(false, Ordering::Acquire) {
                    request_shutdown();
                }
            }
        });
        #[cfg(test)]
        testing::note_installed();
        Ok(Self {
            registrations,
            stop,
            thread: Some(thread),
        })
    }

    pub(crate) fn request_shutdown(&mut self) {
        for id in self.registrations.drain(..) {
            signal_hook::low_level::unregister(id);
        }
        let _receiver_gone = self.stop.try_send(());
    }

    pub(crate) fn close_and_join(&mut self, deadline: std::time::Instant) -> Result<(), RunError> {
        self.request_shutdown();
        self.join(deadline)
    }

    pub(crate) fn join(&mut self, deadline: std::time::Instant) -> Result<(), RunError> {
        if let Some(thread) = self.thread.take() {
            #[cfg(test)]
            testing::note_closed();
            match join_with_deadline(thread, deadline, "signal forwarding") {
                JoinOutcome::Joined(Ok(())) => {}
                JoinOutcome::Joined(Err(_)) => {
                    return Err(RunError::SignalForwardingPanicked);
                }
                JoinOutcome::TimedOut => {
                    return Err(RunError::ShutdownJoinTimeout {
                        worker: "signal forwarding",
                    });
                }
            }
        }
        Ok(())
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
    use crate::test_support::TestError;
    type TestResult<T> = core::result::Result<T, TestError>;

    #[test]
    fn crt_signal_reaches_shutdown_receiver() -> TestResult<()> {
        const CHILD: &str = "BITCOIN_RS_TEST_CRT_SIGNAL_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let shutdown = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let shutdown_clone = std::sync::Arc::clone(&shutdown);
            let mut handler = super::ShutdownHandler::install(move || {
                shutdown_clone.store(true, std::sync::atomic::Ordering::Release);
            })?;
            signal_hook::low_level::raise(signal_hook::consts::signal::SIGTERM)?;
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while !shutdown.load(std::sync::atomic::Ordering::Acquire) {
                if std::time::Instant::now() >= deadline {
                    return Err(TestError::Timeout("CRT signal child"));
                }
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            handler
                .close_and_join(std::time::Instant::now() + std::time::Duration::from_secs(10))?;
            return Ok(());
        }
        let test_name = concat!(module_path!(), "::crt_signal_reaches_shutdown_receiver")
            .split("::")
            .skip(1)
            .collect::<Vec<_>>()
            .join("::");
        let output = std::process::Command::new(std::env::current_exe()?)
            .args(["--exact", &test_name])
            .env(CHILD, "1")
            .output()?;
        assert!(
            output.status.success(),
            "CRT signal child failed: {output:?}"
        );
        Ok(())
    }

    #[test]
    fn close_joins_once_and_allows_reinstallation() -> TestResult<()> {
        for _ in 0..2 {
            let mut handler = super::ShutdownHandler::install(|| {})?;
            handler.request_shutdown();
            assert!(handler.registrations.is_empty());
            handler.join(std::time::Instant::now() + std::time::Duration::from_secs(10))?;
            handler
                .close_and_join(std::time::Instant::now() + std::time::Duration::from_secs(10))?;
            assert!(handler.thread.is_none());
            assert_eq!(handler.registrations, Vec::new());
        }
        Ok(())
    }
}
