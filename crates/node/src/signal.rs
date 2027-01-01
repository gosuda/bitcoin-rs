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
        let mut handler = Self {
            handle: signals.handle(),
            thread: None,
        };
        #[cfg(test)]
        if let Some(error) = testing::take_spawn_failure() {
            return Err(error);
        }
        handler.thread = Some(
            thread::Builder::new()
                .name("signal-forwarding".to_string())
                .spawn(move || {
                    for _signal in signals.forever() {
                        request_shutdown();
                    }
                })?,
        );
        #[cfg(test)]
        testing::note_installed();
        Ok(handler)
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
        static FAIL_NEXT_SPAWN: Cell<bool> = const { Cell::new(false) };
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

    pub(crate) fn fail_next_spawn() {
        FAIL_NEXT_SPAWN.with(|flag| flag.set(true));
    }

    pub(crate) fn take_spawn_failure() -> Option<std::io::Error> {
        if FAIL_NEXT_SPAWN.with(|flag| flag.replace(false)) {
            Some(std::io::Error::other(
                "injected signal forwarding spawn failure",
            ))
        } else {
            None
        }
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
        for _ in 0..2 {
            let mut handler = ShutdownHandler::install(|| {})?;
            assert!(handler.thread.is_some(), "the forwarding thread is running");

            handler
                .close_and_join(std::time::Instant::now() + std::time::Duration::from_secs(10))?;

            assert!(
                handler.thread.is_none(),
                "close_and_join must join and release the forwarding thread"
            );
        }
        Ok(())
    }

    // ARCH-05
    #[test]
    fn spawn_failure_after_registration_rolls_back_and_retry_forwards_one_signal_in_child()
    -> TestResult<()> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        const CHILD_ENV: &str = "BITCOIN_RS_SIGNAL_SPAWN_FAILURE_CHILD";
        if std::env::var_os(CHILD_ENV).is_none() {
            let module_path = module_path!();
            let test_path = module_path
                .split_once("::")
                .map_or(module_path, |(_, rest)| rest);
            let test_name = format!(
                "{test_path}::spawn_failure_after_registration_rolls_back_and_retry_forwards_one_signal_in_child"
            );
            let status = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", &test_name, "--nocapture"])
                .env(CHILD_ENV, "1")
                .status()?;
            assert!(
                status.success(),
                "isolated child signal test must succeed, got {status}"
            );
            return Ok(());
        }

        #[cfg(unix)]
        let next_socket_pair_fds = || -> std::io::Result<_> {
            use std::os::fd::AsRawFd;
            use std::os::unix::net::UnixStream;

            let (a, b) = UnixStream::pair()?;
            let mut slots = [a.as_raw_fd(), b.as_raw_fd()];
            slots.sort_unstable();
            Ok(slots)
        };
        #[cfg(unix)]
        let fds_before_install = next_socket_pair_fds()?;

        testing::fail_next_spawn();
        let failed = ShutdownHandler::install(|| {});
        assert!(
            matches!(failed, Err(error) if error.kind() == std::io::ErrorKind::Other),
            "injected spawn failure must make install return an error"
        );
        #[cfg(unix)]
        assert_eq!(
            next_socket_pair_fds()?,
            fds_before_install,
            "failed install must release both signal wakeup socket descriptors before retry"
        );

        let forwarded = Arc::new(AtomicUsize::new(0));
        let forwarded_clone = Arc::clone(&forwarded);
        let mut handler = ShutdownHandler::install(move || {
            forwarded_clone.fetch_add(1, Ordering::SeqCst);
        })?;

        signal_hook::low_level::raise(signal_hook::consts::signal::SIGTERM)?;

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while forwarded.load(Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for the forwarded SIGTERM"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        handler.close_and_join(std::time::Instant::now() + std::time::Duration::from_secs(10))?;

        assert!(
            handler.thread.is_none(),
            "close_and_join must join and release the forwarding thread"
        );
        assert_eq!(
            forwarded.load(Ordering::SeqCst),
            1,
            "the retry must forward exactly one signal"
        );
        Ok(())
    }
}
