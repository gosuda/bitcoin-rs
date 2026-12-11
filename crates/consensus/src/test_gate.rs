use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, ThreadId};
use std::time::Duration;

use crossbeam_channel::{Receiver, RecvTimeoutError, Sender};
use parking_lot::Mutex;

#[derive(PartialEq, Eq)]
enum Scope {
    Thread(ThreadId),
    Instance(PathBuf),
}

struct ArmedPoint {
    id: u64,
    name: &'static str,
    scope: Scope,
    reached: Sender<()>,
    release: Receiver<()>,
}

struct Registry {
    next_id: u64,
    points: Vec<ArmedPoint>,
}

static ARMED: AtomicBool = AtomicBool::new(false);
static REGISTRY: Mutex<Registry> = Mutex::new(Registry {
    next_id: 0,
    points: Vec::new(),
});

struct ThreadArms(ThreadId);

impl Drop for ThreadArms {
    fn drop(&mut self) {
        let mut registry = REGISTRY.lock();
        registry
            .points
            .retain(|entry| entry.scope != Scope::Thread(self.0));
        ARMED.store(!registry.points.is_empty(), Ordering::Relaxed);
    }
}

thread_local! {
    static THREAD_ARMS: ThreadArms = ThreadArms(thread::current().id());
}

#[derive(Debug, thiserror::Error)]
pub enum WaitError {
    #[error("stall point {name} was not reached within {timeout:?}")]
    Timeout {
        name: &'static str,
        timeout: Duration,
    },
    #[error("stall point {0} has no remaining arrival")]
    Disconnected(&'static str),
}

#[must_use = "dropping the gate releases the stall point"]
pub struct Gate {
    id: u64,
    name: &'static str,
    reached: Receiver<()>,
    release: Option<Sender<()>>,
}

impl Gate {
    /// Receives the one arrival. A timeout does not consume it.
    pub fn wait_reached(&self, timeout: Duration) -> Result<(), WaitError> {
        self.reached
            .recv_timeout(timeout)
            .map_err(|error| match error {
                RecvTimeoutError::Timeout => WaitError::Timeout {
                    name: self.name,
                    timeout,
                },
                RecvTimeoutError::Disconnected => WaitError::Disconnected(self.name),
            })
    }

    pub fn release(&mut self) {
        self.cancel();
    }

    fn cancel(&mut self) {
        let Some(release) = self.release.take() else {
            return;
        };
        let mut registry = REGISTRY.lock();
        registry.points.retain(|entry| entry.id != self.id);
        ARMED.store(!registry.points.is_empty(), Ordering::Relaxed);
        drop(registry);
        drop(release);
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Arms the next matching arrival on the calling thread. Pass the returned
/// gate to the controller thread. Arms for the same name are used in order.
pub fn arm(name: &'static str) -> Gate {
    THREAD_ARMS.with(|thread| arm_scoped(name, Scope::Thread(thread.0)))
}

/// Arms the next matching arrival for an owner path on any thread. The owner
/// and controller must use the same path spelling. Arms are used in order.
pub fn arm_in(name: &'static str, scope: &Path) -> Gate {
    arm_scoped(name, Scope::Instance(scope.to_path_buf()))
}

fn arm_scoped(name: &'static str, scope: Scope) -> Gate {
    let (reached_tx, reached_rx) = crossbeam_channel::bounded(1);
    let (release_tx, release_rx) = crossbeam_channel::bounded(0);
    let mut registry = REGISTRY.lock();
    let id = registry.next_id;
    registry.next_id += 1;
    registry.points.push(ArmedPoint {
        id,
        name,
        scope,
        reached: reached_tx,
        release: release_rx,
    });
    ARMED.store(true, Ordering::Relaxed);
    Gate {
        id,
        name,
        reached: reached_rx,
        release: Some(release_tx),
    }
}

/// Waits only for a matching arm on this thread. Release or drop ends the wait.
pub fn point(name: &str) {
    if ARMED.load(Ordering::Relaxed) {
        let thread = Scope::Thread(thread::current().id());
        point_matching(name, |scope| *scope == thread);
    }
}

/// Waits only for a matching arm for this owner path. Release or drop ends the wait.
pub fn point_in(name: &str, scope: &Path) {
    if ARMED.load(Ordering::Relaxed) {
        point_matching(
            name,
            |key| matches!(key, Scope::Instance(path) if path == scope),
        );
    }
}

fn point_matching(name: &str, matches_scope: impl Fn(&Scope) -> bool) {
    let point = {
        let mut registry = REGISTRY.lock();
        let Some(index) = registry
            .points
            .iter()
            .position(|entry| entry.name == name && matches_scope(&entry.scope))
        else {
            return;
        };
        let point = registry.points.remove(index);
        ARMED.store(!registry.points.is_empty(), Ordering::Relaxed);
        point
    };
    if point.reached.send(()).is_ok() {
        let _ = point.release.recv();
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::thread;
    use std::time::Duration;

    use super::{arm_in, point_in};

    #[test]
    #[expect(clippy::expect_used)]
    fn scoped_point_holds_only_its_instance_until_release() {
        let name = "test_gate::hold";
        let timeout = Duration::from_secs(30);
        let instance = Path::new("scope-under-test");
        let mut gate = arm_in(name, instance);
        thread::scope(move |scope| {
            let (peer_tx, peer_rx) = mpsc::channel();
            scope.spawn(move || {
                point_in(name, Path::new("unrelated-scope"));
                let _ = peer_tx.send(());
            });
            peer_rx
                .recv_timeout(timeout)
                .expect("the unrelated instance must not stall");

            let (done_tx, done_rx) = mpsc::channel();
            let worker = scope.spawn(move || {
                point_in(name, instance);
                let _ = done_tx.send(());
            });
            gate.wait_reached(timeout)
                .expect("the armed instance reaches the point");
            assert_eq!(
                done_rx.recv_timeout(Duration::from_millis(50)),
                Err(RecvTimeoutError::Timeout),
                "the armed instance must not pass before release"
            );
            gate.release();
            let resumed = done_rx.recv_timeout(timeout);
            drop(gate);
            worker.join().expect("join the released worker");
            assert_eq!(resumed, Ok(()), "explicit release must resume the worker");
        });
    }
}
