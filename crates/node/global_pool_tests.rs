use std::fs;
use std::num::NonZeroUsize;
use std::path::PathBuf;
use std::process::Command;
use std::task::{Context, Poll, Waker};

use bitcoin_rs_node::{Network, Node, NodeConfig, RuntimeInputs, TestError};

const CHILD_DIR: &str = "BITCOIN_RS_GLOBAL_POOL_TEST_DIR";
const CONFIGURED_WORKERS: usize = 9;
const OBSERVED_WORKERS: &str = "rayon-workers";

fn run<F: Future>(future: F) -> F::Output {
    struct Caller(std::thread::Thread);
    impl std::task::Wake for Caller {
        fn wake(self: std::sync::Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(std::sync::Arc::new(Caller(std::thread::current())));
    let mut future = std::pin::pin!(future);
    loop {
        match future.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(value) => return value,
            Poll::Pending => std::thread::park(),
        }
    }
}

fn start_regtest_node(data_dir: PathBuf) -> Result<Node, TestError> {
    let mut config = NodeConfig::default_for_network(Network::Regtest);
    config.data_dir = data_dir;
    config.p2p.listen.clear();
    config.p2p.connect.clear();
    config.rpc.bind.set_port(0);
    config.observability.metrics_bind = None;
    run(Node::start(config, RuntimeInputs::default())).map_err(TestError::from)
}

// BUD-04
#[test]
fn node_start_sizes_the_global_rayon_pool_to_the_host_up_to_8_threads() -> Result<(), TestError> {
    let dir = tempfile::tempdir()?;
    let node = start_regtest_node(dir.path().join("node"))?;
    let available = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    assert_eq!(
        rayon::current_num_threads(),
        available.min(8),
        "the global pool follows the host parallelism up to 8 threads"
    );
    run(node.shutdown())?;
    Ok(())
}

#[test]
fn node_start_preserves_global_rayon_worker_count() -> Result<(), TestError> {
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let path = PathBuf::from(path);
        rayon::ThreadPoolBuilder::new()
            .num_threads(CONFIGURED_WORKERS)
            .build_global()
            .map_err(std::io::Error::other)?;
        let node = start_regtest_node(path.join("node"))?;
        let workers = rayon::current_num_threads();
        run(node.shutdown())?;
        fs::write(path.join(OBSERVED_WORKERS), workers.to_string())?;
        return Ok(());
    }

    let dir = tempfile::tempdir()?;
    let status = Command::new(std::env::current_exe()?)
        .args(["--exact", "node_start_preserves_global_rayon_worker_count"])
        .env(CHILD_DIR, dir.path())
        .status()?;
    assert!(status.success(), "global pool child exited with {status}");
    let observed: usize = fs::read_to_string(dir.path().join(OBSERVED_WORKERS))?.parse()?;
    assert_eq!(observed, CONFIGURED_WORKERS);
    Ok(())
}
