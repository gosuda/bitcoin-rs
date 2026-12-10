use std::fs;
use std::process::Command;
use std::task::{Context, Poll, Waker};

use bitcoin_rs_node::{Network, Node, NodeConfig, RuntimeInputs, TestError};

const CHILD_DIR: &str = "BITCOIN_RS_GLOBAL_POOL_TEST_DIR";
const WORKERS: usize = 5;
const OBSERVED_WORKERS: &str = "rayon-workers";

fn run<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("node lifecycle future unexpectedly parked"),
    }
}

// BUD-04
#[test]
fn node_start_preserves_global_rayon_worker_count() -> Result<(), TestError> {
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let path = std::path::PathBuf::from(path);
        let mut config = NodeConfig::default_for_network(Network::Regtest);
        config.data_dir = path.join("node");
        config.p2p.listen.clear();
        config.p2p.connect.clear();
        config.rpc.bind.set_port(0);
        config.observability.metrics_bind = None;
        let node = run(Node::start(config, RuntimeInputs::default()))?;
        let workers = rayon::current_num_threads();
        run(node.shutdown())?;
        fs::write(path.join(OBSERVED_WORKERS), workers.to_string())?;
        return Ok(());
    }

    let dir = tempfile::tempdir()?;
    let status = Command::new(std::env::current_exe()?)
        .args(["--exact", "node_start_preserves_global_rayon_worker_count"])
        .env(CHILD_DIR, dir.path())
        .env("RAYON_NUM_THREADS", WORKERS.to_string())
        .status()?;
    assert!(status.success(), "global pool child exited with {status}");
    let observed: usize = fs::read_to_string(dir.path().join(OBSERVED_WORKERS))?.parse()?;
    assert_eq!(observed, WORKERS);
    Ok(())
}
