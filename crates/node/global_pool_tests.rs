//! The global rayon pool is configured once per process, so this test owns its binary.

use std::future::Future;
use std::num::NonZeroUsize;
use std::task::{Context, Poll, Waker};

use bitcoin_rs_node::{Network, Node, NodeConfig, RuntimeInputs};

fn run<F: Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("node start unexpectedly parked"),
    }
}

// BUD-04
#[test]
#[expect(clippy::expect_used)]
fn node_start_caps_the_global_rayon_pool_at_four_threads() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut config = NodeConfig::default_for_network(Network::Regtest);
    config.data_dir = dir.path().join("node");
    config.p2p.listen.clear();
    config.p2p.connect.clear();
    config.rpc.bind.set_port(0);
    config.observability.metrics_bind = None;
    let _node = run(Node::start(config, RuntimeInputs::default())).expect("node starts");
    let available = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    assert!(
        rayon::current_num_threads() <= 4,
        "the global pool never exceeds four threads"
    );
    if available > 4 {
        assert_eq!(
            rayon::current_num_threads(),
            4,
            "hosts with more than four cores still pin the pool at four"
        );
    }
}
// BUD-04
#[test]
#[expect(clippy::expect_used)]
fn offline_import_bounds_the_global_rayon_pool_before_certification() {
    use bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at;
    use bitcoin_rs_consensus::primitives::BlockImage;
    use sha2::Digest as _;
    let genesis = Network::Regtest.genesis_block();
    let mut parent = genesis.block_hash();
    let mut blocks = vec![genesis];
    for height in 1..3 {
        let block = mined_regtest_child_at(parent, height).expect("mine block");
        parent = block.block_hash();
        blocks.push(block);
    }
    let magic = Network::Regtest.magic();
    let mut corpus = Vec::new();
    let mut entries = Vec::new();
    let mut offset: u64 = 0;
    for (index, block) in blocks.iter().enumerate() {
        let payload = BlockImage::from_local(block.clone());
        let raw = payload.bytes();
        let mut framed = Vec::with_capacity(8 + raw.len());
        framed.extend_from_slice(&magic);
        framed.extend_from_slice(
            &u32::try_from(raw.len())
                .expect("payload fits")
                .to_le_bytes(),
        );
        framed.extend_from_slice(raw);
        entries.push(format!(
            "{{\"height\":{index},\"hash\":\"{hash}\",\"offset\":{offset},\"payload_length\":{len}}}",
            hash = block.block_hash(),
            len = raw.len()
        ));
        offset += u64::try_from(framed.len()).expect("offset fits");
        corpus.extend_from_slice(&framed);
    }
    let mut hasher = sha2::Sha256::new();
    hasher.update(&corpus);
    let manifest = format!(
        "{{\"schema\":\"core-framed-archive-manifest-v1\",\"network\":\"regtest\",\"network_magic\":\"fabfb5da\",\"start_height\":0,\"stop_height\":{stop},\"archive_sha256\":\"{digest}\",\"archive_bytes\":{bytes},\"blocks\":[{blocks}]}}",
        stop = blocks.len() - 1,
        digest = bitcoin_rs_consensus::primitives::hex::hex_encode(&hasher.finalize()),
        bytes = corpus.len(),
        blocks = entries.join(",")
    );
    let dir = tempfile::tempdir().expect("tempdir");
    let corpus_path = dir.path().join("corpus.bin");
    let manifest_path = dir.path().join("manifest.json");
    std::fs::write(&corpus_path, &corpus).expect("write corpus");
    std::fs::write(&manifest_path, manifest.as_bytes()).expect("write manifest");
    let mut config = NodeConfig::default_for_network(Network::Regtest);
    config.data_dir = dir.path().join("node");
    config.p2p.listen.clear();
    bitcoin_rs_node::run_offline_import(
        config,
        &corpus_path,
        &manifest_path,
        &dir.path().join("state.json"),
    )
    .expect("import succeeds");
    assert!(
        rayon::current_num_threads() <= 4,
        "offline import must bound the global pool before its parallel certification"
    );
}
