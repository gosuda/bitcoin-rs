//! The global rayon pool is configured once per process, so this regression
//! owns its binary. It runs the offline import before any other test can
//! configure the pool, and pins the bound through a full import.

mod offline_import_fixture;

use bitcoin_rs_node::{Network, NodeConfig};

// BUD-04
#[test]
#[expect(clippy::expect_used)]
fn offline_import_bounds_the_global_rayon_pool_before_certification() {
    use bitcoin_rs_chain::chain::regtest_fixture::mined_regtest_child_at;
    let genesis = Network::Regtest.genesis_block();
    let mut parent = genesis.block_hash();
    let mut blocks = vec![genesis];
    for height in 1..3 {
        let block = mined_regtest_child_at(parent, height).expect("mine block");
        parent = block.block_hash();
        blocks.push(block);
    }
    let (corpus, manifest) = offline_import_fixture::frame_archive(&blocks);
    let dir = tempfile::tempdir().expect("tempdir");
    let (corpus_path, manifest_path) =
        offline_import_fixture::write_archive(dir.path(), &corpus, &manifest);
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
