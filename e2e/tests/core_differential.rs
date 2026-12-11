use bitcoin::Block;
use bitcoin::consensus::encode::{deserialize, serialize, serialize_hex};
use bitcoin_rs_e2e::differential::{compare_reply, mine_common_chain};
use bitcoin_rs_e2e::helpers::segwit_coinbase_block;
use bitcoin_rs_e2e::{Error, Kind, ProcessNode, Result, SpawnOptions, ValueExt};
use sonic_rs::{JsonValueTrait as _, Value, json};

#[test]
fn rest_block_matches_core_for_unknown_header_only_and_downloaded_hashes() -> Result<()> {
    let mut core = ProcessNode::spawn_with(
        Kind::Core,
        &SpawnOptions {
            extra_args: &["-rest=1"],
            ..SpawnOptions::default()
        },
    )?;
    let mut node = ProcessNode::spawn_with(
        Kind::BitcoinRs,
        &SpawnOptions {
            extra_args: &["--rest=true"],
            ..SpawnOptions::default()
        },
    )?;
    let blocks = mine_common_chain(&mut core, &mut node, 1)?;
    let parent: Block = deserialize(&blocks.common_block_bytes[0])
        .map_err(|error| Error::Assertion(error.to_string()))?;
    let pending = segwit_coinbase_block(&parent, 2, 23);
    let pending_hash = pending.block_hash().to_string();
    let path = format!("/rest/block/{pending_hash}.bin");
    let header_hex = json!([serialize_hex(&pending.header)]);
    let block_hex = json!([serialize_hex(&pending)]);
    let block_bytes = serialize(&pending);
    let mut states = [Value::new(), Value::new()];
    for (state, process) in states.iter_mut().zip([&mut core, &mut node]) {
        let unknown = process.http_get(&path)?.status;
        assert!(process.rpc("submitheader", &header_hex)?.is_null());
        let header = process.rpc("getblockheader", &json!([pending_hash]))?;
        assert_eq!(header.str_field("hash")?, pending_hash);
        let header_only = process.http_get(&path)?.status;
        assert!(process.rpc("submitblock", &block_hex)?.is_null());
        let downloaded = process.http_get(&path)?;
        assert_eq!(downloaded.body, block_bytes);
        *state = json!({"unknown": unknown, "header_only": header_only, "downloaded": downloaded.status});
    }
    compare_reply("REST block availability", &states[0], &states[1])?;
    assert_eq!(
        states[0],
        json!({"unknown":404,"header_only":404,"downloaded":200})
    );
    node.stop()?;
    core.stop()
}
