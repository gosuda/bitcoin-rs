use bitcoin::Block;
use bitcoin::consensus::{deserialize, encode::serialize_hex};
use bitcoin::hex::FromHex as _;
use bitcoin_rs_e2e::{Error, Kind, ProcessNode, Result, ValueExt};
use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _, Value, json};

const BASE: &str = "385901ccbd69dff6bbd00065d01fb8a9e464dede7cfe0372443884f9b1dcf6b9";
const COMMITMENT: &str = "17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a";
const CORE_SNAPSHOT: &[u8] = include_bytes!("../../testdata/storage/fixtures/core-v2/core200.dat");
const CORE_BLOCKS: &str = include_str!("../../testdata/storage/fixtures/core-v2/blocks200.json");

fn core_blocks() -> Result<Vec<Block>> {
    let hex: Vec<String> = sonic_rs::from_str(CORE_BLOCKS)?;
    hex.iter()
        .map(|raw| {
            let bytes =
                Vec::<u8>::from_hex(raw).map_err(|error| Error::Assertion(error.to_string()))?;
            deserialize(&bytes).map_err(|error| Error::Assertion(error.to_string()))
        })
        .collect()
}

fn admit_headers(node: &mut ProcessNode, blocks: &[Block]) -> Result<()> {
    for block in blocks {
        assert!(
            node.rpc("submitheader", &json!([serialize_hex(&block.header)]))?
                .is_null()
        );
    }
    Ok(())
}

#[test]
fn bitcoin_rs_export_is_accepted_by_a_fresh_core_node() -> Result<()> {
    let artifacts = tempfile::tempdir()?;
    let export = artifacts.path().join("export.dat");
    let blocks = core_blocks()?;
    let mut node = ProcessNode::spawn(Kind::BitcoinRs)?;
    for block in &blocks {
        assert!(
            node.rpc("submitblock", &json!([serialize_hex(block)]))?
                .is_null()
        );
    }
    let refused = |node: &mut ProcessNode, params: Value, code: i64| -> Result<()> {
        let reply =
            node.rpc_raw(&json!({"jsonrpc":"2.0","id":1,"method":"dumptxoutset","params":params}))?;
        assert_eq!(reply["error"]["code"], json!(code), "{reply}");
        Ok(())
    };
    refused(&mut node, json!([export]), -8)?;
    refused(&mut node, json!([export, "rollback"]), -8)?;
    assert!(!export.exists());

    let dumped = node.rpc("dumptxoutset", &json!([export, "latest"]))?;
    assert_eq!(dumped["coins_written"], 200);
    assert_eq!(dumped["base_hash"], BASE);
    assert_eq!(dumped["base_height"], 200);
    assert_eq!(dumped["txoutset_hash"], COMMITMENT);
    assert_eq!(dumped["nchaintx"], 201);
    assert_eq!(
        dumped.str_field("path")?,
        export.canonicalize()?.to_string_lossy()
    );
    assert_eq!(
        std::fs::read(&export)?,
        CORE_SNAPSHOT,
        "the exporter must reproduce the unmodified Core artifact"
    );
    refused(&mut node, json!([export, "latest"]), -8)?;
    assert_eq!(std::fs::read(&export)?, CORE_SNAPSHOT);

    let mut core = ProcessNode::spawn(Kind::Core)?;
    admit_headers(&mut core, &blocks)?;
    let loaded = core.rpc("loadtxoutset", &json!([export]))?;
    assert_eq!(loaded["coins_loaded"], 200);
    assert_eq!(loaded["tip_hash"], BASE);
    assert_eq!(loaded["base_height"], 200);
    assert_eq!(
        core.rpc("gettxoutsetinfo", &json!(["hash_serialized_3"]))?["hash_serialized_3"],
        COMMITMENT
    );
    node.stop()?;
    core.stop()
}

#[test]
fn bitcoin_rs_does_not_offer_snapshot_activation() -> Result<()> {
    let mut node = ProcessNode::spawn(Kind::BitcoinRs)?;
    let reply = node.rpc_raw(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "loadtxoutset",
        "params": ["unused.dat"]
    }))?;
    assert_eq!(reply["error"]["code"], json!(-32601));
    assert_eq!(node.rpc("getblockcount", &json!([]))?, json!(0));
    let chainstates = node.rpc("getchainstates", &json!([]))?;
    let states = chainstates["chainstates"]
        .as_array()
        .ok_or_else(|| Error::Assertion("getchainstates must return an array".into()))?;
    assert_eq!(states.len(), 1);
    assert_eq!(states[0]["blocks"], json!(0));
    assert_eq!(states[0]["validated"], json!(true));
    assert_eq!(
        states[0]["bestblockhash"],
        node.rpc("getbestblockhash", &json!([]))?
    );
    node.stop()
}
