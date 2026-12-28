use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use bitcoin::hashes::{Hash as _, sha256};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxOut, Witness};
use bitcoin_rs_e2e::helpers::{
    coinbase_at, funding_output, mine_bare_blocks, op_true_script, p2sh_true_script, raw_spend_to,
    submit_genesis, tx_hex,
};
use bitcoin_rs_e2e::node::{bitcoin_rs_binary, bitcoin_rs_storage_convert_binary};
use bitcoin_rs_e2e::{Error, Kind, ProcessNode, Result, SpawnOptions, ValueExt};
use bitcoin_rs_storage::checkpoint::CURRENT_SCHEMA_VERSION;
use bitcoin_rs_storage::{encode_block_record, read_block_record};
use sonic_rs::{JsonContainerTrait as _, JsonValueMutTrait as _, JsonValueTrait as _, Value, json};
use tempfile::TempDir;

const ANCHOR: u64 = 200;
const BARE_BLOCKS: u32 = 150;
const INDEXED: &[&str] = &[
    "--txindex=true",
    "--scriptindex=full",
    "--validation-mode=full",
];
const INDEXED_ASSUME_VALID: &[&str] = &["--txindex=true", "--scriptindex=full"];

pub(super) fn p2wsh_true_script() -> ScriptBuf {
    ScriptBuf::new_p2wsh(&op_true_script().wscript_hash())
}

pub(super) fn sink_script() -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([2; 20]))
}

pub(super) fn spend(inputs: &[(OutPoint, TxOut)], outputs: &[(ScriptBuf, u64)]) -> Transaction {
    let first = &inputs[0];
    let mut tx = raw_spend_to(first.0, &first.1, 0, Sequence::MAX, &sink_script());
    tx.input.clear();
    for (outpoint, prevout) in inputs {
        let mut input =
            raw_spend_to(*outpoint, prevout, 0, Sequence::MAX, &sink_script()).input[0].clone();
        if prevout.script_pubkey == p2sh_true_script() {
            input.script_sig = ScriptBuf::from_bytes(vec![0x01, 0x51]);
        } else if prevout.script_pubkey == p2wsh_true_script() {
            input.witness = Witness::from_slice(&[op_true_script().as_bytes()]);
        }
        tx.input.push(input);
    }
    tx.output = outputs
        .iter()
        .map(|(script, value)| TxOut {
            value: Amount::from_sat(*value),
            script_pubkey: script.clone(),
        })
        .collect();
    tx
}

pub(super) fn outpoint(tx: &Transaction, vout: u32) -> (OutPoint, TxOut) {
    (
        OutPoint::new(tx.compute_txid(), vout),
        tx.output[usize::try_from(vout).unwrap_or(0)].clone(),
    )
}

fn mine_with(node: &mut ProcessNode, txs: &[Transaction]) -> Result<String> {
    let hexes: Vec<String> = txs.iter().map(tx_hex).collect();
    let descriptor = format!("raw({:x})", p2sh_true_script());
    let mined = node.rpc("generateblock", &json!([descriptor, hexes]))?;
    Ok(mined.str_field("hash")?.to_owned())
}

pub(super) fn mine_spending_blocks(
    node: &mut ProcessNode,
    first_coinbase: u64,
    blocks: u64,
) -> Result<Vec<String>> {
    let mut txids = Vec::new();
    let mut carried: Option<(OutPoint, TxOut)> = None;
    for offset in 0..blocks {
        let coinbase = coinbase_at(node, first_coinbase + offset)?;
        let funding = funding_output(&coinbase)?;
        let value = funding.1.value.to_sat();
        let split = spend(
            &[funding],
            &[
                (p2wsh_true_script(), value / 4),
                (p2sh_true_script(), value / 4),
                (sink_script(), value / 2 - 1_000),
            ],
        );
        let mut txs = vec![split.clone()];
        if let Some(previous) = carried.take() {
            let value = previous.1.value.to_sat();
            let witness_spend = spend(
                &[previous, outpoint(&split, 1)],
                &[
                    (p2wsh_true_script(), value - 2_000),
                    (sink_script(), split.output[1].value.to_sat()),
                ],
            );
            txs.push(witness_spend.clone());
            carried = Some(outpoint(&witness_spend, 0));
        } else {
            carried = Some(outpoint(&split, 0));
        }
        txids.extend(txs.iter().map(|tx| tx.compute_txid().to_string()));
        mine_with(node, &txs)?;
    }
    Ok(txids)
}

pub(super) fn run_convert(args: &[&str]) -> Result<Output> {
    Ok(Command::new(bitcoin_rs_storage_convert_binary()?)
        .args(args)
        .output()?)
}

pub(super) fn path_str(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::Assertion(format!("non-utf8 path {}", path.display())))
}

pub(super) fn report(output: &Output) -> Result<Value> {
    sonic_rs::from_slice(&output.stdout).map_err(|error| {
        Error::Assertion(format!(
            "tool output is not JSON ({error}): {} / {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    })
}

pub(super) fn succeeded(output: &Output) -> Result<Value> {
    if !output.status.success() {
        return Err(Error::Assertion(format!(
            "storage-convert failed: {} / {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    report(output)
}

pub(super) fn refused(output: &Output) -> Result<String> {
    if output.status.success() {
        return Err(Error::Assertion(
            "storage-convert accepted a refused input".into(),
        ));
    }
    Ok(report(output)?.str_field("error")?.to_owned())
}

fn sha256_hex(bytes: &[u8]) -> String {
    sha256::Hash::hash(bytes).to_string()
}

fn export(datadir: &Path, out: &Path, utxo_only: bool) -> Result<Output> {
    let mut args = vec![
        "snapshot-export",
        "--datadir",
        path_str(datadir)?,
        "--network",
        "regtest",
        "--out",
        path_str(out)?,
    ];
    if utxo_only {
        args.push("--utxo-only");
    }
    run_convert(&args)
}

struct Import<'a> {
    snapshot: &'a Path,
    blocks: &'a Path,
    to: &'a Path,
    trust: Option<String>,
    network: &'a str,
}

fn import(request: &Import<'_>) -> Result<Output> {
    let manifest = request.snapshot.join("manifest.json");
    let chunks = request.snapshot.join("chunks");
    let mut args = vec![
        "snapshot-import".to_owned(),
        "--network".to_owned(),
        request.network.to_owned(),
        "--manifest".to_owned(),
        path_str(&manifest)?.to_owned(),
        "--chunks".to_owned(),
        path_str(&chunks)?.to_owned(),
        "--blocks".to_owned(),
        path_str(request.blocks)?.to_owned(),
        "--to".to_owned(),
        path_str(request.to)?.to_owned(),
    ];
    if let Some(trust) = &request.trust {
        args.push("--trust-manifest-sha256".to_owned());
        args.push(trust.clone());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_convert(&refs)
}

pub(super) fn spawn_at(datadir: TempDir, args: &[&str]) -> Result<ProcessNode> {
    ProcessNode::spawn_in_datadir(
        Kind::BitcoinRs,
        &SpawnOptions {
            extra_args: args,
            timeout: Some(Duration::from_secs(180)),
            ..SpawnOptions::default()
        },
        datadir,
    )
}

fn wait_txindex(node: &mut ProcessNode, height: u64) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut last = json!(null);
    loop {
        let info = node
            .rpc("getindexinfo", &json!([]))
            .unwrap_or_else(|error| json!({ "rpc_error": error.to_string() }));
        let settled = info.as_object().is_some_and(|indexes| {
            !indexes.is_empty()
                && indexes.iter().all(|(_, index)| {
                    index["synced"].as_bool() == Some(true)
                        && index["best_block_height"].as_u64() == Some(height)
                })
        });
        if settled {
            return Ok(());
        }
        if info.get("rpc_error").is_none() {
            last = info.clone();
        }
        if Instant::now() > deadline {
            return Err(Error::Assertion(format!(
                "indexes did not settle at {height}: last answer {last}, now {info}"
            )));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn wait_indexes(node: &mut ProcessNode, height: u64) -> Result<()> {
    wait_txindex(node, height)?;
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let views = script_views(node)?;
        if views
            .iter()
            .all(|view| view["status"].as_u64() == Some(200))
        {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(Error::Assertion(format!(
                "script indexes did not settle at {height}: {views:?}"
            )));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

pub(super) fn utxo_info(node: &mut ProcessNode) -> Result<Value> {
    let info = node.rpc("gettxoutsetinfo", &json!(["muhash"]))?;
    let hashed = node.rpc("gettxoutsetinfo", &json!(["hash_serialized_3"]))?;
    Ok(json!({
        "height": info["height"],
        "bestblock": info["bestblock"],
        "txouts": info["txouts"],
        "muhash": info["muhash"],
        "hash_serialized_3": hashed["hash_serialized_3"],
        "total_amount": info["total_amount"],
    }))
}

fn block_txids(
    node: &mut ProcessNode,
    heights: std::ops::RangeInclusive<u64>,
) -> Result<Vec<String>> {
    let mut txids = Vec::new();
    for height in heights {
        let hash = node.rpc("getblockhash", &json!([height]))?;
        let block = node.rpc("getblock", &json!([hash, 1]))?;
        for txid in block["tx"].as_array().into_iter().flatten() {
            txids.push(txid.as_str().unwrap_or_default().to_owned());
        }
    }
    Ok(txids)
}

fn raw_or_error(node: &mut ProcessNode, txid: &str) -> Result<Value> {
    let reply = node.rpc_raw(
        &json!({"jsonrpc":"1.0","id":1,"method":"getrawtransaction","params":[txid, true]}),
    )?;
    let mut answer = reply["result"].clone();
    if let Some(object) = answer.as_object_mut() {
        object.remove(&"confirmations");
    }
    Ok(json!({"result": answer, "error": reply["error"]["code"]}))
}

fn script_views(node: &mut ProcessNode) -> Result<Vec<Value>> {
    let mut views = Vec::new();
    for script in [p2sh_true_script(), p2wsh_true_script(), sink_script()] {
        let mut hash = sha256::Hash::hash(script.as_bytes()).to_byte_array();
        hash.reverse();
        let hash = hex_encode(&hash);
        for suffix in ["/txs/chain", "/utxo", ""] {
            let response = node.http_get(&format!("/api/scripthash/{hash}{suffix}"))?;
            let mut body = response.json().unwrap_or(json!(null));
            strip_confirmations(&mut body);
            views.push(json!({"path": suffix, "status": response.status, "body": body}));
        }
    }
    Ok(views)
}

fn strip_confirmations(value: &mut Value) {
    if let Some(items) = value.as_array_mut() {
        for item in items.iter_mut() {
            strip_confirmations(item);
        }
    }
    if let Some(object) = value.as_object_mut() {
        object.remove(&"confirmations");
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn tree_digest(root: &Path) -> Result<String> {
    let mut entries = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_dir() {
                stack.push(path);
            } else {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|e| Error::Assertion(e.to_string()))?;
                entries.push(format!(
                    "{}:{}",
                    rel.display(),
                    sha256_hex(&fs::read(&path)?)
                ));
            }
        }
    }
    entries.sort();
    Ok(sha256_hex(entries.join("\n").as_bytes()))
}

pub(super) fn leftover_staging(parent: &Path) -> Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().contains(".staging-") {
            found.push(entry.path());
        }
    }
    Ok(found)
}

fn reference_node() -> Result<TempDir> {
    let mut node = ProcessNode::spawn_with(
        Kind::BitcoinRs,
        &SpawnOptions {
            extra_args: INDEXED,
            timeout: Some(Duration::from_secs(180)),
            ..SpawnOptions::default()
        },
    )?;
    submit_genesis(&mut node)?;
    mine_bare_blocks(&mut node, BARE_BLOCKS)?;
    mine_spending_blocks(&mut node, 1, ANCHOR - u64::from(BARE_BLOCKS))?;
    wait_indexes(&mut node, ANCHOR)?;
    node.stop_keep_datadir()
}

fn export_indexed(a_dir: TempDir, out: &Path) -> Result<(TempDir, Value)> {
    let exported = succeeded(&export(&a_dir.path().join("node"), out, false)?)?;
    Ok((a_dir, exported))
}

fn rebuild_index(datadir: &Path) -> Result<()> {
    let output = run_convert(&["rebuild-index", "--datadir", path_str(datadir)?])?;
    if !output.status.success() {
        return Err(Error::Assertion(format!(
            "rebuild-index failed: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

// RCV-17, RCV-18, RCV-19, IDX-13
#[test]
fn snapshot_round_trip_matches_an_ordinary_node_and_catches_up() -> Result<()> {
    let work = TempDir::new()?;
    let a_dir = reference_node()?;
    let a_blocks_before = tree_digest(&a_dir.path().join("node/blocks"))?;
    let a_checkpoints_before = tree_digest(&a_dir.path().join("node/chainstate-checkpoints"))?;
    let snapshot = work.path().join("snapshot");
    let (a_dir, exported) = export_indexed(a_dir, &snapshot)?;
    assert_eq!(
        tree_digest(&a_dir.path().join("node/blocks"))?,
        a_blocks_before
    );
    assert_eq!(
        tree_digest(&a_dir.path().join("node/chainstate-checkpoints"))?,
        a_checkpoints_before
    );
    let manifest = fs::read(snapshot.join("manifest.json"))?;
    let digest = sha256_hex(&manifest);
    assert_eq!(exported.str_field("manifest_sha256")?, digest);

    let b_dir = TempDir::new()?;
    let imported = succeeded(&import(&Import {
        snapshot: &snapshot,
        blocks: &a_dir.path().join("node/blocks"),
        to: &b_dir.path().join("node"),
        trust: Some(digest.clone()),
        network: "regtest",
    })?)?;
    assert_eq!(imported.str_field("trust_source")?, "operator");
    assert_eq!(imported.str_field("imported_attestation")?, "unattested");
    assert_eq!(attestation_level(&b_dir.path().join("node"))?, 0);

    let mut a = spawn_at(a_dir, INDEXED)?;
    let mut b = spawn_at(b_dir, INDEXED_ASSUME_VALID)?;
    wait_indexes(&mut b, ANCHOR)?;
    assert_eq!(utxo_info(&mut b)?, utxo_info(&mut a)?);
    assert_eq!(
        b.rpc("getindexinfo", &json!([]))?,
        a.rpc("getindexinfo", &json!([]))?
    );
    for txid in block_txids(&mut a, 0..=ANCHOR)? {
        assert_eq!(
            raw_or_error(&mut b, &txid)?,
            raw_or_error(&mut a, &txid)?,
            "tx {txid}"
        );
    }
    assert_eq!(script_views(&mut b)?, script_views(&mut a)?);

    let new_txids = mine_spending_blocks(&mut a, ANCHOR - u64::from(BARE_BLOCKS) + 1, 10)?;
    let b_dir = b.stop_keep_datadir()?;
    let connect = format!("--connect=127.0.0.1:{}", a.p2p_addr.port());
    let caught_up_args = [INDEXED_ASSUME_VALID, &[connect.as_str()]].concat();
    let mut b = spawn_at(b_dir, &caught_up_args)?;
    b.wait_block_count(ANCHOR + 10, Duration::from_secs(120))?;
    wait_indexes(&mut a, ANCHOR + 10)?;
    wait_indexes(&mut b, ANCHOR + 10)?;
    assert_eq!(utxo_info(&mut b)?, utxo_info(&mut a)?);
    for txid in &new_txids {
        assert_eq!(raw_or_error(&mut b, txid)?, raw_or_error(&mut a, txid)?);
    }
    assert_eq!(script_views(&mut b)?, script_views(&mut a)?);

    let b_dir = b.stop_keep_datadir()?;
    let mut b = spawn_at(b_dir, &caught_up_args)?;
    assert_eq!(utxo_info(&mut b)?, utxo_info(&mut a)?);

    let disconnected = block_txids(&mut a, ANCHOR - 1..=ANCHOR)?;
    let fork_point = a.rpc("getblockhash", &json!([ANCHOR - 1]))?;
    a.rpc("invalidateblock", &json!([fork_point]))?;
    mine_bare_blocks(&mut a, 13)?;
    let a_tip = a.rpc("getbestblockhash", &json!([]))?;
    let deadline = Instant::now() + Duration::from_secs(120);
    while b.rpc("getbestblockhash", &json!([]))? != a_tip {
        if Instant::now() > deadline {
            return Err(Error::Assertion(
                "B did not follow the reorg below the anchor".into(),
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    assert_eq!(utxo_info(&mut b)?, utxo_info(&mut a)?);
    let reorged_height = a.rpc("getblockcount", &json!([]))?.as_u64().unwrap_or(0);
    wait_indexes(&mut a, reorged_height)?;
    wait_indexes(&mut b, reorged_height)?;
    assert_eq!(
        b.rpc("getindexinfo", &json!([]))?,
        a.rpc("getindexinfo", &json!([]))?
    );
    let mut reorg_txids = block_txids(&mut a, ANCHOR - 1..=reorged_height)?;
    reorg_txids.extend(disconnected);
    reorg_txids.extend(new_txids.iter().cloned());
    for txid in &reorg_txids {
        assert_eq!(
            raw_or_error(&mut b, txid)?,
            raw_or_error(&mut a, txid)?,
            "tx {txid} after the reorg"
        );
    }
    assert_eq!(script_views(&mut b)?, script_views(&mut a)?);

    let killed_dir = b.take_datadir()?;
    drop(b);
    let mut b = spawn_at(killed_dir, &caught_up_args)?;
    assert_eq!(utxo_info(&mut b)?, utxo_info(&mut a)?);
    b.stop()?;
    a.stop()
}

pub(super) fn attestation_level(datadir: &Path) -> Result<u8> {
    let store = bitcoin_rs_storage::RocksDbStore::open(datadir.join("chainstate"))
        .map_err(|error| Error::Assertion(error.to_string()))?;
    let row = bitcoin_rs_storage::KvStore::get(
        &store,
        bitcoin_rs_storage::ColumnFamily::UtxoMeta,
        bitcoin_rs_storage::SCRIPT_ATTESTATION_KEY,
    )
    .map_err(|error| Error::Assertion(error.to_string()))?
    .ok_or_else(|| Error::Assertion("no attestation row".into()))?;
    row.get(8)
        .copied()
        .ok_or_else(|| Error::Assertion("short attestation row".into()))
}

fn copy_dir(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

fn read_manifest(dir: &Path) -> Result<Value> {
    Ok(sonic_rs::from_slice(&fs::read(dir.join("manifest.json"))?)?)
}

fn write_manifest(dir: &Path, manifest: &str) -> Result<String> {
    fs::write(dir.join("manifest.json"), manifest.as_bytes())?;
    Ok(sha256_hex(manifest.as_bytes()))
}

fn redigest(dir: &Path, manifest: &str, name: &str) -> Result<String> {
    let parsed: Value = sonic_rs::from_str(manifest)?;
    let mut text = manifest.to_owned();
    for artifact in parsed["artifacts"].as_array().into_iter().flatten() {
        if artifact["name"].as_str() != Some(name) {
            continue;
        }
        let mut whole = Vec::new();
        for (index, old) in artifact["chunks"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let bytes = fs::read(dir.join("chunks").join(format!("{name}.{index:04}")))?;
            text = text.replace(old.as_str().unwrap_or_default(), &sha256_hex(&bytes));
            whole.extend_from_slice(&bytes);
        }
        text = text.replace(
            artifact["sha256"].as_str().unwrap_or_default(),
            &sha256_hex(&whole),
        );
        let old_bytes = format!("\"name\":\"{name}\",\"bytes\":{}", artifact["bytes"]);
        text = text.replace(
            &old_bytes,
            &format!("\"name\":\"{name}\",\"bytes\":{}", whole.len()),
        );
    }
    Ok(text)
}

fn chunk_path(dir: &Path, name: &str) -> PathBuf {
    dir.join("chunks").join(format!("{name}.0000"))
}

const BLOCK_RECORD_HEADER_LEN: usize = 48;

struct BlockFrame {
    path: PathBuf,
    bytes: Vec<u8>,
    span: std::ops::Range<usize>,
    body_len: u32,
    hash: [u8; 32],
}

fn find_block_frame(blocks: &Path, height: u32) -> Result<BlockFrame> {
    let mut files: Vec<PathBuf> = fs::read_dir(blocks)?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("blk"))
        })
        .collect();
    files.sort();
    for path in files {
        let bytes = fs::read(&path)?;
        let mut at = 0;
        while at < bytes.len() {
            let payload_at = at + BLOCK_RECORD_HEADER_LEN;
            let header = bytes.get(at..payload_at).ok_or_else(|| {
                Error::Assertion(format!(
                    "truncated block header at {at} in {}",
                    path.display()
                ))
            })?;
            if header[..4] != *b"BRSZ" {
                return Err(Error::Assertion(format!(
                    "bad block frame magic at {at} in {}",
                    path.display()
                )));
            }
            let stored_len = u32::from_le_bytes([header[44], header[45], header[46], header[47]]);
            let end = usize::try_from(stored_len)
                .ok()
                .and_then(|len| payload_at.checked_add(len))
                .filter(|end| *end <= bytes.len())
                .ok_or_else(|| {
                    Error::Assertion(format!(
                        "truncated block frame at {at} in {}",
                        path.display()
                    ))
                })?;
            let frame_height = u32::from_le_bytes([header[8], header[9], header[10], header[11]]);
            if frame_height != height {
                at = end;
                continue;
            }
            let body_len = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
            let mut hash = [0; 32];
            hash.copy_from_slice(&header[12..44]);
            return Ok(BlockFrame {
                path,
                bytes,
                span: at..end,
                body_len,
                hash,
            });
        }
    }
    Err(Error::Assertion(format!("no frame at {height}")))
}

fn patch_block(blocks: &Path, height: u32, patch: impl FnOnce(&mut [u8]) -> bool) -> Result<()> {
    let mut frame = find_block_frame(blocks, height)?;
    let offset = u64::try_from(frame.span.start)
        .map_err(|_| Error::Assertion(format!("block frame offset exceeds u64 at {height}")))?;
    let mut body = read_block_record(
        &frame.path,
        offset,
        frame.body_len,
        height,
        frame.hash,
        None,
    )
    .map_err(|error| Error::Assertion(format!("read block at {height}: {error}")))?
    .ok_or_else(|| Error::Assertion(format!("no frame at {height}")))?;
    if !patch(&mut body) {
        return Err(Error::Assertion(format!("patch did not apply at {height}")));
    }
    let record = encode_block_record(height, frame.hash, &body)
        .map_err(|error| Error::Assertion(format!("encode block at {height}: {error}")))?;
    frame.bytes.splice(frame.span, record);
    fs::write(frame.path, frame.bytes)?;
    Ok(())
}

fn drop_block(blocks: &Path, height: u32) -> Result<()> {
    let mut frame = find_block_frame(blocks, height)?;
    frame.bytes.drain(frame.span);
    fs::write(frame.path, frame.bytes)?;
    Ok(())
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn undo_records(bytes: &[u8]) -> Vec<(usize, usize, usize, u32)> {
    let mut out = Vec::new();
    let mut at = 68_usize;
    while at + 40 <= bytes.len() {
        let height = u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]]);
        let len = usize::try_from(u32::from_le_bytes([
            bytes[at + 36],
            bytes[at + 37],
            bytes[at + 38],
            bytes[at + 39],
        ]))
        .unwrap_or(0);
        out.push((at, at + 40, len, height));
        at += 40 + len;
    }
    out
}

struct Case<'a> {
    name: &'a str,
    expected: &'a str,
}

struct Fixture {
    work: TempDir,
    a_dir: TempDir,
    snapshot: PathBuf,
    digest: String,
}

impl Fixture {
    fn case_dir(&self, name: &str) -> Result<PathBuf> {
        let dir = self.work.path().join(name);
        copy_dir(&self.snapshot, &dir.join("snapshot"))?;
        Ok(dir)
    }

    fn blocks(&self) -> PathBuf {
        self.a_dir.path().join("node/blocks")
    }

    fn refuse(
        &self,
        case: &Case<'_>,
        dir: &Path,
        blocks: &Path,
        trust: Option<String>,
        network: &str,
    ) -> Result<()> {
        let to = dir.join("dest");
        let kind = refused(&import(&Import {
            snapshot: &dir.join("snapshot"),
            blocks,
            to: &to,
            trust,
            network,
        })?)
        .map_err(|error| Error::Assertion(format!("case {}: {error}", case.name)))?;
        assert_eq!(kind, case.expected, "case {}", case.name);
        assert!(!to.exists(), "case {} left a destination", case.name);
        assert!(
            leftover_staging(dir)?.is_empty(),
            "case {} left a staging directory",
            case.name
        );
        Ok(())
    }

    fn refuse_edited(&self, case: &Case<'_>, from: &str, to: &str) -> Result<()> {
        let dir = self.case_dir(case.name)?;
        let snapshot = dir.join("snapshot");
        let manifest = fs::read_to_string(snapshot.join("manifest.json"))?;
        let edited = replace_once(&manifest, from, to)?;
        let trust = write_manifest(&snapshot, &edited)?;
        self.refuse(case, &dir, &self.blocks(), Some(trust), "regtest")
    }

    fn refuse_chunk(
        &self,
        case: &Case<'_>,
        artifact: &str,
        redigested: bool,
        damage: impl FnOnce(&mut Vec<u8>),
    ) -> Result<()> {
        let dir = self.case_dir(case.name)?;
        let snapshot = dir.join("snapshot");
        let path = chunk_path(&snapshot, artifact);
        let mut bytes = fs::read(&path)?;
        damage(&mut bytes);
        fs::write(&path, &bytes)?;
        let trust = if redigested {
            let manifest = fs::read_to_string(snapshot.join("manifest.json"))?;
            let manifest = redigest(&snapshot, &manifest, artifact)?;
            write_manifest(&snapshot, &manifest)?
        } else {
            self.digest.clone()
        };
        self.refuse(case, &dir, &self.blocks(), Some(trust), "regtest")
    }

    fn refuse_blocks(
        &self,
        case: &Case<'_>,
        damage: impl FnOnce(&Path) -> Result<()>,
    ) -> Result<()> {
        let dir = self.case_dir(case.name)?;
        let blocks = dir.join("blocks");
        copy_dir(&self.blocks(), &blocks)?;
        damage(&blocks)?;
        self.refuse(case, &dir, &blocks, Some(self.digest.clone()), "regtest")
    }
}

fn fixture() -> Result<Fixture> {
    let work = TempDir::new()?;
    let snapshot = work.path().join("exported");
    let (a_dir, exported) = export_indexed(reference_node()?, &snapshot)?;
    let digest = exported.str_field("manifest_sha256")?.to_owned();
    Ok(Fixture {
        work,
        a_dir,
        snapshot,
        digest,
    })
}

fn replace_once(text: &str, from: &str, to: &str) -> Result<String> {
    if text.matches(from).count() != 1 {
        return Err(Error::Assertion(format!(
            "manifest edit {from} does not match exactly once"
        )));
    }
    Ok(text.replacen(from, to, 1))
}

// RCV-18, RCV-19, IDX-13
#[test]
fn snapshot_import_refuses_untrusted_mismatched_and_damaged_inputs() -> Result<()> {
    let fx = fixture()?;
    let case = |name, expected| Case { name, expected };
    let dir = fx.case_dir("untrusted")?;
    fx.refuse(
        &case("untrusted", "untrusted_manifest"),
        &dir,
        &fx.blocks(),
        None,
        "regtest",
    )?;
    fx.refuse(
        &case("untrusted", "manifest_digest_mismatch"),
        &dir,
        &fx.blocks(),
        Some("00".repeat(32)),
        "regtest",
    )?;
    fx.refuse(
        &case("untrusted", "network_mismatch"),
        &dir,
        &fx.blocks(),
        Some(fx.digest.clone()),
        "testnet4",
    )?;

    let dir = fx.case_dir("whitespace")?;
    let mut bytes = fs::read(dir.join("snapshot/manifest.json"))?;
    bytes.push(b'\n');
    fs::write(dir.join("snapshot/manifest.json"), &bytes)?;
    fx.refuse(
        &case("whitespace", "non_canonical_manifest"),
        &dir,
        &fx.blocks(),
        Some(sha256_hex(&bytes)),
        "regtest",
    )?;

    let manifest = read_manifest(&fx.snapshot)?;
    let storage = manifest.field("storage")?;
    let anchor_hash = manifest["anchor"]["hash"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let utxo_hash = manifest["utxo"]["hash_serialized_3"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    fx.refuse_edited(
        &case("anchor", "anchor_mismatch"),
        &format!("\"hash\":\"{anchor_hash}\""),
        &format!("\"hash\":\"{}\"", "11".repeat(32)),
    )?;
    fx.refuse_edited(
        &case("schema", "schema_mismatch"),
        &format!("\"schema\":{CURRENT_SCHEMA_VERSION}"),
        &format!("\"schema\":{}", CURRENT_SCHEMA_VERSION - 1),
    )?;
    let index_format = storage.u64_field("index_format")?;
    fx.refuse_edited(
        &case("index-format", "index_format_mismatch"),
        &format!("\"index_format\":{index_format}"),
        &format!("\"index_format\":{}", index_format - 1),
    )?;
    fx.refuse_edited(
        &case("undo-codec", "undo_codec_mismatch"),
        &format!("\"undo_codec\":{}", storage.u64_field("undo_codec")?),
        "\"undo_codec\":2",
    )?;
    fx.refuse_edited(
        &case("utxo-hash", "utxo_commitment_mismatch"),
        &utxo_hash,
        &"22".repeat(32),
    )?;
    let commitment = |field: &str| -> Result<String> {
        let value = &manifest["utxo"][field];
        Ok(value
            .as_str()
            .map(str::to_owned)
            .or_else(|| value.as_u64().map(|count| count.to_string()))
            .unwrap_or_default())
    };
    let muhash = commitment("muhash")?;
    fx.refuse_edited(
        &case("utxo-muhash", "utxo_commitment_mismatch"),
        &muhash,
        &"33".repeat(32),
    )?;
    let coins = commitment("coins_count")?;
    fx.refuse_edited(
        &case("utxo-coins-count", "utxo_commitment_mismatch"),
        &format!("\"coins_count\":{coins}"),
        &format!("\"coins_count\":{}", coins.parse::<u64>().unwrap_or(0) + 1),
    )?;
    let chainwork = manifest["anchor"]["chainwork"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    fx.refuse_edited(
        &case("chainwork", "anchor_mismatch"),
        &chainwork,
        &"44".repeat(32),
    )?;
    let tx_count = manifest["anchor"]["chain_tx_count"].as_u64().unwrap_or(0);
    fx.refuse_edited(
        &case("chain-tx-count", "anchor_mismatch"),
        &format!("\"chain_tx_count\":{tx_count}"),
        &format!("\"chain_tx_count\":{}", tx_count + 5),
    )?;
    fx.refuse_edited(
        &case("provenance", "incompatible_provenance"),
        "\"exporter_attestation\":\"full\"",
        "\"exporter_attestation\":\"unattested\"",
    )?;
    fx.refuse_edited(
        &case("floor", "unsupported_floor"),
        "{\"capability\":\"tx_lookup\",\"floor\":0}",
        "{\"capability\":\"tx_lookup\",\"floor\":5}",
    )?;
    fx.refuse_edited(
        &case("coverage", "coverage_artifact_mismatch"),
        "{\"capability\":\"script_live\",\"floor\":0}",
        "{\"capability\":\"tx_lookup\",\"floor\":0}",
    )?;

    fx.refuse_chunk(
        &case("utxo-flip", "chunk_digest_mismatch"),
        "utxo.dat",
        false,
        |b| b[100] ^= 1,
    )?;
    fx.refuse_chunk(
        &case("utxo-short", "chunk_length"),
        "utxo.dat",
        false,
        |b| b.truncate(b.len() - 1),
    )?;
    let dir = fx.case_dir("utxo-missing")?;
    fs::remove_file(chunk_path(&dir.join("snapshot"), "utxo.dat"))?;
    fx.refuse(
        &case("utxo-missing", "chunk_missing"),
        &dir,
        &fx.blocks(),
        Some(fx.digest.clone()),
        "regtest",
    )?;

    fx.refuse_chunk(&case("undo-gap", "undo_coverage"), "undo.dat", true, |b| {
        let records = undo_records(b);
        let (start, value, len, _) = records[149];
        b.drain(start..value + len);
    })?;
    fx.refuse_chunk(
        &case("undo-foreign-record", "undo_decode"),
        "undo.dat",
        true,
        |b| {
            let records = undo_records(b);
            let (_, single, single_len, _) = records[150];
            let (start, value, len, _) = records[151];
            let replacement = b[single..single + single_len].to_vec();
            let mut record = b[start..start + 36].to_vec();
            record.extend_from_slice(&u32::try_from(replacement.len()).unwrap_or(0).to_le_bytes());
            record.extend_from_slice(&replacement);
            b.splice(start..value + len, record);
        },
    )?;

    fx.refuse_blocks(&case("block-missing", "block_missing"), |blocks| {
        drop_block(blocks, 170)
    })?;
    fx.refuse_blocks(&case("block-tx-byte", "block_merkle_mismatch"), |blocks| {
        patch_block(blocks, 170, |body| {
            let at = find(body, &[0x00, 0x14, 0x02, 0x02]);
            at.map(|at| body[at + 2] ^= 1).is_some()
        })
    })?;
    fx.refuse_blocks(
        &case("block-witness-byte", "block_witness_mismatch"),
        |blocks| {
            patch_block(blocks, 170, |body| {
                let at = find(body, &[0x01, 0x01, 0x51, 0x00, 0x00, 0x00, 0x00, 0x00]);
                at.map(|at| body[at + 2] = 0x52).is_some()
            })
        },
    )?;

    fx.refuse_chunk(
        &case("late-damage", "chunk_digest_mismatch"),
        "scripthistory-v1.dat",
        false,
        |b| {
            let last = b.len() - 1;
            b[last] ^= 1;
        },
    )?;

    let dir = fx.case_dir("dest-exists")?;
    fs::create_dir(dir.join("dest"))?;
    let kind = refused(&import(&Import {
        snapshot: &dir.join("snapshot"),
        blocks: &fx.blocks(),
        to: &dir.join("dest"),
        trust: Some(fx.digest.clone()),
        network: "regtest",
    })?)?;
    assert_eq!(kind, "destination_exists");
    assert_eq!(fs::read_dir(dir.join("dest"))?.count(), 0);
    let existing = fx.a_dir.path().join("node");
    let before = tree_digest(&existing)?;
    let kind = refused(&import(&Import {
        snapshot: &dir.join("snapshot"),
        blocks: &fx.blocks(),
        to: &existing,
        trust: Some(fx.digest.clone()),
        network: "regtest",
    })?)?;
    assert_eq!(kind, "destination_exists");
    assert_eq!(tree_digest(&existing)?, before);
    Ok(())
}

// RCV-17
#[test]
fn snapshot_export_refuses_an_unattested_head_and_an_existing_output() -> Result<()> {
    let fx = fixture()?;
    let kind = refused(&export(&fx.a_dir.path().join("node"), &fx.snapshot, false)?)?;
    assert_eq!(kind, "output_exists");
    let imported = fx.work.path().join("imported");
    succeeded(&import(&Import {
        snapshot: &fx.snapshot,
        blocks: &fx.blocks(),
        to: &imported,
        trust: Some(fx.digest.clone()),
        network: "regtest",
    })?)?;
    let durable = |root: &Path| -> Result<(String, String)> {
        Ok((
            tree_digest(&root.join("blocks"))?,
            tree_digest(&root.join("chainstate-checkpoints"))?,
        ))
    };
    let before = durable(&imported)?;
    let kind = refused(&export(&imported, &fx.work.path().join("again"), false)?)?;
    assert_eq!(kind, "exporter_not_validated");
    assert_eq!(durable(&imported)?, before);
    Ok(())
}

const CORE_SNAPSHOT: &[u8] = include_bytes!("../../testdata/storage/fixtures/core-v2/core200.dat");
const CORE_BLOCKS: &str = include_str!("../../testdata/storage/fixtures/core-v2/blocks200.json");
const CORE_COMMITMENT: &str = "17dcc016d188d16068907cdeb38b75691a118d43053b8cd6a25969419381d13a";

// RCV-17, RCV-18
#[test]
fn utxo_only_snapshot_equals_the_core_reference_dump() -> Result<()> {
    let hexes: Vec<String> = sonic_rs::from_str(CORE_BLOCKS)?;
    let mut node = ProcessNode::spawn_with(
        Kind::BitcoinRs,
        &SpawnOptions {
            extra_args: &["--validation-mode=full"],
            ..SpawnOptions::default()
        },
    )?;
    for hex in &hexes {
        assert!(node.rpc("submitblock", &json!([hex]))?.is_null());
    }
    let f_dir = node.stop_keep_datadir()?;
    let work = TempDir::new()?;
    let snapshot = work.path().join("snapshot");
    let exported = succeeded(&export(&f_dir.path().join("node"), &snapshot, true)?)?;
    assert_eq!(fs::read(chunk_path(&snapshot, "utxo.dat"))?, CORE_SNAPSHOT);
    let manifest = read_manifest(&snapshot)?;
    assert_eq!(
        manifest["utxo"]["hash_serialized_3"].as_str(),
        Some(CORE_COMMITMENT)
    );
    assert_eq!(manifest["coverage"]["indexes"], json!([]));

    let g_dir = TempDir::new()?;
    succeeded(&import(&Import {
        snapshot: &snapshot,
        blocks: &f_dir.path().join("node/blocks"),
        to: &g_dir.path().join("node"),
        trust: Some(exported.str_field("manifest_sha256")?.to_owned()),
        network: "regtest",
    })?)?;
    let mut imported = spawn_at(g_dir, &[])?;
    let info = imported.rpc("gettxoutsetinfo", &json!(["hash_serialized_3"]))?;
    assert_eq!(info.str_field("hash_serialized_3")?, CORE_COMMITMENT);
    imported.stop()
}

// RCV-17, RCV-19, IDX-13
#[test]
fn independent_exports_agree_and_full_mode_revalidates_an_import() -> Result<()> {
    // Prerequisites: `bitcoin-rs` and `bitcoin-rs-storage-convert` binaries;
    // their errors name the missing binary and build flag.
    bitcoin_rs_binary()?;
    bitcoin_rs_storage_convert_binary()?;
    let work = TempDir::new()?;
    let (a_dir, exported) = export_indexed(reference_node()?, &work.path().join("a"))?;
    let digest = exported.str_field("manifest_sha256")?.to_owned();
    let digest_a = digest.clone();
    let a_blocks = work.path().join("a-blocks");
    copy_dir(&a_dir.path().join("node/blocks"), &a_blocks)?;

    // Ordinary-anchor oracle: A replayed genesis..ANCHOR in full mode.
    assert_eq!(attestation_level(&a_dir.path().join("node"))?, 2);
    let mut a = spawn_at(a_dir, INDEXED)?;
    let mut c = ProcessNode::spawn_with(
        Kind::BitcoinRs,
        &SpawnOptions {
            extra_args: INDEXED,
            timeout: Some(Duration::from_secs(180)),
            ..SpawnOptions::default()
        },
    )?;
    submit_genesis(&mut c)?;
    for height in 1..=ANCHOR {
        let hash = a.rpc("getblockhash", &json!([height]))?;
        let raw = a.rpc("getblock", &json!([hash, 0]))?;
        assert!(
            c.rpc("submitblock", &json!([raw]))?.is_null(),
            "block {height}"
        );
    }
    wait_indexes(&mut c, ANCHOR)?;
    let (c_dir, c_exported) = export_indexed(c.stop_keep_datadir()?, &work.path().join("c"))?;
    // The independently replayed node at the same ANCHOR is Full.
    assert_eq!(attestation_level(&c_dir.path().join("node"))?, 2);
    assert_eq!(c_exported.str_field("manifest_sha256")?, digest);

    let b_dir = TempDir::new()?;
    let imported = succeeded(&import(&Import {
        snapshot: &work.path().join("a"),
        blocks: &a_blocks,
        to: &b_dir.path().join("node"),
        trust: Some(digest),
        network: "regtest",
    })?)?;
    // Before any spawn: a trusted import reporting Full fails here.
    assert_eq!(imported.str_field("imported_attestation")?, "unattested");
    assert_eq!(imported.u64_field("anchor_height")?, ANCHOR);
    assert_eq!(attestation_level(&b_dir.path().join("node"))?, 0);
    let mut b = spawn_at(b_dir, INDEXED)?;
    b.wait_block_count(ANCHOR, Duration::from_secs(120))?;
    wait_indexes(&mut b, ANCHOR)?;
    assert_eq!(utxo_info(&mut b)?, utxo_info(&mut a)?);
    let b_dir = b.stop_keep_datadir()?;
    let b_node = b_dir.path().join("node");
    assert_eq!(attestation_level(&b_node)?, 2);
    assert!(!b_node.join("full-revalidation").exists());

    // Full-mode revalidation upgrades chain provenance only; it does not
    // make indexes rebuilt from the snapshot exportable.
    let kind = refused(&export(&b_node, &work.path().join("b-indexed"), false)?)?;
    assert_eq!(
        kind, "index_from_snapshot",
        "revalidation upgrades chain provenance only; \
         snapshot-derived indexes remain non-exportable"
    );
    assert!(!work.path().join("b-indexed").exists());
    let utxo_export = succeeded(&export(&b_node, &work.path().join("b-utxo"), true)?)?;
    assert_eq!(utxo_export.u64_field("anchor_height")?, ANCHOR);
    rebuild_index(&b_node)?;
    let mut b = spawn_at(b_dir, INDEXED)?;
    wait_indexes(&mut b, ANCHOR)?;
    // Content oracle: worker catch-up to ANCHOR after rebuild matches A.
    assert_eq!(
        b.rpc("getindexinfo", &json!([]))?,
        a.rpc("getindexinfo", &json!([]))?
    );
    assert_eq!(script_views(&mut b)?, script_views(&mut a)?);
    let b_dir = b.stop_keep_datadir()?;
    let b_node = b_dir.path().join("node");
    let rebuilt = succeeded(&export(&b_node, &work.path().join("b-rebuilt"), false)?)?;
    assert_eq!(rebuilt.str_field("manifest_sha256")?, digest_a);
    assert_eq!(attestation_level(&b_node)?, 2);
    a.stop()
}
