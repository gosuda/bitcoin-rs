use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use bitcoin::block::{Header, Version};
use bitcoin::hashes::Hash as _;
use bitcoin::hex::{DisplayHex as _, FromHex as _};
use bitcoin::{
    Address, BlockHash, CompactTarget, Network, ScriptBuf, Sequence, TxMerkleNode, Txid,
};
use bitcoin_rs_e2e::helpers::{
    COINBASE_MATURITY, REGTEST_SUBSIDY_SATS, best_hash, coinbase_at, funding_address,
    funding_output, grind_pow, signed_spend, submit_genesis, tx_hex,
};
use bitcoin_rs_e2e::{Error, Kind, ProcessNode, SpawnOptions, ValueExt as _};
use bitcoin_rs_storage::{ColumnFamily, KvStore as _, RocksDbStore};
use bitcoin_rs_wire::RpcError;
use bitcoin_rs_wire::mining::pool::stratum::sv1::prevhash_from_wire;
use sonic_rs::{JsonValueTrait as _, Value, json};

use crate::support::TestError;

type TestResult<T = ()> = Result<T, TestError>;

const PAYEE_SCRIPT: &str = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
const IO_TIMEOUT: Duration = Duration::from_secs(10);

fn options<'a>(extra_args: &'a [&'a str]) -> SpawnOptions<'a> {
    SpawnOptions {
        binary: Some(Path::new(env!("CARGO_BIN_EXE_bitcoin-rs"))),
        extra_args,
        ..SpawnOptions::default()
    }
}

// POOL-01
#[test]
fn solo_refuses_pplns_options_and_wrong_network_before_startup() -> TestResult {
    let script = ScriptBuf::from_hex(PAYEE_SCRIPT)?;
    let regtest = Address::from_script(&script, Network::Regtest)?.to_string();
    let mainnet = Address::from_script(&script, Network::Bitcoin)?.to_string();
    for (address, extra, diagnostic) in [
        (&regtest, &["--pool"][..], "--pool-solo"),
        (&regtest, &["--pool-window-work=100"][..], "--pool-solo"),
        (&mainnet, &[][..], "regtest"),
    ] {
        let mut args = vec![
            "--pool-solo",
            address.as_str(),
            "--pool-v1-bind=127.0.0.1:3333",
            "--pool-share-difficulty=1",
        ];
        args.extend_from_slice(extra);
        let result = ProcessNode::spawn_with(Kind::BitcoinRs, &options(&args));
        let Err(Error::ChildExit {
            status, evidence, ..
        }) = result
        else {
            panic!("expected a configuration refusal for {args:?}, got {result:?}");
        };
        let stderr = std::fs::read_to_string(evidence.join("stderr.log"))?;
        assert_eq!(status.code(), Some(1), "{args:?}: {stderr}");
        assert!(stderr.contains(diagnostic), "{args:?}: {stderr}");
    }
    Ok(())
}

fn read_frame(
    peer: &mut BufReader<TcpStream>,
    matches: impl Fn(&Value) -> bool,
) -> TestResult<Value> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut line = String::new();
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(TestError::Missing("expected Stratum frame before deadline"))?;
        peer.get_ref().set_read_timeout(Some(remaining))?;
        line.clear();
        peer.read_line(&mut line)?;
        let frame: Value = sonic_rs::from_str(&line)?;
        assert!(frame.get("error").is_none_or(Value::is_null), "{frame}");
        if matches(&frame) {
            return Ok(frame);
        }
    }
}

fn mine_solo_job(bind: SocketAddr, spend: Txid) -> TestResult<BlockHash> {
    const LOGIN: &str = "unregistered.rig";
    let mut peer = BufReader::new(TcpStream::connect_timeout(&bind, IO_TIMEOUT)?);
    peer.get_ref().set_write_timeout(Some(IO_TIMEOUT))?;
    writeln!(
        peer.get_mut(),
        "{}",
        json!({"id": 1, "method": "mining.subscribe", "params": []})
    )?;
    let subscribed = read_frame(&mut peer, |frame| frame["id"] == 1)?;
    let subscription = &subscribed["result"];
    let prefix = subscription[1]
        .as_str()
        .ok_or(TestError::Missing("extranonce1"))?;
    let size = subscription[2]
        .as_u64()
        .ok_or(TestError::Missing("extranonce2 size"))?;
    let extra = "00".repeat(usize::try_from(size)?);
    writeln!(
        peer.get_mut(),
        "{}",
        json!({"id": 2, "method": "mining.authorize", "params": [LOGIN, "x"]})
    )?;
    let authorization = read_frame(&mut peer, |frame| frame["id"] == 2)?;
    assert_eq!(authorization["result"], true);

    let branch = json!([spend.as_byte_array().to_lower_hex_string()]);
    let notify = read_frame(&mut peer, |frame| {
        frame["method"] == "mining.notify" && frame["params"][4] == branch
    })?;
    let params = &notify["params"];
    let text = |index: usize| {
        params[index]
            .as_str()
            .ok_or(TestError::Missing("mining job field"))
    };
    let coinbase = Vec::from_hex(&format!("{}{prefix}{extra}{}", text(2)?, text(3)?))?;
    let mut pair = [0; 64];
    pair[..32].copy_from_slice(Txid::hash(&coinbase).as_byte_array());
    pair[32..].copy_from_slice(spend.as_byte_array());
    let parent = prevhash_from_wire(text(1)?).ok_or(TestError::Missing("job parent"))?;
    let bits = u32::from_str_radix(text(6)?, 16)?;
    assert_eq!(bits, 0x207f_ffff, "expected regtest proof of work");
    let mut header = Header {
        version: Version::from_consensus(i32::from_str_radix(text(5)?, 16)?),
        prev_blockhash: BlockHash::from_byte_array(parent),
        merkle_root: TxMerkleNode::hash(&pair),
        time: u32::from_str_radix(text(7)?, 16)?,
        bits: CompactTarget::from_consensus(bits),
        nonce: 0,
    };
    grind_pow(&mut header)?;
    let nonce = format!("{:08x}", header.nonce);
    let submit = json!({"id": 3, "method": "mining.submit",
        "params": [LOGIN, params[0], extra, params[7], nonce]});
    writeln!(peer.get_mut(), "{submit}")?;
    let receipt = read_frame(&mut peer, |frame| frame["id"] == 3)?;
    assert_eq!(receipt["result"], true);
    Ok(header.block_hash())
}

fn assert_no_ledger(root: &Path) -> TestResult {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        assert_ne!(
            entry.file_name(),
            "ledger",
            "unexpected ledger under {root:?}"
        );
        if entry.file_type()?.is_dir() {
            assert_no_ledger(&entry.path())?;
        }
    }
    Ok(())
}

fn disabled_accounting_errors(node: &mut ProcessNode) -> [String; 3] {
    [
        ("getpoolinfo", json!([])),
        ("registerpoolaccount", json!([7, PAYEE_SCRIPT])),
        ("getpoolrounds", json!([1])),
    ]
    .map(|(method, params)| match node.rpc(method, &params) {
        Err(Error::Rpc {
            code: RpcError::INTERNAL_ERROR,
            message,
            ..
        }) => message,
        reply => panic!("{method} must be disabled without PPLNS: {reply:?}"),
    })
}

// POOL-01, POOL-02
#[test]
fn solo_pays_subsidy_and_fees_without_persisting_a_pplns_ledger_on_restart() -> TestResult {
    const FEE: u64 = 10_000;
    let mut node = ProcessNode::spawn_with(Kind::BitcoinRs, &options(&[]))?;
    submit_genesis(&mut node)?;
    let disabled = disabled_accounting_errors(&mut node);
    let funding = funding_address()?.to_string();
    node.rpc("generatetoaddress", &json!([COINBASE_MATURITY, funding]))?;
    let (point, prevout) = funding_output(&coinbase_at(&mut node, 1)?)?;
    let spend = signed_spend(point, &prevout, FEE, Sequence::MAX)?;
    let dir = node.stop_keep_datadir()?;

    let script = ScriptBuf::from_hex(PAYEE_SCRIPT)?;
    let address = Address::from_script(&script, Network::Regtest)?.to_string();
    let bind = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let listener = format!("--pool-v1-bind={bind}");
    let args = [
        "--pool-solo",
        address.as_str(),
        listener.as_str(),
        "--pool-share-difficulty=1",
    ];
    let mut solo = ProcessNode::spawn_in_datadir(Kind::BitcoinRs, &options(&args), dir)?;
    solo.rpc("sendrawtransaction", &json!([tx_hex(&spend)]))?;
    let found = mine_solo_job(bind, spend.compute_txid())?;
    assert_eq!(best_hash(&mut solo)?, found.to_string());
    let coinbase = coinbase_at(&mut solo, u64::from(COINBASE_MATURITY) + 1)?;
    let mut payments = coinbase.output.iter().filter(|out| out.value.to_sat() != 0);
    let payment = payments.next().ok_or(TestError::Missing("solo payout"))?;
    assert_eq!(payment.script_pubkey, script);
    assert_eq!(payment.value.to_sat(), REGTEST_SUBSIDY_SATS + FEE);
    assert_eq!(payments.next(), None, "unexpected split of the solo reward");
    assert_eq!(disabled_accounting_errors(&mut solo), disabled);
    let dir = solo.stop_keep_datadir()?;
    assert_no_ledger(dir.path())?;

    let mut restarted = ProcessNode::spawn_in_datadir(Kind::BitcoinRs, &options(&args), dir)?;
    assert_eq!(best_hash(&mut restarted)?, found.to_string());
    assert_eq!(disabled_accounting_errors(&mut restarted), disabled);
    let dir = restarted.stop_keep_datadir()?;
    assert_no_ledger(dir.path())?;
    {
        let path = dir.path().join("node/chainstate");
        assert!(path.is_dir());
        let chainstate = RocksDbStore::open(path)?;
        let mut rows = chainstate.iter_prefix(ColumnFamily::PoolLedger, b"")?;
        assert!(
            rows.next().transpose()?.is_none(),
            "solo wrote a ledger row in chainstate"
        );
    }

    let pool_dir = dir.path().join("pool");
    let pooled_args = [
        "--pool",
        "--pool-datadir",
        pool_dir.to_str().ok_or(TestError::Missing("pool path"))?,
        &listener,
        "--pool-share-difficulty=1",
        "--pool-window-work=100",
        "--pool-reward-script",
        PAYEE_SCRIPT,
    ];
    let mut pooled = ProcessNode::spawn_in_datadir(Kind::BitcoinRs, &options(&pooled_args), dir)?;
    let info = pooled.rpc("getpoolinfo", &json!([]))?;
    assert_eq!(info.str_field("reward_model")?, "PPLNS");
    assert_eq!(info.u64_field("share_count")?, 0);
    assert_eq!(pooled.rpc("getpoolrounds", &json!([1]))?, json!([]));
    assert!(pool_dir.join("ledger").is_dir());
    pooled.stop()?;
    Ok(())
}
