#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

use std::time::Duration;

use bitcoin_rs_e2e::helpers::{funding_address, mine_bare_blocks, spawn_synced_pair};
use bitcoin_rs_e2e::{Error, Kind, ProcessNode, Result, SpawnOptions, ValueExt};
use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _, Value, json};

fn wait_for_peers(node: &mut ProcessNode, label: &'static str, want: u64) -> Result<()> {
    node.wait_for(label, Duration::from_secs(20), |node| {
        let count = node
            .rpc("getconnectioncount", &json!([]))?
            .as_u64()
            .unwrap_or(u64::MAX);
        Ok((count == want || (want > 0 && count > want)).then_some(()))
    })
}

#[test]
fn fresh_node_surfaces_and_ban_list() -> Result<()> {
    let mut node = ProcessNode::spawn(Kind::BitcoinRs)?;

    for (method, expected) in [
        ("ping", Value::new()),
        ("getnodeaddresses", json!([])),
        ("getpeerinfo", json!([])),
        ("getaddednodeinfo", json!([])),
        ("getconnectioncount", json!(0)),
        ("listbanned", json!([])),
    ] {
        assert_eq!(node.rpc(method, &json!([]))?, expected, "{method}");
    }

    assert_eq!(
        node.rpc("setban", &json!(["192.0.2.1", "add", 3600]))?,
        Value::new()
    );
    let banned = node.rpc("listbanned", &json!([]))?;
    let list = banned
        .as_array()
        .ok_or_else(|| Error::Assertion("listbanned not array".into()))?;
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].str_field("address")?, "192.0.2.1/32");
    assert_eq!(list[0].u64_field("ban_duration")?, 3600);

    assert_eq!(node.rpc("clearbanned", &json!([]))?, Value::new());
    assert_eq!(node.rpc("listbanned", &json!([]))?, json!([]));
    node.stop()
}

#[test]
fn node_syncs_and_follows_core_chain() -> Result<()> {
    let (mut core, mut node) = spawn_synced_pair(12)?;

    assert_eq!(node.rpc("getblockcount", &json!([]))?, json!(12));
    assert_eq!(
        node.rpc("getbestblockhash", &json!([]))?,
        core.rpc("getbestblockhash", &json!([]))?
    );
    for height in [1_u64, 6, 12] {
        assert_eq!(
            node.rpc("getblockhash", &json!([height]))?,
            core.rpc("getblockhash", &json!([height]))?,
            "height {height} diverged"
        );
    }

    core.rpc(
        "generatetoaddress",
        &json!([6, bitcoin_rs_e2e::helpers::funding_address()?.to_string()]),
    )?;
    node.wait_block_count(18, Duration::from_secs(90))?;
    assert_eq!(
        node.rpc("getbestblockhash", &json!([]))?,
        core.rpc("getbestblockhash", &json!([]))?
    );
    node.stop()?;
    core.stop()
}

#[test]
fn peer_and_network_introspection() -> Result<()> {
    let (mut core, mut node) = spawn_synced_pair(5)?;

    let peers = node.rpc("getpeerinfo", &json!([]))?;
    let peers = peers
        .as_array()
        .ok_or_else(|| Error::Assertion("getpeerinfo not array".into()))?;
    let expected = format!("127.0.0.1:{}", core.p2p_addr.port());
    let peer = peers
        .iter()
        .find(|row| row.str_field("addr").is_ok_and(|addr| addr == expected))
        .ok_or_else(|| Error::Assertion(format!("no peer dialed to {expected} in {peers:?}")))?;
    assert!(peer.u64_field("conntime")? > 0, "peer conntime: {peer}");
    assert!(
        peer.str_field("subver")?.starts_with("/Satoshi:"),
        "peer subver must echo the connected Core build: {peer}"
    );
    for field in ["synced_blocks", "synced_headers", "presynced_headers"] {
        assert_eq!(
            peer.field(field)?.as_i64(),
            Some(-1),
            "{field} must report unmeasured, not a guess: {peer}"
        );
    }

    let info = node.rpc("getnetworkinfo", &json!([]))?;
    assert!(info.u64_field("connections")? >= 1, "connections: {info}");
    assert_eq!(
        info.str_field("subversion")?,
        concat!("/bitcoin-rs:", env!("CARGO_PKG_VERSION"), "/")
    );
    let core_protocol = core
        .rpc("getnetworkinfo", &json!([]))?
        .u64_field("protocolversion")?;
    assert_eq!(core_protocol, 70016, "pinned Core 31.1 advertises 70016");
    let advertised = info.u64_field("protocolversion")?;
    assert_eq!(
        advertised,
        core_protocol + 1,
        "documented deviation: the BIP434 feature-negotiation threshold, one above Core 31.1's"
    );
    let core_peers = core.rpc("getpeerinfo", &json!([]))?;
    let seen_by_core = core_peers
        .as_array()
        .ok_or_else(|| Error::Assertion("core getpeerinfo not array".into()))?
        .iter()
        .find(|row| {
            row["subver"]
                .as_str()
                .is_some_and(|subver| subver.starts_with("/bitcoin-rs:"))
        })
        .ok_or_else(|| Error::Assertion(format!("core sees no bitcoin-rs peer: {core_peers}")))?;
    assert_eq!(
        seen_by_core.u64_field("version")?,
        advertised,
        "the version message on the wire carries the advertised protocol version"
    );
    let services = info["localservicesnames"]
        .as_array()
        .ok_or_else(|| Error::Assertion("localservicesnames".into()))?;
    for svc in ["NETWORK", "WITNESS"] {
        assert!(services.iter().any(|s| s == svc), "missing {svc}");
    }

    let totals = node.rpc("getnettotals", &json!([]))?;
    assert!(totals.u64_field("totalbytesrecv")? > 0);
    assert!(totals.u64_field("totalbytessent")? > 0);
    node.stop()?;
    core.stop()
}

#[test]
fn connectivity_control_drops_and_restores_the_peer() -> Result<()> {
    let (core, mut node) = spawn_synced_pair(2)?;
    let core_addr = format!("127.0.0.1:{}", core.p2p_addr.port());

    assert_eq!(
        node.rpc("disconnectnode", &json!([core_addr]))?,
        Value::new()
    );
    wait_for_peers(&mut node, "peer disconnect", 0)?;
    assert_eq!(
        node.rpc("addnode", &json!([core_addr, "add"]))?,
        Value::new()
    );
    wait_for_peers(&mut node, "reconnect", 1)?;

    assert_eq!(node.rpc("setnetworkactive", &json!([false]))?, json!(false));
    wait_for_peers(&mut node, "network off", 0)?;
    assert_eq!(
        node.rpc("getnetworkinfo", &json!([]))?
            .get("networkactive")
            .and_then(Value::as_bool),
        Some(false)
    );

    assert_eq!(node.rpc("setnetworkactive", &json!([true]))?, json!(true));
    assert_eq!(
        node.rpc("addnode", &json!([core_addr, "onetry"]))?,
        Value::new()
    );
    wait_for_peers(&mut node, "network on", 1)?;
    node.stop()?;
    core.stop()
}

fn follow_core_tip(
    node: &mut ProcessNode,
    core: &mut ProcessNode,
    operation: &'static str,
    (height, hash): (u64, &str),
) -> Result<()> {
    let addr = core.p2p_addr.to_string();
    node.rpc("addnode", &json!([addr, "onetry"]))?;
    node.wait_for_detail(operation, Duration::from_secs(60), |node, detail| {
        let info = node.rpc("getblockchaininfo", &json!([]))?;
        let blocks = info.u64_field("blocks")?;
        let headers = info.u64_field("headers")?;
        let tip = info.str_field("bestblockhash")?;
        if blocks == height && tip == hash {
            let reference = core.rpc("getblockchaininfo", &json!([]))?;
            assert_eq!(
                reference.u64_field("blocks")?,
                height,
                "{operation}: Core height"
            );
            assert_eq!(
                reference.str_field("bestblockhash")?,
                hash,
                "{operation}: Core tip"
            );
            return Ok(Some(()));
        }

        let peers = node.rpc("getpeerinfo", &json!([]))?;
        let peer = peers.as_array().and_then(|rows| {
            rows.iter()
                .find(|row| row["addr"].as_str() == Some(addr.as_str()))
        });
        let received = peer.and_then(|row| row.get("bytesrecv_per_msg"));
        let stage = if blocks == height {
            "same height, wrong branch"
        } else if headers >= height {
            "winning height known, waiting for durable head"
        } else if peer.is_none() {
            "waiting for Core connection"
        } else if received
            .is_some_and(|msgs| msgs.get("headers").is_some() || msgs.get("inv").is_some())
        {
            "announcement received, waiting for winning headers"
        } else {
            "connected, waiting for announcement"
        };
        *detail = format!(
            "{stage}: peer={addr}, received={received:?}, headers={headers}, \
             applied={blocks}:{tip}, expected={height}:{hash}"
        );
        Ok(None)
    })
}

const FILTER_INDEX: &str = "basic block filter index";

fn split_and_rejoin(
    core_filter: &str,
    node_filter: &str,
) -> Result<(ProcessNode, ProcessNode, Value)> {
    let mut core = ProcessNode::spawn_with(
        Kind::Core,
        &SpawnOptions {
            extra_args: &[core_filter],
            ..SpawnOptions::default()
        },
    )?;
    core.rpc("setmocktime", &json!([0]))?;
    let mut node = ProcessNode::spawn_with(
        Kind::BitcoinRs,
        &SpawnOptions {
            extra_args: &[node_filter],
            ..SpawnOptions::default()
        },
    )?;

    let address = funding_address()?.to_string();
    let common = core.rpc("generatetoaddress", &json!([1, address]))?;
    let ancestor = common[0].as_str().expect("Core mined the common ancestor");
    follow_core_tip(&mut node, &mut core, "common ancestor", (1, ancestor))?;
    assert_eq!(node.rpc("setnetworkactive", &json!([false]))?, json!(false));
    node.wait_for_detail("split", Duration::from_secs(20), |node, detail| {
        let local = node.rpc("getconnectioncount", &json!([]))?;
        let remote = core.rpc("getconnectioncount", &json!([]))?;
        *detail = format!("waiting for disconnect: bitcoin-rs={local}, Core={remote}");
        Ok((local.as_u64() == Some(0) && remote.as_u64() == Some(0)).then_some(()))
    })?;

    let losing = mine_bare_blocks(&mut node, 10)?;
    let mined = core.rpc("generatetoaddress", &json!([20, address]))?;
    let winning = mined.as_array().expect("Core mining hashes");
    assert_eq!(winning.len(), 20);
    assert_ne!(
        winning[0],
        losing[0].as_str(),
        "branches must diverge at height 2"
    );
    let winner = winning[19].as_str().expect("Core winning hash");
    assert_eq!(node.rpc("getblockcount", &json!([]))?, json!(11));
    assert_eq!(
        node.rpc("getbestblockhash", &json!([]))?,
        losing[9].as_str()
    );
    assert_eq!(core.rpc("getblockcount", &json!([]))?, json!(21));
    assert_eq!(core.rpc("getbestblockhash", &json!([]))?, winner);

    assert_eq!(node.rpc("setnetworkactive", &json!([true]))?, json!(true));
    follow_core_tip(&mut node, &mut core, "rejoin", (21, winner))?;

    Ok((core, node, mined))
}

// SYNC-04
#[test]
fn split_rejoin_adopts_core_winner_and_indexes_its_basic_filters() -> Result<()> {
    let (mut core, mut node, mined) =
        split_and_rejoin("-blockfilterindex=1", "--blockfilterindex=true")?;
    let winning = mined.as_array().expect("Core mining hashes");
    let winner = winning[19].as_str().expect("Core winning hash");
    for (label, participant) in [
        ("bitcoin-rs filter watermark", &mut node),
        ("Core filter watermark", &mut core),
    ] {
        participant.wait_for_detail(label, Duration::from_secs(60), |peer, detail| {
            let info = peer.rpc("getindexinfo", &json!([FILTER_INDEX]))?;
            let tip = peer.rpc("getbestblockhash", &json!([]))?;
            *detail = format!("applied={tip}, expected=21:{winner}, index={info}");
            let ready = info.get(FILTER_INDEX).is_some_and(|row| {
                row["synced"].as_bool() == Some(true)
                    && row["best_block_height"].as_u64() == Some(21)
            });
            Ok((ready && tip == winner).then_some(()))
        })?;
    }
    for hash in winning.iter() {
        let params = json!([hash, "basic"]);
        let expected = core.rpc("getblockfilter", &params)?;
        let actual = node.rpc("getblockfilter", &params)?;
        for field in ["filter", "header"] {
            assert_eq!(
                actual.str_field(field)?,
                expected.str_field(field)?,
                "{field} for {hash}"
            );
        }
    }
    node.stop()?;
    core.stop()
}

// SYNC-04
#[test]
fn split_rejoin_adopts_core_winner_without_enabling_filters() -> Result<()> {
    let (mut core, mut node, mined) =
        split_and_rejoin("-blockfilterindex=0", "--blockfilterindex=false")?;
    let winner = mined[19].as_str().expect("Core winning hash");
    for (label, participant) in [("bitcoin-rs", &mut node), ("Core", &mut core)] {
        assert_eq!(
            participant.rpc("getindexinfo", &json!([FILTER_INDEX]))?,
            json!({}),
            "{label}"
        );
        let error = participant
            .rpc("getblockfilter", &json!([winner, "basic"]))
            .expect_err("disabled index must not serve a filter");
        assert!(
            matches!(error, Error::Rpc { code: -1, .. }),
            "{label}: {error}"
        );
    }
    node.stop()?;
    core.stop()
}
