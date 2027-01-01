#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]

use std::time::Duration;

use bitcoin_rs_e2e::helpers::spawn_synced_pair;
use bitcoin_rs_e2e::{Error, Kind, ProcessNode, Result, ValueExt};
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

#[test]
fn node_catches_up_after_network_reactivation_without_further_mining() -> Result<()> {
    let (mut core, mut node) = spawn_synced_pair(2)?;
    let core_addr = format!("127.0.0.1:{}", core.p2p_addr.port());
    let old_tip = node.rpc("getbestblockhash", &json!([]))?;
    assert_eq!(old_tip, core.rpc("getbestblockhash", &json!([]))?);

    assert_eq!(node.rpc("setnetworkactive", &json!([false]))?, json!(false));
    wait_for_peers(&mut node, "network off before catch-up", 0)?;

    core.rpc(
        "generatetoaddress",
        &json!([2, bitcoin_rs_e2e::helpers::funding_address()?.to_string()]),
    )?;
    let core_tip = core.rpc("getbestblockhash", &json!([]))?;
    assert_eq!(node.rpc("getbestblockhash", &json!([]))?, old_tip);

    assert_eq!(node.rpc("setnetworkactive", &json!([true]))?, json!(true));
    assert_eq!(
        node.rpc("addnode", &json!([core_addr, "onetry"]))?,
        Value::new()
    );
    wait_for_peers(&mut node, "catch-up reconnect", 1)?;
    node.wait_block_count(4, Duration::from_secs(90))?;
    assert_eq!(node.rpc("getbestblockhash", &json!([]))?, core_tip);

    core.rpc(
        "generatetoaddress",
        &json!([1, bitcoin_rs_e2e::helpers::funding_address()?.to_string()]),
    )?;
    node.wait_block_count(5, Duration::from_secs(90))?;
    let tip_at_5 = core.rpc("getbestblockhash", &json!([]))?;
    assert_eq!(node.rpc("getbestblockhash", &json!([]))?, tip_at_5);

    assert_eq!(node.rpc("setnetworkactive", &json!([false]))?, json!(false));
    wait_for_peers(&mut node, "network off again", 0)?;
    core.rpc(
        "generatetoaddress",
        &json!([1, bitcoin_rs_e2e::helpers::funding_address()?.to_string()]),
    )?;
    assert_eq!(node.rpc("getbestblockhash", &json!([]))?, tip_at_5);
    assert_eq!(node.rpc("getblockcount", &json!([]))?, json!(5));
    node.stop()?;
    core.stop()
}
