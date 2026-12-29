#![allow(clippy::expect_used)]
use bitcoin_rs_e2e::helpers::{mine_bare_blocks, submit_genesis};
use bitcoin_rs_e2e::{Error, Kind, ProcessNode, Result, SpawnOptions};
use sonic_rs::{JsonContainerTrait as _, JsonValueTrait as _, json};
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use std::{env, thread};

fn record(backend: &str, step: &str) -> Result<()> {
    if let Some(dir) = env::var_os("OVERLAY_RESULTS") {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(PathBuf::from(dir).join(backend))?;
        writeln!(file, "{step}")?;
    }
    Ok(())
}

fn setting(name: &str) -> Result<String> {
    env::var(name).map_err(|_| {
        Error::Assertion(format!(
            "required external backend setting {name} is absent"
        ))
    })
}
fn service(node: &mut ProcessNode, suffix: &'static str) -> Result<String> {
    node.wait_for(
        "overlay service address",
        Duration::from_secs(180),
        |node| {
            let info = node.rpc("getnetworkinfo", &json!([]))?;
            Ok(info["localaddresses"].as_array().and_then(|rows| {
                rows.iter().find_map(|row| {
                    let address = row["address"].as_str()?;
                    address
                        .ends_with(suffix)
                        .then(|| format!("{address}:{}", row["port"]))
                })
            }))
        },
    )
}
fn ready(node: &mut ProcessNode, backend: &str, expected: Option<&str>) -> Result<()> {
    let network = if backend == "tor" { "onion" } else { "i2p" };
    node.wait_for(
        "overlay Bitcoin handshake",
        Duration::from_secs(180),
        |node| {
            let peers = node.rpc("getpeerinfo", &json!([]))?;
            let peers = peers.as_array().expect("peer list");
            if backend == "i2pd" && peers.len() != 1 {
                return Ok(None);
            }
            let connected = peers.iter().any(|peer| {
                peer["network"] == network
                    && (backend != "i2pd" || peer["inbound"].as_bool() == Some(expected.is_none()))
                    && peer["version"]
                        .as_u64()
                        .is_some_and(|version| version >= 70016)
                    && expected.is_none_or(|expected| peer["addr"] == expected)
                    && peer["bytesrecv"].as_u64().is_some_and(|bytes| bytes > 0)
                    && peer["bytessent"].as_u64().is_some_and(|bytes| bytes > 0)
            });
            Ok(connected.then_some(()))
        },
    )
}

fn initial_connection(
    client: &mut ProcessNode,
    server: &mut ProcessNode,
    backend: &str,
    address: &str,
) -> Result<()> {
    if backend == "i2pd" {
        record(backend, "initial_service")?;
        let info = client.rpc("getnetworkinfo", &json!([]))?;
        let networks = info["networks"].as_array().expect("networks");
        assert!(
            networks.iter().any(|row| {
                row["name"] == "i2p"
                    && row["limited"] == false
                    && row["reachable"] == true
                    && row["proxy"] == "127.0.0.1:31202"
            }),
            "private sender gateway not configured"
        );
        record(backend, "sender_gateway_configured")?;
    }
    client.rpc("addnode", &json!([address, "add"]))?;
    if backend == "i2pd" {
        record(backend, "initial_dial_requested")?;
    }
    ready(client, backend, Some(address))?;
    if backend == "i2pd" {
        record(backend, "initial_outbound")?;
        client.rpc("addnode", &json!([address, "remove"]))?;
        assert_eq!(client.rpc("getaddednodeinfo", &json!([]))?, json!([]));
    }
    ready(server, backend, None)
}

fn exchange(
    sender: &mut ProcessNode,
    receiver: &mut ProcessNode,
    count: u32,
    height: u64,
) -> Result<()> {
    let hashes = mine_bare_blocks(sender, count)?;
    let tip = hashes.last().expect("nonempty mined chain");
    receiver.wait_block_count(height, Duration::from_secs(180))?;
    assert_eq!(receiver.rpc("getbestblockhash", &json!([]))?, json!(tip));
    for hash in hashes {
        assert_eq!(
            receiver.rpc("getblockheader", &json!([hash, false]))?,
            sender.rpc("getblockheader", &json!([hash, false]))?
        );
        assert_eq!(
            receiver.rpc("getblock", &json!([hash, 0]))?,
            sender.rpc("getblock", &json!([hash, 0]))?
        );
    }
    Ok(())
}
fn delivered(
    (sender, receiver): (&mut ProcessNode, &mut ProcessNode),
    height: u64,
    backend: &str,
    direction: &str,
) -> Result<()> {
    let hashes = mine_bare_blocks(sender, 1)?;
    let hash = hashes.last().expect("one mined block");
    let header = sender.rpc("getblockheader", &json!([hash, false]))?;
    let block = sender.rpc("getblock", &json!([hash, 0]))?;
    let raw = block.as_str().expect("raw block");
    let prefix = header.as_str().expect("raw header");
    assert_eq!(prefix.len(), 160);
    assert!(raw.len() > prefix.len() && raw.starts_with(prefix));
    let deadline = Instant::now() + Duration::from_secs(180);
    receiver.wait_for("post-restart header", Duration::from_secs(180), |node| {
        Ok((node.rpc("getblockheader", &json!([hash, false]))? == header).then_some(()))
    })?;
    record(backend, &format!("{direction}_header"))?;
    receiver.wait_block_count(height, deadline.saturating_duration_since(Instant::now()))?;
    assert_eq!(receiver.rpc("getbestblockhash", &json!([]))?, json!(hash));
    assert_eq!(receiver.rpc("getblock", &json!([hash, 0]))?, block);
    record(backend, &format!("{direction}_block"))
}

fn redial_private(client: &mut ProcessNode, address: &str, stopped: Instant) -> Result<()> {
    let millis: u64 = setting("OVERLAY_REDIAL_MS")?
        .parse()
        .map_err(|_| Error::Assertion("invalid private redial offset".into()))?;
    if millis != 150_000 {
        return Err(Error::Assertion(
            "private redial requires the paired 150000 ms offset".into(),
        ));
    }
    let offset = Duration::from_millis(millis);
    record("i2pd", "redial_wait")?;
    thread::sleep(offset.saturating_sub(stopped.elapsed()));
    assert_eq!(
        client.rpc("getpeerinfo", &json!([]))?,
        json!([]),
        "unexpected early readmission"
    );
    let elapsed = stopped.elapsed();
    record("i2pd", &format!("elapsed_ms={}", elapsed.as_millis()))?;
    assert!(
        elapsed <= offset + Duration::from_secs(1),
        "missed paired redial"
    );
    client.rpc("addnode", &json!([address, "onetry"]))?;
    record("i2pd", "redial_requested")
}

fn disconnect_stale_peer(client: &mut ProcessNode, id: u64) -> Result<()> {
    match client.rpc("disconnectnode", &json!(["", id])) {
        Ok(_) | Err(Error::Rpc { code: -5, .. }) => {}
        Err(error) => return Err(error),
    }
    client.wait_for("stale I2P peer removed", Duration::from_secs(30), |node| {
        let peers = node.rpc("getpeerinfo", &json!([]))?;
        Ok((peers == json!([])).then_some(()))
    })
}

fn roundtrip(backend: &'static str, server_config: &str, client_config: &str) -> Result<()> {
    let (network, suffix) = if backend == "tor" {
        ("onion", ".onion")
    } else {
        ("i2p", ".b32.i2p")
    };
    record(backend, "started")?;
    let private = backend == "i2pd";
    let options = SpawnOptions {
        toml_extra: server_config,
        ..SpawnOptions::default()
    };
    let mut server = ProcessNode::spawn_with(Kind::BitcoinRs, &options)?;
    let mut client = ProcessNode::spawn_with(
        Kind::BitcoinRs,
        &SpawnOptions {
            toml_extra: client_config,
            ..SpawnOptions::default()
        },
    )?;
    submit_genesis(&mut server)?;
    submit_genesis(&mut client)?;
    let checkpoint = |step: &str| {
        if private {
            record(backend, step)
        } else {
            Ok(())
        }
    };
    checkpoint("initial_nodes_ready")?;
    let address = service(&mut server, suffix)?;
    initial_connection(&mut client, &mut server, backend, &address)?;
    checkpoint("initial_connected")?;
    exchange(&mut server, &mut client, 3, 3)?;
    checkpoint("initial_forward")?;
    let peers = server.rpc("getpeerinfo", &json!([]))?;
    let remote = peers[0]["addr"].as_str().expect("remote identity");
    if network == "onion" {
        assert!(remote.starts_with("tor-inbound-"), "{remote}");
    } else {
        assert!(remote.contains(".b32.i2p:"), "{remote}");
    }
    exchange(&mut client, &mut server, 2, 5)?;
    checkpoint("initial_reverse")?;
    let info = client.rpc("getnetworkinfo", &json!([]))?;
    for row in info["networks"].as_array().expect("networks") {
        if row["name"] == "ipv4" || row["name"] == "ipv6" {
            assert_eq!(row["limited"], true);
            assert_eq!(row["reachable"], false);
        }
    }
    let stale_id = if private {
        let peers = client.rpc("getpeerinfo", &json!([]))?;
        assert_eq!(peers.as_array().expect("peer list").len(), 1);
        assert!(
            peers[0]["addr"] == address.as_str(),
            "unexpected private peer"
        );
        let id = peers[0]["id"].as_u64().expect("initial peer id");
        record(backend, "receiver_stopping")?;
        Some(id)
    } else {
        client.rpc("setnetworkactive", &json!([false]))?;
        None
    };
    let datadir = server.stop_keep_datadir()?;
    let stopped = Instant::now();
    if let Some(id) = stale_id {
        record(backend, "receiver_stopped")?;
        disconnect_stale_peer(&mut client, id)?;
        record(backend, "sender_disconnected")?;
    }
    let mut server = ProcessNode::spawn_in_datadir(Kind::BitcoinRs, &options, datadir)?;
    checkpoint("receiver_restarted")?;
    assert_eq!(
        service(&mut server, suffix)?,
        address,
        "application identity must survive restart"
    );
    record(backend, "same_receiver")?;
    if private {
        redial_private(&mut client, &address, stopped)?;
    } else {
        client.rpc("setnetworkactive", &json!([true]))?;
    }
    ready(&mut client, backend, Some(&address))?;
    checkpoint("post_restart_outbound")?;
    ready(&mut server, backend, None)?;
    record(backend, "connected")?;
    delivered((&mut server, &mut client), 6, backend, "forward")?;
    delivered((&mut client, &mut server), 7, backend, "reverse")?;
    client.stop()?;
    server.stop()?;
    record(backend, "complete")
}

#[test]
#[ignore = "requires an external Tor SOCKS/control service; run the overlay interoperability workflow"]
fn tor_bitcoin_exchange_and_service_identity_restart() -> Result<()> {
    let proxy = setting("OVERLAY_TOR_PROXY")?;
    let control = setting("OVERLAY_TOR_CONTROL")?;
    let cookie = setting("OVERLAY_TOR_COOKIE")?;
    let client = format!("onlynet = [\"onion\"]\nonion_proxy = {proxy:?}\n");
    let server = format!("{client}tor_control = {control:?}\ntor_cookie = {cookie:?}\n");
    roundtrip("tor", &server, &client)
}

#[test]
#[ignore = "requires pinned ivnpd with a working SAM bridge; run the overlay interoperability workflow"]
fn ivnp_bitcoin_exchange_and_destination_identity_restart() -> Result<()> {
    let sam = setting("OVERLAY_IVNP_SAM")?;
    let client = format!("onlynet = [\"i2p\"]\ni2p_sam = {sam:?}\n");
    let server = format!("{client}i2p_accept = true\n");
    roundtrip("ivnp", &server, &client)
}

#[test]
#[ignore = "requires the private netid-77 i2pd mesh owned by overlay-interop.py"]
fn private_i2pd_same_destination_restart() -> Result<()> {
    let receiver = setting("OVERLAY_I2PD_RECEIVER")?;
    let sender = setting("OVERLAY_I2PD_SENDER")?;
    assert_eq!(receiver, "127.0.0.1:31201");
    assert_eq!(sender, "127.0.0.1:31202");
    let server = format!("onlynet = [\"i2p\"]\ni2p_sam = {receiver:?}\ni2p_accept = true\n");
    let client = format!("onlynet = [\"i2p\"]\ni2p_sam = {sender:?}\nv2_transport = false\n");
    roundtrip("i2pd", &server, &client)
}
