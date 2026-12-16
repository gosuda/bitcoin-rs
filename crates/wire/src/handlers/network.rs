use alloc::sync::Arc;

use core::str::FromStr;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::hex::DisplayHex;
use bitcoin_rs_consensus::primitives::{BlockHash, Hash256, Network, unix_time_secs};
use bitcoin_rs_p2p::dispatch::BlockFetchError;
use bitcoin_rs_p2p::{BannedSubnet, IpSubnet};
use sonic_rs::{JsonValueTrait, Value};

use crate::context::Context;
use crate::convert::{i64_saturated, sat_to_btc, typed_to_sonic, typed_to_sonic_omitting_nulls};
use crate::error::RpcError;
use crate::handlers::{
    ensure_no_params, optional_bool, params_array, required_str, wrong_type_plain,
};
use corepc_types::v31::{self, ConnectionType, GetNetworkInfoNetwork, TransportProtocolType};

const DEFAULT_BAN_TIME_SECS: u64 = 24 * 60 * 60;

fn parse_setban_target(raw: &str) -> Result<IpSubnet, RpcError> {
    if let Ok(subnet) = IpSubnet::from_str(raw) {
        return Ok(subnet);
    }

    if let Ok(socket) = SocketAddr::from_str(raw) {
        return Ok(IpSubnet::from_ip(socket.ip()));
    }

    if let Ok(ip) = IpAddr::from_str(raw) {
        return Ok(IpSubnet::from_ip(ip));
    }

    Err(RpcError::InvalidParams(
        "subnet must be IP, IP/prefix, or host:port",
    ))
}

fn epoch_seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map_or(0, |duration| duration.as_secs())
}

fn ban_until_absolute(now: SystemTime, bantime: u64) -> Result<SystemTime, RpcError> {
    if bantime < epoch_seconds(now) {
        return Err(RpcError::InvalidParameter(
            "Error: Absolute timestamp is in the past".to_owned(),
        ));
    }
    UNIX_EPOCH
        .checked_add(Duration::from_secs(bantime))
        .ok_or_else(|| {
            RpcError::InvalidParameter("bantime exceeds supported timestamp range".to_owned())
        })
}

fn ban_until_relative(now: SystemTime, bantime: u64) -> Result<SystemTime, RpcError> {
    let duration = if bantime == 0 {
        Duration::from_secs(DEFAULT_BAN_TIME_SECS)
    } else {
        Duration::from_secs(bantime)
    };
    now.checked_add(duration).ok_or_else(|| {
        RpcError::InvalidParameter("bantime exceeds supported timestamp range".to_owned())
    })
}

fn optional_u64(params: &Value, index: usize, default: u64) -> Result<u64, RpcError> {
    if params.is_null() {
        return Ok(default);
    }
    let array = params_array(params)?;
    let Some(value) = array.get(index) else {
        return Ok(default);
    };
    if value.is_null() {
        return Ok(default);
    }
    if !value.is_number() {
        return Err(wrong_type_plain(value, "number"));
    }
    value
        .as_u64()
        .ok_or_else(|| RpcError::InvalidParameter("value is out of range".to_owned()))
}

pub(crate) fn getnetworkinfo(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let peers = ctx.network.peer_table.infos();
    let total = peers.len();
    let inbound = peers.iter().filter(|p| p.inbound).count();
    let outbound = total.saturating_sub(inbound);
    let network_active = ctx.network.p2p.network_active();
    let states = ctx.network.p2p.network_states();
    let networks = states
        .iter()
        .map(|state| GetNetworkInfoNetwork {
            name: state.network.name().to_owned(),
            limited: !state.allowed,
            reachable: state.allowed
                && network_active
                && match state.network {
                    bitcoin_rs_p2p::PeerNetwork::Ipv4 | bitcoin_rs_p2p::PeerNetwork::Ipv6 => {
                        state.proxy.is_none() || state.operational
                    }
                    bitcoin_rs_p2p::PeerNetwork::Onion | bitcoin_rs_p2p::PeerNetwork::I2p => {
                        state.proxy.is_some()
                    }
                },
            proxy: state
                .proxy
                .map_or_else(String::new, |socket| socket.to_string()),
            proxy_randomize_credentials: state.proxy.is_some()
                && state.network != bitcoin_rs_p2p::PeerNetwork::I2p
                && ctx.network.p2p.proxy_randomize_credentials(),
        })
        .collect::<Vec<_>>();
    let mut local_services =
        ctx.network.local_services & !bitcoin::p2p::ServiceFlags::COMPACT_FILTERS.to_u64();
    if ctx
        .indexes
        .compact_filters
        .as_ref()
        .is_some_and(|index| index.filter_index_info().is_ok_and(|info| info.synced))
    {
        local_services |= bitcoin::p2p::ServiceFlags::COMPACT_FILTERS.to_u64();
    }
    let (relay_fee, incremental_fee) = {
        let pool = ctx.mempool.gateway.read();
        (
            sat_to_btc(pool.min_relay_fee_sat_per_kvb()),
            sat_to_btc(pool.policy_snapshot().incremental_relay_fee_sat_per_kvb),
        )
    };
    typed_to_sonic(&v31::GetNetworkInfo {
        version: usize::try_from(bitcoin_rs_consensus::primitives::client_version())
            .unwrap_or(usize::MAX),
        subversion: ctx.network.user_agent.clone(),
        protocol_version: usize::try_from(bitcoin_rs_p2p::wire::PROTOCOL_VERSION)
            .unwrap_or(usize::MAX),
        local_services: format!("{local_services:016x}"),
        local_services_names: bitcoin_rs_p2p::service_flag_names(local_services)
            .into_iter()
            .map(str::to_owned)
            .collect(),
        local_relay: ctx.network.p2p.local_relay(),
        time_offset: isize::try_from(median_time_offset(&peers)).unwrap_or(0),
        connections: total,
        connections_in: inbound,
        connections_out: outbound,
        network_active,
        networks,
        relay_fee,
        incremental_fee,
        local_addresses: {
            let mut seen: HashSet<bitcoin_rs_p2p::PeerEndpoint> = HashSet::new();
            let mut addresses: Vec<corepc_types::v17::GetNetworkInfoAddress> = states
                .iter()
                .filter_map(|state| state.local_address)
                .map(|endpoint| {
                    seen.insert(endpoint);
                    corepc_types::v17::GetNetworkInfoAddress {
                        address: endpoint.address().to_string(),
                        port: endpoint.port(),
                        score: 1,
                    }
                })
                .collect();
            for endpoint in ctx.network.p2p.overlay_addresses() {
                if !matches!(
                    endpoint.address().network(),
                    bitcoin_rs_p2p::PeerNetwork::Onion | bitcoin_rs_p2p::PeerNetwork::I2p
                ) || !seen.insert(endpoint)
                {
                    continue;
                }
                addresses.push(corepc_types::v17::GetNetworkInfoAddress {
                    address: endpoint.host().to_string(),
                    port: endpoint.port(),
                    score: 0,
                });
            }
            addresses
        },
        warnings: Vec::new(),
    })
}

const MIN_TIME_OFFSET_SAMPLES: usize = 5;

fn median_time_offset(peers: &[bitcoin_rs_p2p::PeerInfo]) -> i64 {
    let mut offsets: Vec<i64> = peers
        .iter()
        .filter(|peer| !peer.inbound)
        .map(|peer| peer.time_offset)
        .collect();
    if offsets.len() < MIN_TIME_OFFSET_SAMPLES {
        return 0;
    }
    offsets.sort_unstable();
    offsets.get(offsets.len() / 2).copied().unwrap_or(0)
}

pub(crate) fn getpeerinfo(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let sessions = ctx.network.peer_table.sessions();
    let rows = sessions
        .iter()
        .filter_map(|session| session.info.as_ref().map(|info| (session, info)))
        .map(|(session, peer)| {
            let minimum_fee_filter = sat_to_btc(
                ctx.network
                    .peer_table
                    .transaction_fee_filter(session.lease.source(session.endpoint)),
            );
            peer_info_wire(session, peer, minimum_fee_filter)
        })
        .collect::<Vec<_>>();
    typed_to_sonic_omitting_nulls(&rows)
}

#[derive(serde::Serialize)]
struct Bip152Flags {
    bip152_hb_to: bool,
    bip152_hb_from: bool,
}

#[derive(serde::Serialize)]
struct PeerInfoWire {
    id: u64,
    #[serde(rename = "addr")]
    address: String,
    #[serde(rename = "addrbind")]
    address_bind: Option<String>,
    #[serde(rename = "addrlocal")]
    address_local: Option<String>,
    network: String,
    mapped_as: Option<u32>,
    services: String,
    #[serde(rename = "servicesnames")]
    services_names: Vec<String>,
    #[serde(rename = "relaytxes")]
    relay_transactions: bool,
    #[serde(rename = "lastsend")]
    last_send: i64,
    #[serde(rename = "lastrecv")]
    last_received: i64,
    last_transaction: i64,
    last_block: i64,
    #[serde(rename = "bytessent")]
    bytes_sent: u64,
    #[serde(rename = "bytesrecv")]
    bytes_received: u64,
    #[serde(rename = "conntime")]
    connection_time: i64,
    #[serde(rename = "timeoffset")]
    time_offset: i64,
    #[serde(rename = "pingtime")]
    ping_time: Option<f64>,
    #[serde(rename = "minping")]
    minimum_ping: Option<f64>,
    #[serde(rename = "pingwait")]
    ping_wait: Option<f64>,
    version: u32,
    #[serde(rename = "subver")]
    subversion: String,
    inbound: bool,
    #[serde(flatten)]
    bip152: Bip152Flags,
    #[serde(rename = "startingheight")]
    starting_height: Option<i64>,
    presynced_headers: Option<i64>,
    synced_headers: Option<i64>,
    synced_blocks: Option<i64>,
    inflight: Option<Vec<u64>>,
    #[serde(rename = "addr_relay_enabled")]
    addresses_relay_enabled: Option<bool>,
    #[serde(rename = "addr_processed")]
    addresses_processed: Option<usize>,
    #[serde(rename = "addr_rate_limited")]
    addresses_rate_limited: Option<usize>,
    permissions: Vec<String>,
    #[serde(rename = "minfeefilter")]
    minimum_fee_filter: f64,
    #[serde(rename = "bytessent_per_msg")]
    bytes_sent_per_message: std::collections::BTreeMap<String, u64>,
    #[serde(rename = "bytesrecv_per_msg")]
    bytes_received_per_message: std::collections::BTreeMap<String, u64>,
    inv_to_send: u64,
    last_inv_sequence: u64,
    connection_type: Option<ConnectionType>,
    transport_protocol_type: TransportProtocolType,
    session_id: String,
}

/// The per-message byte maps of one `getpeerinfo` row: wire-frame totals per
/// command with zero buckets omitted, as Core renders them.
fn per_message_map(entries: Vec<(&'static str, u64)>) -> std::collections::BTreeMap<String, u64> {
    entries
        .into_iter()
        .map(|(command, bytes)| (command.to_owned(), bytes))
        .collect()
}

fn peer_info_wire(
    session: &bitcoin_rs_p2p::PeerSession,
    peer: &bitcoin_rs_p2p::PeerInfo,
    minimum_fee_filter: f64,
) -> PeerInfoWire {
    PeerInfoWire {
        id: session.lease.node_id(),
        address: peer.addr.to_string(),
        address_bind: Some(peer.addr_bind.to_string()),
        address_local: None,
        network: peer.network.as_str().to_owned(),
        mapped_as: None,
        services: format!("{:016x}", peer.services),
        services_names: peer
            .services_names()
            .into_iter()
            .map(str::to_owned)
            .collect(),
        relay_transactions: peer.relay_transactions
            && session.lease.role() == bitcoin_rs_p2p::PeerRole::FullRelay,
        last_send: i64::try_from(peer.counters.last_send()).unwrap_or(i64::MAX),
        last_received: i64::try_from(peer.counters.last_recv()).unwrap_or(i64::MAX),
        last_transaction: 0,
        last_block: 0,
        bytes_sent: peer.counters.bytes_sent(),
        bytes_received: peer.counters.bytes_recv(),
        connection_time: i64_saturated(peer.conn_time),
        time_offset: peer.time_offset,
        ping_time: None,
        minimum_ping: None,
        ping_wait: None,
        version: peer.version,
        subversion: peer.user_agent.clone(),
        inbound: peer.inbound,
        bip152: Bip152Flags {
            bip152_hb_to: session.bip152_hb_to,
            bip152_hb_from: session.bip152_hb_from,
        },
        starting_height: None,
        presynced_headers: Some(-1),
        synced_headers: Some(-1),
        synced_blocks: Some(-1),
        inflight: Some(Vec::new()),
        addresses_relay_enabled: None,
        addresses_processed: None,
        addresses_rate_limited: None,
        permissions: if session.lease.is_no_ban() {
            vec!["noban".to_owned()]
        } else {
            Vec::new()
        },
        minimum_fee_filter,
        bytes_sent_per_message: per_message_map(peer.counters.sent_per_message()),
        bytes_received_per_message: per_message_map(peer.counters.recv_per_message()),
        inv_to_send: 0,
        last_inv_sequence: 0,
        connection_type: match session.lease.addconnection_kind() {
            Some(kind) => Some(match kind {
                bitcoin_rs_p2p::AddConnectionKind::OutboundFullRelay => {
                    ConnectionType::OutboundFullRelay
                }
                bitcoin_rs_p2p::AddConnectionKind::BlockRelayOnly => ConnectionType::BlockRelayOnly,
                bitcoin_rs_p2p::AddConnectionKind::AddrFetch => ConnectionType::AddrFetch,
                bitcoin_rs_p2p::AddConnectionKind::Feeler => ConnectionType::Feeler,
            }),
            None => Some(if session.lease.is_inbound() {
                ConnectionType::Inbound
            } else if session.lease.is_manual() {
                ConnectionType::Manual
            } else {
                match session.lease.role() {
                    bitcoin_rs_p2p::PeerRole::BlockRelayOnly => ConnectionType::BlockRelayOnly,
                    bitcoin_rs_p2p::PeerRole::FullRelay => ConnectionType::OutboundFullRelay,
                }
            }),
        },
        transport_protocol_type: match peer.transport {
            bitcoin_rs_p2p::TransportProtocol::V1 => TransportProtocolType::V1,
            bitcoin_rs_p2p::TransportProtocol::V2 { .. } => TransportProtocolType::V2,
        },
        session_id: match peer.transport {
            bitcoin_rs_p2p::TransportProtocol::V1 => String::new(),
            bitcoin_rs_p2p::TransportProtocol::V2 { session_id } => {
                session_id.to_lower_hex_string()
            }
        },
    }
}

pub(crate) fn getaddednodeinfo(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 1)?;
    let array = params_array(params)?;
    let node = array
        .first()
        .filter(|value| !value.is_null())
        .map(|_| required_str(params, 0, "node is required"))
        .transpose()?;
    let wanted = node.map(|node| {
        node.parse::<bitcoin_rs_p2p::PeerEndpoint>()
            .ok()
            .map(bitcoin_rs_p2p::PeerEndpoint::to_canonical)
    });
    let sessions = ctx.network.peer_table.sessions();
    let mut entries = Vec::new();
    for record in ctx.network.p2p.added_nodes() {
        let canonical = record.endpoint.to_canonical();
        let name_matches = node.is_some_and(|node| node == record.name.as_str());
        if !name_matches && wanted.is_some_and(|wanted| wanted != Some(canonical)) {
            continue;
        }
        let addresses = sessions
            .iter()
            .filter_map(|session| {
                let endpoint = session.endpoint?;
                (!session.lease.is_cancelled() && endpoint.to_canonical() == canonical).then(|| {
                    v31::AddedNodeAddress {
                        address: endpoint.to_string(),
                        connected: if session.lease.is_inbound() {
                            "inbound"
                        } else {
                            "outbound"
                        }
                        .to_owned(),
                    }
                })
            })
            .collect::<Vec<_>>();
        entries.push(v31::AddedNode {
            added_node: record.name.clone(),
            connected: !addresses.is_empty(),
            addresses,
        });
    }
    if node.is_some() && entries.is_empty() {
        return Err(RpcError::ClientNodeNotAdded(
            "Error: Node has not been added.",
        ));
    }
    typed_to_sonic(&v31::GetAddedNodeInfo(entries))
}

pub(crate) fn listbanned(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let banned = ctx.network.p2p.banned();
    let now = unix_time_secs();
    let entries = banned
        .iter()
        .map(|entry| {
            let banned_until = entry.banned_until.map_or(0, epoch_seconds);
            let ban_created = epoch_seconds(entry.ban_created);
            v31::Banned {
                address: entry.subnet.to_string(),
                ban_created: u32::try_from(ban_created).unwrap_or(u32::MAX),
                banned_until: u32::try_from(banned_until).unwrap_or(u32::MAX),
                ban_duration: u32::try_from(banned_until.saturating_sub(ban_created))
                    .unwrap_or(u32::MAX),
                time_remaining: u32::try_from(banned_until.saturating_sub(now)).unwrap_or(u32::MAX),
            }
        })
        .collect::<Vec<_>>();
    typed_to_sonic(&v31::ListBanned(entries))
}

pub(crate) fn setban(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 4)?;
    let subnet_str = required_str(params, 0, "subnet is required")?;
    let command = required_str(params, 1, "command is required")?;
    let subnet = parse_setban_target(subnet_str)?;
    match command {
        "add" => {
            let now = SystemTime::now();
            let bantime = optional_u64(params, 2, 0)?;
            let absolute = optional_bool(params, 3, false)?;
            let banned_until = if absolute {
                ban_until_absolute(now, bantime)?
            } else {
                ban_until_relative(now, bantime)?
            };
            ctx.network.p2p.set_ban(BannedSubnet {
                subnet,
                banned_until: Some(banned_until),
                ban_created: now,
                reason: "manual".to_owned(),
            });
        }
        "remove" => {
            ctx.network.p2p.remove_ban(subnet);
        }
        _ => return Err(RpcError::InvalidParams("command must be 'add' or 'remove'")),
    }
    Ok(Value::new_null())
}

pub(crate) fn clearbanned(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    ctx.network.p2p.clear_banned();
    Ok(Value::new_null())
}

pub(crate) fn setnetworkactive(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    const SET_NETWORK_ACTIVE_ARGUMENTS: &[&str] = &["state"];
    let bound = super::bind_named_params(params, SET_NETWORK_ACTIVE_ARGUMENTS)?;
    let params = bound.as_ref();
    super::ensure_at_most_params(params, SET_NETWORK_ACTIVE_ARGUMENTS.len())?;
    let array = params_array(params)?;
    let state = array
        .first()
        .and_then(JsonValueTrait::as_bool)
        .ok_or(RpcError::InvalidParams("state must be a boolean"))?;
    ctx.network.p2p.set_network_active(state);
    typed_to_sonic(&v31::SetNetworkActive(state))
}
pub(crate) fn ping(_ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    Ok(Value::new_null())
}

fn peer_endpoint(
    p2p: &bitcoin_rs_p2p::P2pService,
    address: &str,
    invalid: &'static str,
) -> Result<bitcoin_rs_p2p::PeerEndpoint, RpcError> {
    if let Ok(endpoint) = bitcoin_rs_p2p::PeerEndpoint::from_str(address) {
        Ok(endpoint)
    } else if address.rsplit_once(':').is_some_and(|(host, _)| {
        host.get(host.len().saturating_sub(4)..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".i2p"))
    }) {
        p2p.resolve_peer(address)
            .map_err(|_| RpcError::InvalidParams("I2P name resolution failed"))?
            .into_iter()
            .next()
            .ok_or(RpcError::InvalidParams("I2P name has no destination"))
    } else {
        Err(RpcError::InvalidParams(invalid))
    }
}

pub(crate) fn addnode(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 3)?;
    let node = required_str(params, 0, "node is required")?;
    let command = required_str(params, 1, "command is required")?;
    if !matches!(command, "add" | "onetry" | "remove") {
        return Err(RpcError::InvalidParams(
            "command must be one of: add, remove, onetry",
        ));
    }
    let v2_transport = params
        .get(2)
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_bool()
                .ok_or_else(|| super::wrong_type(3, "v2transport", value, "bool"))
        })
        .transpose()?;
    let p2p = &ctx.network.p2p;
    p2p.validate_dial_transport(v2_transport)
        .map_err(control_error_to_rpc_error)?;
    if command == "remove" {
        let addr = bitcoin_rs_p2p::PeerEndpoint::from_str(node).ok();
        if !p2p.remove_node(node, addr) {
            return Err(RpcError::ClientNodeNotAdded(
                "Error: Node has not been added.",
            ));
        }
        return Ok(Value::new_null());
    }
    if command == "add"
        && p2p
            .added_nodes()
            .iter()
            .any(|record| record.name.as_str() == node)
    {
        return Err(RpcError::ClientNodeAlreadyAdded(
            "Error: Node already added.",
        ));
    }
    let addr = peer_endpoint(p2p, node, "node must be a valid host:port address")?;
    if command == "add" {
        p2p.add_node_with_transport(addr, node, v2_transport)
    } else {
        p2p.add_node_onetry_with_transport(addr, node, v2_transport)
    }
    .map_err(control_error_to_rpc_error)?;
    Ok(Value::new_null())
}

pub(crate) fn addconnection(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 3)?;
    if ctx.chain.chain_network != Network::Regtest {
        return Err(RpcError::Misc(
            "addconnection is for regression testing (-regtest mode) only.".to_owned(),
        ));
    }
    let address = required_str(params, 0, "address is required")?;
    let connection_type = required_str(params, 1, "connection_type is required")?
        .trim_matches(|c: char| c.is_ascii_whitespace());
    let kind = match connection_type {
        "outbound-full-relay" => bitcoin_rs_p2p::AddConnectionKind::OutboundFullRelay,
        "block-relay-only" => bitcoin_rs_p2p::AddConnectionKind::BlockRelayOnly,
        "addr-fetch" => bitcoin_rs_p2p::AddConnectionKind::AddrFetch,
        "feeler" => bitcoin_rs_p2p::AddConnectionKind::Feeler,
        _ => {
            return Err(RpcError::InvalidParameter(
                "addconnection: connection_type must be one of: outbound-full-relay, block-relay-only, addr-fetch, feeler"
                    .to_owned(),
            ));
        }
    };
    let array = params_array(params)?;
    let v2transport_value = array
        .get(2)
        .ok_or(RpcError::InvalidParams("v2transport is required"))?;
    let v2transport = v2transport_value
        .as_bool()
        .ok_or_else(|| super::wrong_type(3, "v2transport", v2transport_value, "bool"))?;
    ctx.network
        .p2p
        .validate_dial_transport(Some(v2transport))
        .map_err(addconnection_error_to_rpc_error)?;
    let addr = peer_endpoint(
        &ctx.network.p2p,
        address,
        "address must be a valid host:port address",
    )?;
    ctx.network
        .p2p
        .add_connection(addr, kind, v2transport)
        .map_err(addconnection_error_to_rpc_error)?;
    typed_to_sonic(&v31::AddConnection {
        address: address.to_owned(),
        connection_type: connection_type.to_owned(),
    })
}

fn addconnection_error_to_rpc_error(error: bitcoin_rs_p2p::P2pControlError) -> RpcError {
    match error {
        bitcoin_rs_p2p::P2pControlError::V2Disabled => RpcError::InvalidParameter(
            "Error: Adding v2transport connections requires -v2transport init flag to be set."
                .to_owned(),
        ),
        other => control_error_to_rpc_error(other),
    }
}

fn control_error_to_rpc_error(error: bitcoin_rs_p2p::P2pControlError) -> RpcError {
    match error {
        bitcoin_rs_p2p::P2pControlError::V2Disabled => RpcError::InvalidParameter(
            "Error: v2transport requested but not enabled (see -v2transport)".to_owned(),
        ),
        bitcoin_rs_p2p::P2pControlError::V2Required => RpcError::InvalidParameter(
            "Error: v2transport=false conflicts with this node's v2-only policy".to_owned(),
        ),
        bitcoin_rs_p2p::P2pControlError::NetworkDisabled => {
            RpcError::InvalidParams("destination network disabled")
        }
        bitcoin_rs_p2p::P2pControlError::Banned => RpcError::InvalidParams("node is banned"),
        bitcoin_rs_p2p::P2pControlError::AlreadyAdded => {
            RpcError::ClientNodeAlreadyAdded("Error: Node already added.")
        }
        bitcoin_rs_p2p::P2pControlError::Capacity => RpcError::ClientNodeCapacityReached(
            "Error: Already at capacity for specified connection type.",
        ),
        bitcoin_rs_p2p::P2pControlError::QueueFull => {
            RpcError::Internal("p2p outbound queue full".to_owned())
        }
        bitcoin_rs_p2p::P2pControlError::Closed => {
            RpcError::Internal("p2p outbound channel closed".to_owned())
        }
    }
}

pub(crate) fn disconnectnode(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 2)?;
    let array = params_array(params)?;
    let address = if array.first().is_some_and(|value| !value.is_null()) {
        Some(required_str(params, 0, "address is required")?)
    } else {
        None
    };
    let nodeid = array
        .get(1)
        .filter(|value| !value.is_null())
        .map(|value| {
            if !value.is_number() {
                return Err(wrong_type_plain(value, "number"));
            }
            value
                .as_u64()
                .ok_or_else(|| RpcError::InvalidParameter("nodeid is out of range".to_owned()))
        })
        .transpose()?;

    match (address, nodeid) {
        (Some(address), None) => {
            let addr = address
                .parse::<bitcoin_rs_p2p::PeerRemote>()
                .map_err(|_| RpcError::InvalidParams("address must be a valid host:port"))?;
            if !ctx.network.p2p.disconnect_ready(addr) {
                return Err(RpcError::NotFound("Node not found in connected nodes"));
            }
        }
        (None | Some(""), Some(id)) => {
            if !ctx.network.p2p.disconnect_ready_node_id(id) {
                return Err(RpcError::NotFound("Node not found in connected nodes"));
            }
        }
        (Some(address), Some(id)) => {
            let addr = address
                .parse::<bitcoin_rs_p2p::PeerRemote>()
                .map_err(|_| RpcError::InvalidParams("address must be a valid host:port"))?;
            if !ctx.network.p2p.disconnect_ready_node_id_at(addr, id) {
                return Err(RpcError::NotFound("Node not found in connected nodes"));
            }
        }
        (None, None) => return Err(RpcError::InvalidParams("address is required")),
    }

    Ok(Value::new_null())
}

fn block_fetch_request(params: &Value) -> Result<(Hash256, i64), RpcError> {
    let [blockhash, peer_id] = params_array(params)?.as_slice() else {
        return Err(RpcError::Misc(
            "getblockfrompeer \"blockhash\" peer_id".to_owned(),
        ));
    };
    if !blockhash.is_str() && !peer_id.is_number() {
        return Err(RpcError::InvalidType(format!(
            "Wrong type passed:\n{{\n    \"Position 1 (blockhash)\": \"JSON value of type {} is not of expected type string\",\n    \"Position 2 (peer_id)\": \"JSON value of type {} is not of expected type number\"\n}}",
            super::json_type_name(blockhash),
            super::json_type_name(peer_id),
        )));
    }
    let text = blockhash
        .as_str()
        .ok_or_else(|| super::wrong_type(1, "blockhash", blockhash, "string"))?;
    if !peer_id.is_number() {
        return Err(super::wrong_type(2, "peer_id", peer_id, "number"));
    }
    let hash = super::parse_txid(text, "blockhash")?.0;
    let peer_id = peer_id
        .as_i64()
        .ok_or_else(|| RpcError::Misc("JSON integer out of range".to_owned()))?;

    Ok((hash, peer_id))
}

pub(crate) fn getblockfrompeer(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    let (hash, peer_id) = block_fetch_request(params)?;
    let fetch_error = |error: BlockFetchError| RpcError::Misc(error.to_string());
    let active_header_height = {
        let tree = ctx.chain.block_tree.read();
        let node = tree
            .node_by_hash(hash)
            .ok_or_else(|| fetch_error(BlockFetchError::HeaderMissing))?;
        if node.status == bitcoin_rs_chain::chain::NodeStatus::Invalid {
            return Err(fetch_error(BlockFetchError::InvalidHeader));
        }
        if tree
            .active_node_at_height(node.height)
            .is_none_or(|active| active.hash != hash)
        {
            return Err(fetch_error(BlockFetchError::UnsupportedTarget));
        }
        node.height
    };
    if ctx.chain.prune_status().pruned && active_header_height > ctx.chain.applied_height() {
        return Err(RpcError::Misc(
            "In prune mode, only blocks that the node has already synced previously can be fetched from a peer".to_owned(),
        ));
    }
    let unavailable = || RpcError::Internal("block body index unavailable".to_owned());
    let source = ctx
        .chain
        .block_body_source
        .as_ref()
        .ok_or_else(unavailable)?;
    if source
        .has_block_body(active_header_height, BlockHash(hash))
        .map_err(|_| unavailable())?
    {
        return Err(fetch_error(BlockFetchError::AlreadyDownloaded));
    }
    let peer_id = u64::try_from(peer_id).map_err(|_| fetch_error(BlockFetchError::PeerNotFound))?;
    ctx.block_fetcher
        .as_ref()
        .ok_or_else(|| fetch_error(BlockFetchError::SyncUnavailable))?
        .fetch_block_from_peer(hash, peer_id)
        .map_err(fetch_error)?;
    Ok(sonic_rs::json!({}))
}

pub(crate) fn getconnectioncount(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let count = u64::try_from(ctx.network.peer_table.len()).unwrap_or(u64::MAX);
    typed_to_sonic(&v31::GetConnectionCount(count))
}

pub(crate) fn getnettotals(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    ensure_no_params(params)?;
    let (total_bytes_received, total_bytes_sent) = ctx.network.peer_table.traffic_totals();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    typed_to_sonic(&v31::GetNetTotals {
        total_bytes_received,
        total_bytes_sent,
        time_millis: now,
        upload_target: v31::UploadTarget {
            timeframe: 0,
            target: 0,
            target_reached: true,
            serve_historical_blocks: true,
            bytes_left_in_cycle: 0,
            time_left_in_cycle: 0,
        },
    })
}

pub(crate) fn getnodeaddresses(ctx: &Arc<Context>, params: &Value) -> Result<Value, RpcError> {
    super::ensure_at_most_params(params, 2)?;
    let count = optional_u64(params, 0, 1)?;

    let now = unix_time_secs();
    let mut seen: HashSet<bitcoin_rs_p2p::PeerEndpoint> = HashSet::new();
    let mut entries: Vec<v31::NodeAddress> = Vec::new();

    for peer in ctx.network.peer_table.infos() {
        let Some(endpoint) = peer.addr.endpoint() else {
            continue;
        };
        if !seen.insert(endpoint) {
            continue;
        }
        entries.push(v31::NodeAddress {
            time: peer.conn_time,
            services: peer.services,
            address: endpoint.address().to_string(),
            port: endpoint.port(),
            network: peer.addr.network().name().to_owned(),
        });
    }

    for record in ctx.network.p2p.added_nodes() {
        let addr = record.endpoint;
        if !seen.insert(addr) {
            continue;
        }
        entries.push(v31::NodeAddress {
            time: now,
            services: 1,
            address: addr.address().to_string(),
            port: addr.port(),
            network: addr.address().network().name().to_owned(),
        });
    }

    if count > 0 {
        let max = usize::try_from(count).unwrap_or(usize::MAX);
        if max < entries.len() {
            entries.truncate(max);
        }
    }

    typed_to_sonic(&v31::GetNodeAddresses(entries))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use sonic_rs::{JsonContainerTrait, JsonValueTrait, json};

    #[test]
    fn configured_overlay_route_is_reported_without_claiming_an_operational_peer() {
        let mut ctx = Context::new();
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                overlay: bitcoin_rs_p2p::overlay::OverlayConfig {
                    onion_proxy: Some(
                        "127.0.0.1:9050"
                            .parse()
                            .unwrap_or_else(|error| panic!("proxy: {error}")),
                    ),
                    onlynet: vec![bitcoin_rs_p2p::PeerNetwork::Onion],
                    ..bitcoin_rs_p2p::overlay::OverlayConfig::default()
                },
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        ctx.network.peer_table = p2p.table();
        ctx.network.p2p = p2p;
        let ctx = Arc::new(ctx);
        let result =
            getnetworkinfo(&ctx, &json!([])).unwrap_or_else(|error| panic!("RPC: {error}"));
        let networks = result
            .get("networks")
            .and_then(|value| value.as_array())
            .unwrap_or_else(|| panic!("networks"));
        for row in networks {
            let name = row
                .get("name")
                .and_then(JsonValueTrait::as_str)
                .unwrap_or_default();
            assert_eq!(
                row.get("reachable").and_then(JsonValueTrait::as_bool),
                Some(name == "onion")
            );
            assert_eq!(
                row.get("limited").and_then(JsonValueTrait::as_bool),
                Some(name != "onion")
            );
            if name == "onion" {
                assert_eq!(
                    row.get("proxy").and_then(JsonValueTrait::as_str),
                    Some("127.0.0.1:9050")
                );
            }
        }
        assert!(addnode(&ctx, &json!(["127.0.0.1:8333", "onetry"])).is_err());
    }

    #[test]
    fn getnetworkinfo_reports_zero_connections_on_fresh_context() {
        let ctx = Arc::new(Context::new());
        let result = getnetworkinfo(&ctx, &json!(null))
            .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"));
        let Some(connections) = result.get("connections").and_then(JsonValueTrait::as_u64) else {
            panic!("connections missing: {result:?}");
        };
        assert_eq!(connections, 0);
        let Some(connections_in) = result
            .get("connections_in")
            .and_then(JsonValueTrait::as_u64)
        else {
            panic!("connections_in missing: {result:?}");
        };
        assert_eq!(connections_in, 0);
    }

    #[test]
    fn getnetworkinfo_reports_configured_overlay_state_without_probing()
    -> Result<(), crate::test_error::TestError> {
        let mut ctx = Context::new();
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                overlay: bitcoin_rs_p2p::overlay::OverlayConfig {
                    onion_proxy: Some("127.0.0.1:1".parse()?),
                    i2p_sam: Some("127.0.0.1:2".parse()?),
                    randomize_credentials: true,
                    ..bitcoin_rs_p2p::overlay::OverlayConfig::default()
                },
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        ctx.network.peer_table = p2p.table();
        ctx.network.p2p = p2p;
        let ctx = Arc::new(ctx);
        let result = getnetworkinfo(&ctx, &json!(null))?;
        let Some(networks) = result
            .get("networks")
            .and_then(JsonContainerTrait::as_array)
        else {
            return Err("networks array missing".into());
        };
        let by_name = |name: &str| {
            networks
                .iter()
                .find(|n| n.get("name").and_then(JsonValueTrait::as_str) == Some(name))
                .cloned()
                .ok_or_else(|| format!("network {name} missing"))
        };
        let onion = by_name("onion")?;
        assert_eq!(
            onion.get("reachable").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        assert_eq!(
            onion.get("limited").and_then(JsonValueTrait::as_bool),
            Some(false)
        );
        assert_eq!(
            onion.get("proxy").and_then(JsonValueTrait::as_str),
            Some("127.0.0.1:1")
        );
        assert_eq!(
            onion
                .get("proxy_randomize_credentials")
                .and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        let i2p = by_name("i2p")?;
        assert_eq!(
            i2p.get("reachable").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        assert_eq!(
            i2p.get("limited").and_then(JsonValueTrait::as_bool),
            Some(false)
        );
        assert_eq!(
            i2p.get("proxy").and_then(JsonValueTrait::as_str),
            Some("127.0.0.1:2")
        );
        assert_eq!(
            i2p.get("proxy_randomize_credentials")
                .and_then(JsonValueTrait::as_bool),
            Some(false)
        );
        Ok(())
    }

    #[test]
    fn getnetworkinfo_does_not_call_onion_reachable_with_control_only()
    -> Result<(), crate::test_error::TestError> {
        let mut ctx = Context::new();
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                overlay: bitcoin_rs_p2p::overlay::OverlayConfig {
                    tor_control: Some("127.0.0.1:9051".parse()?),
                    ..bitcoin_rs_p2p::overlay::OverlayConfig::default()
                },
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        ctx.network.peer_table = p2p.table();
        ctx.network.p2p = p2p;
        let ctx = Arc::new(ctx);

        let result = getnetworkinfo(&ctx, &json!(null))?;
        let Some(networks) = result
            .get("networks")
            .and_then(JsonContainerTrait::as_array)
        else {
            return Err("networks array missing".into());
        };
        let Some(onion) = networks
            .iter()
            .find(|n| n.get("name").and_then(JsonValueTrait::as_str) == Some("onion"))
        else {
            return Err("onion entry missing".into());
        };
        assert_eq!(
            onion.get("reachable").and_then(JsonValueTrait::as_bool),
            Some(false),
            "no outbound SOCKS route is configured, so onion is not dialable"
        );
        assert_eq!(
            onion.get("limited").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        assert_eq!(
            onion.get("proxy").and_then(JsonValueTrait::as_str),
            Some(""),
            "control port is not a SOCKS proxy and must not be reported as one"
        );
        let Some(addresses) = result
            .get("localaddresses")
            .and_then(JsonContainerTrait::as_array)
        else {
            return Err("localaddresses array missing".into());
        };
        assert!(
            addresses.is_empty(),
            "configuration alone publishes no local address: {addresses:?}"
        );
        Ok(())
    }

    #[test]
    fn getnetworkinfo_calls_onion_reachable_with_an_outbound_socks_route()
    -> Result<(), crate::test_error::TestError> {
        for (label, overlay, expect_reachable) in [
            (
                "onion route",
                bitcoin_rs_p2p::overlay::OverlayConfig {
                    onion_proxy: Some("127.0.0.1:9050".parse()?),
                    ..bitcoin_rs_p2p::overlay::OverlayConfig::default()
                },
                true,
            ),
            (
                "general proxy alone",
                bitcoin_rs_p2p::overlay::OverlayConfig {
                    proxy: Some("127.0.0.1:9050".parse()?),
                    ..bitcoin_rs_p2p::overlay::OverlayConfig::default()
                },
                false,
            ),
        ] {
            let mut ctx = Context::new();
            let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
                bitcoin_rs_p2p::P2pServiceConfig {
                    overlay,
                    ..bitcoin_rs_p2p::P2pServiceConfig::default()
                },
                bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
            ));
            ctx.network.peer_table = p2p.table();
            ctx.network.p2p = p2p;
            let ctx = Arc::new(ctx);
            let result = getnetworkinfo(&ctx, &json!(null))?;
            let Some(networks) = result
                .get("networks")
                .and_then(JsonContainerTrait::as_array)
            else {
                return Err("networks array missing".into());
            };
            let Some(onion) = networks
                .iter()
                .find(|n| n.get("name").and_then(JsonValueTrait::as_str) == Some("onion"))
            else {
                return Err("onion entry missing".into());
            };
            assert_eq!(
                onion.get("reachable").and_then(JsonValueTrait::as_bool),
                Some(expect_reachable),
                "{label} onion reachability"
            );
            assert_eq!(
                onion.get("limited").and_then(JsonValueTrait::as_bool),
                Some(!expect_reachable),
                "{label} onion limited"
            );
            assert_eq!(
                onion.get("proxy").and_then(JsonValueTrait::as_str),
                if expect_reachable {
                    Some("127.0.0.1:9050")
                } else {
                    Some("")
                },
                "{label} must report the SOCKS endpoint it dials"
            );
        }
        Ok(())
    }

    #[test]
    fn getnetworkinfo_reports_default_overlays_unconfigured_and_unreachable()
    -> Result<(), crate::test_error::TestError> {
        let plain = getnetworkinfo(&Arc::new(Context::new()), &json!(null))?;
        let Some(plain_networks) = plain.get("networks").and_then(JsonContainerTrait::as_array)
        else {
            return Err(crate::test_error::TestError::Missing(
                "plain networks array missing",
            ));
        };
        let Some(plain_onion) = plain_networks
            .iter()
            .find(|n| n.get("name").and_then(JsonValueTrait::as_str) == Some("onion"))
        else {
            return Err(crate::test_error::TestError::Missing(
                "plain onion entry missing",
            ));
        };
        assert_eq!(
            plain_onion
                .get("reachable")
                .and_then(JsonValueTrait::as_bool),
            Some(false)
        );
        assert_eq!(
            plain_onion.get("limited").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        assert_eq!(
            plain_onion
                .get("proxy_randomize_credentials")
                .and_then(JsonValueTrait::as_bool),
            Some(false)
        );
        let Some(plain_i2p) = plain_networks
            .iter()
            .find(|n| n.get("name").and_then(JsonValueTrait::as_str) == Some("i2p"))
        else {
            return Err("plain i2p entry missing".into());
        };
        assert_eq!(
            plain_i2p.get("reachable").and_then(JsonValueTrait::as_bool),
            Some(false)
        );
        assert_eq!(
            plain_i2p.get("limited").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        assert_eq!(
            plain_i2p.get("proxy").and_then(JsonValueTrait::as_str),
            Some("")
        );
        assert_eq!(
            plain_i2p
                .get("proxy_randomize_credentials")
                .and_then(JsonValueTrait::as_bool),
            Some(false)
        );
        Ok(())
    }

    #[test]
    fn getnetworkinfo_reports_onlynet_and_credential_isolation()
    -> Result<(), crate::test_error::TestError> {
        let mut ctx = Context::new();
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                overlay: bitcoin_rs_p2p::overlay::OverlayConfig {
                    proxy: Some("127.0.0.1:9050".parse()?),
                    onion_proxy: Some("127.0.0.1:9050".parse()?),
                    randomize_credentials: false,
                    onlynet: vec![bitcoin_rs_p2p::PeerNetwork::Onion],
                    ..bitcoin_rs_p2p::overlay::OverlayConfig::default()
                },
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        ctx.network.peer_table = p2p.table();
        ctx.network.p2p = p2p;
        let ctx = Arc::new(ctx);
        let result = getnetworkinfo(&ctx, &json!(null))?;
        let Some(networks) = result
            .get("networks")
            .and_then(JsonContainerTrait::as_array)
        else {
            return Err("networks array missing".into());
        };
        let by_name = |name: &str| {
            networks
                .iter()
                .find(|n| n.get("name").and_then(JsonValueTrait::as_str) == Some(name))
                .cloned()
                .ok_or_else(|| format!("network {name} missing"))
        };
        let ipv4 = by_name("ipv4")?;
        assert_eq!(
            ipv4.get("reachable").and_then(JsonValueTrait::as_bool),
            Some(false)
        );
        assert_eq!(
            ipv4.get("limited").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        assert_eq!(
            ipv4.get("proxy").and_then(JsonValueTrait::as_str),
            Some("127.0.0.1:9050")
        );
        assert_eq!(
            ipv4.get("proxy_randomize_credentials")
                .and_then(JsonValueTrait::as_bool),
            Some(false)
        );

        let onion = by_name("onion")?;
        assert_eq!(
            onion.get("reachable").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        assert_eq!(
            onion.get("limited").and_then(JsonValueTrait::as_bool),
            Some(false)
        );
        assert_eq!(
            onion.get("proxy").and_then(JsonValueTrait::as_str),
            Some("127.0.0.1:9050")
        );
        assert_eq!(
            onion
                .get("proxy_randomize_credentials")
                .and_then(JsonValueTrait::as_bool),
            Some(false)
        );

        let i2p = by_name("i2p")?;
        assert_eq!(
            i2p.get("reachable").and_then(JsonValueTrait::as_bool),
            Some(false)
        );
        assert_eq!(
            i2p.get("limited").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        Ok(())
    }

    #[test]
    fn getnetworkinfo_projects_the_configured_relay_floor_in_btc_per_kvb() {
        use alloc::sync::Arc;

        let ctx = Arc::new(Context::new());
        *ctx.mempool.gateway.pool().write() =
            bitcoin_rs_mempool::Mempool::new(bitcoin_rs_mempool::MempoolLimits {
                min_relay_fee_sat_per_kvb: 351,
                incremental_relay_fee_sat_per_kvb: 217,
                ..Default::default()
            });
        let result = getnetworkinfo(&ctx, &json!(null))
            .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"));
        let Some(relayfee) = result.get("relayfee").and_then(JsonValueTrait::as_f64) else {
            panic!("relayfee missing: {result:?}");
        };
        assert!(
            (relayfee - 0.00000351).abs() < 1e-12,
            "expected ~0.00000351, got {relayfee}"
        );
        assert_eq!(
            result
                .get("incrementalfee")
                .and_then(JsonValueTrait::as_f64),
            Some(0.00000217)
        );
    }

    #[test]
    fn getnetworkinfo_localservices_advertises_only_supported_services() {
        let ctx = Arc::new(Context::new());
        let result = getnetworkinfo(&ctx, &json!(null))
            .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"));
        assert_eq!(
            result.get("localservices").and_then(|v| v.as_str()),
            Some("0000000000000009")
        );
        let names: Vec<String> = result
            .get("localservicesnames")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|n| n.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        assert!(names.contains(&"NETWORK".to_owned()));
        assert!(names.contains(&"WITNESS".to_owned()));
        assert!(!names.contains(&"COMPACT_FILTERS".to_owned()));
    }
}
#[cfg(test)]
mod ping_tests {
    use super::*;
    use alloc::sync::Arc;
    use sonic_rs::JsonValueTrait;
    use sonic_rs::json;

    #[test]
    fn ping_returns_null() {
        let ctx = Arc::new(Context::new());
        let result = ping(&ctx, &json!([])).unwrap_or_else(|err| panic!("ping failed: {err}"));
        assert!(result.is_null());
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod getblockfrompeer_tests {
    use super::*;
    use bitcoin_rs_chain::chain::{NodeStatus, regtest_fixture::mined_regtest_header};
    use bitcoin_rs_consensus::primitives::Network;
    use bitcoin_rs_p2p::dispatch::BlockFetcher;
    use bitcoin_rs_storage::block_body::{BlockBodyReadError, BlockBodySource};
    use crossbeam_channel::{Receiver, Sender};
    use sonic_rs::json;

    type Request = (Hash256, u64);

    struct Fetcher(Sender<Request>);

    impl BlockFetcher for Fetcher {
        fn fetch_block_from_peer(
            &self,
            hash: Hash256,
            peer_id: u64,
        ) -> Result<(), BlockFetchError> {
            self.0
                .try_send((hash, peer_id))
                .map_err(|_| BlockFetchError::SendFailed)
        }
    }

    struct BodyIndex {
        genesis: BlockHash,
        target: BlockHash,
    }

    impl BlockBodySource for BodyIndex {
        fn block_body(&self, _: u32, _: BlockHash) -> Result<Option<Vec<u8>>, BlockBodyReadError> {
            panic!("checking availability must not read a full block")
        }

        fn has_block_body(&self, height: u32, hash: BlockHash) -> Result<bool, BlockBodyReadError> {
            match height {
                0 if hash == self.genesis => Ok(true),
                1 if hash == self.target => Ok(false),
                _ => Err(BlockBodyReadError::Read("index unavailable".to_owned())),
            }
        }
    }

    fn fixture() -> (Context, BlockHash, Receiver<Request>) {
        let (tx, rx) = crossbeam_channel::bounded(1);
        let genesis = Network::Regtest.genesis_block().header;
        let child = mined_regtest_header(genesis.compute_hash(), 1).expect("mine child");
        let target = child.compute_hash();
        let mut ctx = Context::new()
            .with_block_fetcher(Arc::new(Fetcher(tx)))
            .with_block_body_source(Arc::new(BodyIndex {
                genesis: genesis.compute_hash(),
                target,
            }));
        ctx.chain.chain_network = Network::Regtest;
        {
            let mut tree = ctx.chain.block_tree.write();
            let root = tree
                .insert_node(None, genesis, NodeStatus::Active)
                .expect("insert genesis");
            ctx.chain.applied_tip.store(tree.tip());
            tree.insert_node(Some(root), child, NodeStatus::HeaderValid)
                .expect("insert child");
        }
        (ctx, target, rx)
    }

    #[test]
    fn schedules_only_the_named_peer_and_reports_a_failed_send() {
        let (ctx, target, requests) = fixture();
        let handler = crate::Handler::new(Arc::new(ctx));
        let peer_id = i64::MAX;
        let response = handler
            .dispatch(
                "getblockfrompeer",
                &json!({"peer_id": peer_id, "blockhash": target.to_string()}),
            )
            .expect("schedule header-only block");
        assert_eq!(response, json!({}));
        assert_eq!(requests.try_recv(), Ok((target.0, peer_id.unsigned_abs())));
        drop(requests);
        assert!(matches!(
            handler.dispatch("getblockfrompeer", &json!([target.to_string(), 0])),
            Err(RpcError::Misc(message)) if message == "Peer not fully connected"
        ));
    }

    #[test]
    fn rejects_malformed_arguments_before_scheduling() {
        let (ctx, target, requests) = fixture();
        let handler = crate::Handler::new(Arc::new(ctx));
        let hash = target.to_string();
        for (params, code) in [
            (json!([hash]), -1),
            (json!([hash, 1, 2]), -1),
            (json!([1234, 0]), -3),
            (json!([hash, "0"]), -3),
            (json!([null, null]), -3),
            (json!(["1234", 0]), -8),
            (json!(["g".repeat(64), 0]), -8),
            (json!([hash, 1.5]), -1),
            (json!([hash, u64::MAX]), -1),
            (json!({"blockhash": hash, "peerid": 0}), -8),
        ] {
            let error = handler
                .dispatch("getblockfrompeer", &params)
                .expect_err("bad arguments");
            assert_eq!(error.code(), code, "{params:?}");
        }
        assert!(requests.is_empty());
    }

    #[test]
    fn checks_header_and_disk_before_peer_existence() {
        let (ctx, target, requests) = fixture();
        let ctx = Arc::new(ctx);
        for (hash, expected) in [
            (Hash256::default(), "Block header missing"),
            (
                Network::Regtest.genesis_block_hash(),
                "Block already downloaded",
            ),
            (target.0, "Peer does not exist"),
        ] {
            assert!(matches!(
                getblockfrompeer(&ctx, &json!([hash.to_string(), -1])),
                Err(RpcError::Misc(message)) if message == expected
            ));
        }
        assert!(requests.is_empty());
    }

    #[test]
    fn refuses_side_headers_and_does_not_treat_index_failure_as_absence() {
        let (ctx, target, requests) = fixture();
        let ctx = Arc::new(ctx);
        let genesis = Network::Regtest.genesis_block().block_hash();
        let side = mined_regtest_header(genesis, 2).expect("mine sibling");
        let next = mined_regtest_header(target, 2).expect("mine grandchild");
        {
            let mut tree = ctx.chain.block_tree.write();
            let root = tree.lookup(genesis.0).expect("genesis");
            tree.insert_node(Some(root), side, NodeStatus::HeaderValid)
                .expect("insert sibling");
            let child = tree.lookup(target.0).expect("child");
            tree.insert_node(Some(child), next, NodeStatus::HeaderValid)
                .expect("insert grandchild");
        }
        assert!(matches!(
            getblockfrompeer(&ctx, &json!([side.compute_hash().to_string(), 1])),
            Err(RpcError::Misc(_))
        ));
        assert!(matches!(
            getblockfrompeer(&ctx, &json!([next.compute_hash().to_string(), 1])),
            Err(RpcError::Internal(_))
        ));
        assert!(requests.is_empty());
    }

    #[test]
    fn unavailable_storage_or_sync_never_acknowledges_a_request() {
        let (mut ctx, target, requests) = fixture();
        let params = json!([target.to_string(), 0]);
        ctx.chain.block_body_source = None;
        assert!(matches!(
            getblockfrompeer(&Arc::new(ctx), &params),
            Err(RpcError::Internal(_))
        ));
        assert!(requests.is_empty());

        let (mut ctx, _, _) = fixture();
        ctx.block_fetcher = None;
        assert!(matches!(
            getblockfrompeer(&Arc::new(ctx), &params),
            Err(RpcError::Misc(message)) if message == "Block sync unavailable"
        ));
    }

    #[test]
    fn prune_mode_refuses_a_header_above_the_applied_tip() {
        use crate::context::{PruneResult, PruneService, PruneServiceError, PruneStatus};

        struct Pruned;

        impl PruneService for Pruned {
            fn prune_to_height(&self, _: u32) -> Result<PruneResult, PruneServiceError> {
                panic!("getblockfrompeer must not prune")
            }

            fn status(&self) -> PruneStatus {
                PruneStatus {
                    pruned: true,
                    ..PruneStatus::default()
                }
            }
        }

        let (mut ctx, target, requests) = fixture();
        ctx.chain.prune_service = Some(Arc::new(Pruned));
        assert!(matches!(
            getblockfrompeer(&Arc::new(ctx), &json!([target.to_string(), 0])),
            Err(RpcError::Misc(message)) if message.starts_with("In prune mode,")
        ));
        assert!(requests.is_empty());
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod addnode_validation_tests {
    use super::*;
    use alloc::sync::Arc;
    use sonic_rs::json;
    use sonic_rs::{JsonContainerTrait, JsonValueTrait};

    fn context_with_v2_transport(v2_transport: bool, v2_only: bool) -> Arc<Context> {
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                v2_transport,
                v2_only,
                outbound_queue_limit: 1,
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        let mut ctx = Context::new();
        ctx.network.peer_table = p2p.table();
        ctx.network.p2p = p2p;
        Arc::new(ctx)
    }

    #[test]
    fn addnode_rejects_bad_address() {
        let ctx = Arc::new(Context::new());
        let result = addnode(&ctx, &json!(["definitely-not-an-address", "add"]));
        assert!(result.is_err());
    }

    #[test]
    fn addnode_rejects_unknown_command() {
        let ctx = Arc::new(Context::new());
        let result = addnode(&ctx, &json!(["127.0.0.1:8333", "frobnicate"]));
        assert!(result.is_err());
    }

    #[test]
    fn addnode_accepts_well_formed_input() {
        let ctx = Arc::new(Context::new());
        let result = addnode(&ctx, &json!(["127.0.0.1:8333", "onetry"]))
            .unwrap_or_else(|err| panic!("addnode failed: {err}"));
        assert!(result.is_null());
    }

    #[test]
    fn addnode_queues_allowed_transport_choices_without_pinning_onetry() {
        for (enabled, only) in [(false, false), (true, false), (true, true)] {
            for params in [
                json!(["127.0.0.1:8333", "onetry"]),
                json!(["127.0.0.1:8333", "onetry", null]),
                json!({"node": "127.0.0.1:8333", "command": "onetry"}),
                json!({"node": "127.0.0.1:8333", "command": "onetry", "v2transport": null}),
                json!({"args": ["127.0.0.1:8333", "onetry"], "v2transport": enabled}),
                json!(["127.0.0.1:8333", "onetry", only]),
            ] {
                let ctx = context_with_v2_transport(enabled, only);
                let handler = crate::Handler::new(Arc::clone(&ctx));
                let result = handler.dispatch("addnode", &params).expect("allowed dial");
                assert!(result.is_null());
                assert!(ctx.network.p2p.added_nodes().is_empty());
                assert!(matches!(
                    handler.dispatch("addnode", &json!(["127.0.0.2:8333", "onetry"])),
                    Err(RpcError::Internal(_))
                ));
            }
        }
    }

    #[test]
    fn addnode_allows_a_manual_v1_pin_when_v2_is_enabled() {
        let ctx = context_with_v2_transport(true, false);
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let node = "127.0.0.1:8333";
        let result = handler
            .dispatch(
                "addnode",
                &json!({"node": node, "command": "add", "v2transport": false}),
            )
            .expect("add with a v1 override");
        assert!(result.is_null());
        assert_eq!(ctx.network.p2p.added_nodes()[0].name, node);
        handler
            .dispatch("addnode", &json!([node, "remove", true]))
            .expect("remove by identity, not dial transport");
        assert!(ctx.network.p2p.added_nodes().is_empty());
    }

    #[test]
    fn addnode_rejects_disallowed_transports_before_mutation() {
        let disabled = context_with_v2_transport(false, false);
        assert!(matches!(
            addnode(&disabled, &json!(["127.0.0.1:8333", "add", true])),
            Err(RpcError::InvalidParameter(message))
                if message == "Error: v2transport requested but not enabled (see -v2transport)"
        ));
        for (enabled, requested) in [(false, true), (true, false)] {
            let ctx = context_with_v2_transport(enabled, enabled);
            let handler = crate::Handler::new(Arc::clone(&ctx));
            let node = "127.0.0.1:8333";
            for params in [
                json!({"node": node, "command": "onetry", "v2transport": requested}),
                json!([node, "add", requested]),
            ] {
                let error = handler.dispatch("addnode", &params).expect_err("conflict");
                assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER);
            }
            assert!(ctx.network.p2p.added_nodes().is_empty());
            handler
                .dispatch("addnode", &json!([node, "onetry"]))
                .expect("rejected requests did not consume queue capacity");
            handler
                .dispatch("addnode", &json!([node, "add"]))
                .expect("pin with default transport");
            assert!(matches!(
                handler.dispatch("addnode", &json!([node, "remove", requested])),
                Err(RpcError::InvalidParameter(_))
            ));
            assert!(matches!(
                handler.dispatch("addnode", &json!([node, "remove", "false"])),
                Err(RpcError::InvalidType(_))
            ));
            assert_eq!(ctx.network.p2p.added_nodes()[0].name, node);
        }
    }

    #[test]
    fn addnode_skips_queueing_while_network_is_inactive() {
        let ctx = Arc::new(Context::new());
        ctx.network.p2p.set_network_active(false);

        let persisted = bitcoin_rs_p2p::PeerEndpoint::Ip(SocketAddr::from(([127, 0, 0, 1], 8333)));
        let result = addnode(&ctx, &json!(["127.0.0.1:8333", "add"]));
        assert!(result.is_ok());
        assert_eq!(
            ctx.network.p2p.added_nodes().as_slice(),
            &[bitcoin_rs_p2p::AddedNodeRecord {
                endpoint: persisted,
                name: "127.0.0.1:8333".to_owned()
            }]
        );

        ctx.network.p2p.set_network_active(true);
        let result = addnode(&ctx, &json!(["127.0.0.2:8333", "onetry"]));
        assert!(result.is_ok());
    }

    #[test]
    fn addnode_add_persists_node() {
        let ctx = Arc::new(Context::new());
        let result = addnode(&ctx, &json!(["127.0.0.1:8333", "add"]))
            .unwrap_or_else(|err| panic!("addnode failed: {err}"));

        assert!(result.is_null());
        assert_eq!(
            ctx.network.p2p.added_nodes().as_slice(),
            &[bitcoin_rs_p2p::AddedNodeRecord {
                endpoint: bitcoin_rs_p2p::PeerEndpoint::from(([127, 0, 0, 1], 8333)),
                name: "127.0.0.1:8333".to_owned()
            }]
        );
    }

    #[test]
    fn addnode_returns_error_when_outbound_queue_is_full() {
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                outbound_queue_limit: 1,
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        p2p.add_node_onetry(
            SocketAddr::from(([127, 0, 0, 1], 8333)).into(),
            "127.0.0.1:8333",
        )
        .unwrap_or_else(|err| panic!("failed to fill outbound queue: {err}"));
        let mut ctx = Context::new();
        ctx.network.p2p = Arc::clone(&p2p);
        let ctx = Arc::new(ctx);

        let result = addnode(&ctx, &json!(["127.0.0.2:8333", "onetry"]));

        assert!(matches!(result, Err(RpcError::Internal(_))));
    }

    #[test]
    fn addnode_add_persists_when_outbound_queue_is_full() {
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                outbound_queue_limit: 1,
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        p2p.add_node_onetry(
            SocketAddr::from(([127, 0, 0, 1], 8333)).into(),
            "127.0.0.1:8333",
        )
        .unwrap_or_else(|err| panic!("failed to fill outbound queue: {err}"));
        let mut ctx = Context::new();
        ctx.network.p2p = Arc::clone(&p2p);
        let ctx = Arc::new(ctx);

        let result = addnode(&ctx, &json!(["127.0.0.2:8333", "add"]))
            .unwrap_or_else(|err| panic!("addnode failed: {err}"));

        assert!(result.is_null());
        let added = ctx.network.p2p.added_nodes();
        assert_eq!(
            added.as_slice(),
            [bitcoin_rs_p2p::AddedNodeRecord {
                endpoint: bitcoin_rs_p2p::PeerEndpoint::from(([127, 0, 0, 2], 8333)),
                name: "127.0.0.2:8333".to_owned()
            }]
        );
    }

    #[test]
    fn addnode_rejects_manually_banned_subnet() {
        let ctx = Arc::new(Context::new());
        if let Err(err) = setban(&ctx, &json!(["127.0.0.0/24", "add"])) {
            panic!("setban failed: {err}");
        }

        let result = addnode(&ctx, &json!(["127.0.0.1:8333", "add"]));

        assert!(matches!(
            result,
            Err(RpcError::InvalidParams("node is banned"))
        ));
        assert_eq!(ctx.network.p2p.added_nodes().as_slice(), &[]);
    }

    fn regtest_context(
        v2_transport: bool,
        v2_only: bool,
        full_slots: usize,
        block_slots: usize,
        queue_limit: usize,
    ) -> Arc<Context> {
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                v2_transport,
                v2_only,
                magic: bitcoin::p2p::Magic::REGTEST,
                outbound_full_relay_slots: full_slots,
                outbound_block_relay_slots: block_slots,
                outbound_queue_limit: queue_limit,
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        let mut ctx = Context::new();
        ctx.chain.chain_network = Network::Regtest;
        ctx.network.peer_table = p2p.table();
        ctx.network.p2p = p2p;
        Arc::new(ctx)
    }

    // API-02, P2P-12
    #[test]
    fn addconnection_refuses_non_regtest_before_queueing() {
        let ctx = context_with_v2_transport(true, false);
        let handler = crate::Handler::new(Arc::clone(&ctx));
        for params in [
            json!(["127.0.0.1:8333", "feeler", true]),
            json!(["127.0.0.1:8333", "bogus", false]),
            json!({"address": "127.0.0.1:8333", "connection_type": "feeler", "v2transport": true}),
        ] {
            let error = handler
                .dispatch("addconnection", &params)
                .expect_err("non-regtest refusal");
            assert!(
                matches!(&error, RpcError::Misc(message) if message == "addconnection is for regression testing (-regtest mode) only."),
                "unexpected refusal: {error:?}"
            );
            assert_eq!(error.code(), -1);
        }
        handler
            .dispatch("addnode", &json!(["127.0.0.1:8333", "onetry"]))
            .expect("refusals consumed no queue slot");
        assert!(matches!(
            handler.dispatch("addnode", &json!(["127.0.0.2:8333", "onetry"])),
            Err(RpcError::Internal(_))
        ));
    }

    // API-02, P2P-12
    #[test]
    fn addconnection_returns_object_for_positional_and_named_forms() {
        for (params, expected_type) in [
            (json!(["127.0.0.1:8333", " feeler ", false]), "feeler"),
            (
                json!({"address": "127.0.0.1:8333", "connection_type": "block-relay-only", "v2transport": true}),
                "block-relay-only",
            ),
            (
                json!({"args": ["127.0.0.1:8333"], "connection_type": "addr-fetch", "v2transport": false}),
                "addr-fetch",
            ),
            (
                json!({"address": "127.0.0.1:8333", "connection_type": "outbound-full-relay", "v2transport": false}),
                "outbound-full-relay",
            ),
        ] {
            let ctx = regtest_context(true, false, 8, 2, 8);
            let handler = crate::Handler::new(Arc::clone(&ctx));
            let result = handler
                .dispatch("addconnection", &params)
                .expect("regtest admission");
            assert_eq!(result["address"], json!("127.0.0.1:8333"));
            assert_eq!(result["connection_type"], json!(expected_type));
            assert!(
                ctx.network.p2p.added_nodes().is_empty(),
                "addconnection never pins a node"
            );
        }
    }

    // API-02, P2P-12
    #[test]
    fn addconnection_rejects_malformed_inputs_without_queueing() {
        let ctx = regtest_context(true, false, 8, 2, 1);
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let unknown = handler
            .dispatch("addconnection", &json!(["127.0.0.1:8333", "bogus", false]))
            .expect_err("unknown connection type");
        assert_eq!(unknown.code(), RpcError::CORE_INVALID_PARAMETER);
        for params in [
            json!(["127.0.0.1:8333", "feeler"]),
            json!([]),
            json!(["not-an-address", "feeler", false]),
        ] {
            assert!(
                handler.dispatch("addconnection", &params).is_err(),
                "malformed input must refuse: {params:?}"
            );
        }
        for params in [
            json!(["127.0.0.1:8333", "feeler", null]),
            json!(["127.0.0.1:8333", "feeler", "true"]),
            json!({"address": "127.0.0.1:8333", "connection_type": "feeler", "v2transport": 1}),
        ] {
            let error = handler
                .dispatch("addconnection", &params)
                .expect_err("v2transport must be a boolean");
            assert_eq!(error.code(), RpcError::CORE_INVALID_TYPE, "{params:?}");
        }
        assert!(matches!(
            handler.dispatch(
                "addconnection",
                &json!(["127.0.0.1:8333", "feeler", false, "extra"])
            ),
            Err(RpcError::Misc(_))
        ));
        handler
            .dispatch("addconnection", &json!(["127.0.0.1:8333", "feeler", false]))
            .expect("rejections consumed no queue slot");
    }

    // API-02, P2P-12
    #[test]
    fn addconnection_rejects_disabled_transports_with_core_messages() {
        let disabled = regtest_context(false, false, 8, 2, 8);
        let handler = crate::Handler::new(disabled);
        let refused = handler.dispatch("addconnection", &json!(["127.0.0.1:8333", "feeler", true]));
        assert!(matches!(
            &refused,
            Err(RpcError::InvalidParameter(message))
                if message == "Error: Adding v2transport connections requires -v2transport init flag to be set."
        ));
        let only = regtest_context(true, true, 8, 2, 8);
        let handler = crate::Handler::new(only);
        let error = handler
            .dispatch("addconnection", &json!(["127.0.0.1:8333", "feeler", false]))
            .expect_err("v1 conflicts with v2-only policy");
        assert_eq!(error.code(), RpcError::CORE_INVALID_PARAMETER);
    }

    // API-02, P2P-12
    #[test]
    fn addconnection_capacity_counts_pending_requests() {
        let ctx = regtest_context(false, false, 1, 1, 16);
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let admitted = |handler: &crate::Handler, address: &str, kind: &str| {
            handler
                .dispatch("addconnection", &json!([address, kind, false]))
                .unwrap_or_else(|err| panic!("{kind} to {address} refused: {err}"))
        };
        let refused = |handler: &crate::Handler, address: &str, kind: &str| {
            let error = handler
                .dispatch("addconnection", &json!([address, kind, false]))
                .expect_err("capacity refusal");
            assert!(
                matches!(error, RpcError::ClientNodeCapacityReached(_)),
                "{kind} to {address}: {error:?}"
            );
            assert_eq!(error.code(), -34);
        };
        admitted(&handler, "127.0.0.1:8333", "outbound-full-relay");
        refused(&handler, "127.0.0.2:8333", "outbound-full-relay");
        admitted(&handler, "127.0.0.3:8333", "block-relay-only");
        refused(&handler, "127.0.0.4:8333", "block-relay-only");
        refused(&handler, "127.0.0.5:8333", "addr-fetch");
        refused(&handler, "127.0.0.6:8333", "feeler");
        assert!(ctx.network.p2p.added_nodes().is_empty());
    }

    // API-02, P2P-12
    #[test]
    fn addconnection_rejects_banned_destination() {
        let ctx = regtest_context(false, false, 8, 2, 8);
        setban(&ctx, &json!(["127.0.0.0/24", "add"])).expect("setban");
        let handler = crate::Handler::new(Arc::clone(&ctx));
        assert!(matches!(
            handler.dispatch("addconnection", &json!(["127.0.0.1:8333", "feeler", false])),
            Err(RpcError::InvalidParams("node is banned"))
        ));
        handler
            .dispatch("addconnection", &json!(["127.0.1.1:8333", "feeler", false]))
            .expect("outside the banned subnet");
    }

    // API-02, P2P-12
    #[test]
    fn addconnection_skips_queueing_while_network_is_inactive() {
        let ctx = regtest_context(false, false, 8, 2, 1);
        ctx.network.p2p.set_network_active(false);
        let handler = crate::Handler::new(Arc::clone(&ctx));
        let result = handler
            .dispatch("addconnection", &json!(["127.0.0.1:8333", "feeler", false]))
            .expect("inactive network answers without dialing");
        assert_eq!(result["connection_type"], json!("feeler"));
        ctx.network.p2p.set_network_active(true);
        handler
            .dispatch("addconnection", &json!(["127.0.0.1:8333", "feeler", false]))
            .expect("first active request takes the only queue slot");
        let error = handler
            .dispatch("addconnection", &json!(["127.0.0.2:8333", "feeler", false]))
            .expect_err("queue is full");
        assert_eq!(error.code(), RpcError::CORE_CLIENT_NODE_CAPACITY_REACHED);
    }

    #[test]
    fn disconnectnode_rejects_bad_address() {
        let ctx = Arc::new(Context::new());
        let result = disconnectnode(&ctx, &json!(["definitely-not-an-address"]));
        assert!(result.is_err());
    }

    #[test]
    fn disconnectnode_rejects_unconnected_address() {
        let ctx = Arc::new(Context::new());
        let result = disconnectnode(&ctx, &json!(["127.0.0.1:8333"]));
        assert!(matches!(result, Err(RpcError::NotFound(_))));
    }

    #[test]
    fn disconnectnode_cancels_lease_and_removes_peer() {
        use bitcoin_rs_p2p::{PeerInfo, PeerLease};
        use crossbeam_channel::unbounded;

        let addr: SocketAddr = "127.0.0.1:8333".parse().expect("addr");
        let ctx = Context::new();
        let info = PeerInfo {
            wtxid_relay: false,
            relay_transactions: true,
            compact_block_relay: false,
            send_headers: false,
            endpoint: Some(bitcoin_rs_p2p::PeerEndpoint::Ip(addr)),
            network: bitcoin_rs_p2p::PeerEndpoint::Ip(addr).net(),
            addr: addr.into(),
            version: 70_016,
            services: 9,
            user_agent: "test".to_owned(),
            start_height: 0,
            best_known_height: 0,
            conn_time: 0,
            inbound: false,
            addr_bind: bitcoin_rs_p2p::TransportRemote::new(addr),
            time_offset: 0,
            counters: Arc::new(bitcoin_rs_p2p::PeerCounters::default()),
            transport: bitcoin_rs_p2p::TransportProtocol::V1,
        };
        let (tx, _rx) = unbounded();
        let lease = PeerLease::new(tx);
        ctx.network
            .peer_table
            .register(bitcoin_rs_p2p::PeerEndpoint::Ip(addr), lease.clone());
        ctx.network
            .peer_table
            .publish_info(bitcoin_rs_p2p::PeerEndpoint::Ip(addr), &lease, info);
        let ctx = Arc::new(ctx);

        let result = disconnectnode(&ctx, &json!([addr.to_string().as_str()]))
            .unwrap_or_else(|err| panic!("disconnectnode failed: {err}"));
        assert!(result.is_null());
        assert!(lease.is_cancelled());
        assert!(ctx.network.peer_table.is_empty());
        assert_eq!(ctx.network.peer_table.infos(), []);
    }

    fn peer_info_at(addr: SocketAddr) -> bitcoin_rs_p2p::PeerInfo {
        let endpoint = bitcoin_rs_p2p::PeerEndpoint::Ip(addr);
        bitcoin_rs_p2p::PeerInfo {
            wtxid_relay: false,
            relay_transactions: true,
            compact_block_relay: false,
            send_headers: false,
            addr: endpoint.into(),
            endpoint: Some(endpoint),
            network: endpoint.net(),
            version: 70_016,
            services: 9,
            user_agent: "test".to_owned(),
            start_height: 0,
            best_known_height: 0,
            conn_time: 0,
            inbound: false,
            addr_bind: bitcoin_rs_p2p::TransportRemote::new(addr),
            time_offset: 0,
            counters: Arc::new(bitcoin_rs_p2p::PeerCounters::default()),
            transport: bitcoin_rs_p2p::TransportProtocol::V1,
        }
    }

    fn register_pending_peer(ctx: &Context, addr: SocketAddr) -> bitcoin_rs_p2p::PeerLease {
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = bitcoin_rs_p2p::PeerLease::new(tx);
        ctx.network
            .peer_table
            .register(bitcoin_rs_p2p::PeerEndpoint::Ip(addr), lease.clone());
        lease
    }

    fn register_peer(ctx: &Context, addr: SocketAddr) -> bitcoin_rs_p2p::PeerLease {
        let lease = register_pending_peer(ctx, addr);
        let endpoint = bitcoin_rs_p2p::PeerEndpoint::Ip(addr);
        assert!(
            ctx.network
                .peer_table
                .publish_info(endpoint, &lease, peer_info_at(addr))
        );
        lease
    }

    #[test]
    fn getpeerinfo_rows_match_the_pinned_v31_row() -> Result<(), crate::test_error::TestError> {
        use std::collections::BTreeSet;

        let ctx = Context::new();
        let _lease = register_peer(&ctx, "127.0.0.1:9101".parse()?);
        let ctx = Arc::new(ctx);

        let wire = getpeerinfo(&ctx, &json!(null))?;
        let typed: v31::GetPeerInfo = sonic_rs::from_str(&sonic_rs::to_string(&wire)?)?;
        let pinned = sonic_rs::to_value(&typed)?;

        let keys = |rows: &Value, keep_null: bool| -> Option<BTreeSet<String>> {
            let row = rows.as_array()?.first()?.as_object()?;
            Some(
                row.iter()
                    .filter(|(_, field)| keep_null || !field.is_null())
                    .map(|(key, _)| key.to_owned())
                    .collect(),
            )
        };
        let wire_keys =
            keys(&wire, true).ok_or("the wire row is a one-element array of objects")?;
        let pinned_keys =
            keys(&pinned, false).ok_or("the pinned row is a one-element array of objects")?;
        assert_eq!(wire_keys, pinned_keys);

        let row = wire
            .as_array()
            .and_then(|rows| rows.first())
            .ok_or("the wire row is a one-element array")?;
        for key in [
            "connection_type",
            "presynced_headers",
            "synced_headers",
            "synced_blocks",
            "inflight",
        ] {
            assert!(row.get(key).is_some(), "{key} must stay populated: {row:?}");
        }
        Ok(())
    }

    fn fields_but_id(
        row: &Value,
    ) -> Result<std::collections::BTreeMap<&str, &Value>, crate::test_error::TestError> {
        let object = row.as_object().ok_or("rows are objects")?;
        Ok(object.iter().filter(|(key, _)| *key != "id").collect())
    }

    #[test]
    fn getpeerinfo_row_carries_ids_above_u32_max_exactly()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Context::new();
        let _lease = register_peer(&ctx, "127.0.0.1:9102".parse()?);
        let sessions = ctx.network.peer_table.sessions();
        let session = sessions.first().ok_or("the fixture session is listed")?;
        let peer = session
            .info
            .as_ref()
            .ok_or("the fixture session completed its handshake")?;

        let ids = [
            u64::from(u32::MAX),
            u64::from(u32::MAX) + 1,
            u64::from(u32::MAX) + 2,
            u64::MAX - 1,
        ];
        assert_eq!(
            peer_info_wire(session, peer, 0.0).id,
            session.lease.node_id(),
            "the projection takes the id from the session's own lease"
        );
        let rows = ids
            .iter()
            .map(|&id| PeerInfoWire {
                id,
                ..peer_info_wire(session, peer, 0.0)
            })
            .collect::<Vec<_>>();
        let rendered = typed_to_sonic_omitting_nulls(&rows)?;
        let Some(rendered) = rendered.as_array() else {
            return Err("getpeerinfo must return an array".into());
        };

        let rendered_ids = rendered
            .iter()
            .map(|row| row.get("id").and_then(JsonValueTrait::as_u64))
            .collect::<Vec<_>>();
        assert_eq!(rendered_ids, ids.map(Some));

        let Some((first, rest)) = rendered.split_first() else {
            return Err("the rendered rows are not empty".into());
        };
        let expected = fields_but_id(first)?;
        for row in rest {
            assert_eq!(fields_but_id(row)?, expected);
        }
        Ok(())
    }

    #[test]
    fn disconnectnode_nodeid_above_u32_max_never_aliases_a_live_connection()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Context::new();
        let lease = register_peer(&ctx, "127.0.0.1:9103".parse()?);
        let ctx = Arc::new(ctx);

        let wide = lease.node_id() + (u64::from(u32::MAX) + 1);
        let refused = crate::Handler::new(Arc::clone(&ctx))
            .dispatch("disconnectnode", &json!({ "nodeid": wide }));
        assert!(
            matches!(refused, Err(RpcError::NotFound(_))),
            "a wide selector is well-formed but names no connection"
        );
        assert!(!lease.is_cancelled());
        Ok(())
    }

    #[test]
    fn getpeerinfo_ids_are_connection_identities_not_positions()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Context::new();
        let addr_a: SocketAddr = "127.0.0.1:9001".parse()?;
        let addr_b: SocketAddr = "127.0.0.1:9002".parse()?;
        let addr_c: SocketAddr = "127.0.0.1:9003".parse()?;
        let lease_a = register_peer(&ctx, addr_a);
        let lease_b = register_peer(&ctx, addr_b);
        let lease_c = register_peer(&ctx, addr_c);
        let ctx = Arc::new(ctx);

        let first = getpeerinfo(&ctx, &json!(null))?;
        let Some(rows) = first.as_array() else {
            return Err("getpeerinfo must return an array".into());
        };
        let ids: Vec<u64> = rows
            .iter()
            .map(|row| {
                row.get("id")
                    .and_then(JsonValueTrait::as_u64)
                    .ok_or("every row carries an id")
            })
            .collect::<Result<_, _>>()?;
        assert_eq!(
            ids,
            [lease_a.node_id(), lease_b.node_id(), lease_c.node_id()],
            "the reported id is the connection's own, in connection order"
        );

        assert!(ctx.network.p2p.disconnect_ready_node_id(lease_a.node_id()));
        let after = getpeerinfo(&ctx, &json!(null))?;
        let Some(rows) = after.as_array() else {
            return Err("getpeerinfo must return an array".into());
        };
        let ids: Vec<u64> = rows
            .iter()
            .map(|row| {
                row.get("id")
                    .and_then(JsonValueTrait::as_u64)
                    .ok_or("every row carries an id")
            })
            .collect::<Result<_, _>>()?;
        assert_eq!(ids, [lease_b.node_id(), lease_c.node_id()]);
        assert!(!lease_b.is_cancelled());
        assert!(!lease_c.is_cancelled());
        Ok(())
    }

    #[test]
    fn disconnectnode_nodeid_never_disconnects_a_replacement_at_the_same_address()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Context::new();
        let addr: SocketAddr = "127.0.0.1:8333".parse()?;
        let selected = register_peer(&ctx, addr);
        let selected_id = selected.node_id();

        let replacement = register_peer(&ctx, addr);
        assert!(selected.is_cancelled());
        let replacement_id = replacement.node_id();
        assert_ne!(selected_id, replacement_id);
        let ctx = Arc::new(ctx);

        let stale = disconnectnode(&ctx, &json!(["", selected_id]));
        assert!(
            matches!(stale, Err(RpcError::NotFound(_))),
            "the named connection is gone, so the call must refuse instead of hitting its successor: {stale:?}"
        );
        assert!(
            !replacement.is_cancelled(),
            "the replacement was never named and must survive"
        );
        assert_eq!(ctx.network.peer_table.len(), 1);

        let named = disconnectnode(&ctx, &json!(["", replacement_id]))
            .unwrap_or_else(|err| panic!("disconnectnode failed: {err}"));
        assert!(named.is_null());
        assert!(replacement.is_cancelled());
        assert!(ctx.network.peer_table.is_empty());
        Ok(())
    }

    #[test]
    fn disconnectnode_nodeid_addresses_an_anonymous_inbound_session()
    -> Result<(), crate::test_error::TestError> {
        use bitcoin_rs_p2p::{PeerInfo, PeerLease};
        use crossbeam_channel::unbounded;

        let ctx = Context::new();
        let (tx, _rx) = unbounded();
        let anon = PeerLease::new_inbound(tx);
        assert!(!ctx.network.peer_table.register_unidentified(anon.clone()));
        let info = PeerInfo {
            wtxid_relay: false,
            relay_transactions: true,
            compact_block_relay: false,
            send_headers: false,
            addr: bitcoin_rs_p2p::PeerRemote::AnonymousTor(anon.connection_id()),
            endpoint: None,
            network: bitcoin_rs_consensus::primitives::NetworkLabel::Onion,
            version: 70_016,
            services: 0,
            user_agent: "anon".to_owned(),
            start_height: 0,
            best_known_height: 0,
            conn_time: 0,
            inbound: true,
            addr_bind: bitcoin_rs_p2p::TransportRemote::new("127.0.0.1:9000".parse()?),
            time_offset: 0,
            counters: Arc::new(bitcoin_rs_p2p::PeerCounters::default()),
            transport: bitcoin_rs_p2p::TransportProtocol::V1,
        };
        let published = ctx
            .network
            .peer_table
            .publish_info_unidentified(&anon, info);
        assert!(published);
        let node_id = anon.node_id();
        let handle = bitcoin_rs_p2p::PeerRemote::AnonymousTor(anon.connection_id()).to_string();
        let ctx = Arc::new(ctx);

        let peers = getpeerinfo(&ctx, &json!(null))?;
        let Some(rows) = peers.as_array() else {
            return Err("getpeerinfo must return an array".into());
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].get("addr").and_then(JsonValueTrait::as_str),
            Some(handle.as_str())
        );
        assert_eq!(
            rows[0].get("id").and_then(JsonValueTrait::as_u64),
            Some(node_id)
        );

        let result = disconnectnode(&ctx, &json!(["", node_id]))
            .unwrap_or_else(|err| panic!("disconnectnode failed: {err}"));
        assert!(result.is_null());
        assert!(anon.is_cancelled());
        assert!(ctx.network.peer_table.is_empty());
        Ok(())
    }

    #[test]
    fn disconnectnode_address_and_nodeid_is_a_conjunction_under_replacement()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Context::new();
        let addr: SocketAddr = "127.0.0.1:8350".parse()?;
        let selected = register_peer(&ctx, addr);
        let selected_id = selected.node_id();
        let replacement = register_peer(&ctx, addr);
        let replacement_id = replacement.node_id();
        let ctx = Arc::new(ctx);
        let address = addr.to_string();

        let stale = disconnectnode(&ctx, &json!([address.as_str(), selected_id]));
        assert!(
            matches!(stale, Err(RpcError::NotFound(_))),
            "the stale id must not resolve to the connection now at the address: {stale:?}"
        );
        assert!(!replacement.is_cancelled());
        assert_eq!(ctx.network.peer_table.len(), 1);

        let other: SocketAddr = "127.0.0.1:8351".parse()?;
        let wrong_address = other.to_string();
        let wrong = disconnectnode(&ctx, &json!([wrong_address.as_str(), replacement_id]));
        assert!(
            matches!(wrong, Err(RpcError::NotFound(_))),
            "the id names a connection at a different address: {wrong:?}"
        );
        assert!(!replacement.is_cancelled());

        let matched = disconnectnode(&ctx, &json!([address.as_str(), replacement_id]))
            .unwrap_or_else(|err| panic!("disconnectnode failed: {err}"));
        assert!(matched.is_null());
        assert!(replacement.is_cancelled());
        assert!(ctx.network.peer_table.is_empty());
        Ok(())
    }

    #[test]
    fn disconnectnode_accepts_a_named_nodeid_alone_and_keeps_address_precedence()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Context::new();
        let addr: SocketAddr = "127.0.0.1:8360".parse()?;
        let lease = register_peer(&ctx, addr);
        let node_id = lease.node_id();
        let ctx = Arc::new(ctx);

        assert!(matches!(
            disconnectnode(&ctx, &json!(["not-an-address", node_id])),
            Err(RpcError::InvalidParams(_))
        ));
        assert!(!lease.is_cancelled());

        let named = crate::Handler::new(Arc::clone(&ctx))
            .dispatch("disconnectnode", &json!({ "nodeid": node_id }))
            .unwrap_or_else(|err| panic!("disconnectnode failed: {err}"));
        assert!(named.is_null());
        assert!(lease.is_cancelled());
        assert!(ctx.network.peer_table.is_empty());
        Ok(())
    }

    #[test]
    fn disconnectnode_address_only_still_selects_by_address()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Context::new();
        let addr: SocketAddr = "127.0.0.1:8340".parse()?;
        let lease = register_peer(&ctx, addr);
        let ctx = Arc::new(ctx);

        let result = disconnectnode(&ctx, &json!([addr.to_string().as_str()]))
            .unwrap_or_else(|err| panic!("disconnectnode failed: {err}"));
        assert!(result.is_null());
        assert!(lease.is_cancelled());
        assert!(ctx.network.peer_table.is_empty());
        assert!(matches!(
            disconnectnode(&ctx, &json!(["not-an-address"])),
            Err(RpcError::InvalidParams(_))
        ));
        Ok(())
    }

    #[test]
    fn disconnectnode_address_only_ignores_a_session_still_handshaking()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Context::new();
        let addr: SocketAddr = "127.0.0.1:8370".parse()?;
        let pending = register_pending_peer(&ctx, addr);
        let ctx = Arc::new(ctx);
        let address = addr.to_string();

        let refused = disconnectnode(&ctx, &json!([address.as_str()]));
        assert!(
            matches!(refused, Err(RpcError::NotFound(_))),
            "a handshaking session is not a connected node: {refused:?}"
        );
        assert!(!pending.is_cancelled());
        assert_eq!(ctx.network.peer_table.len(), 1);

        assert!(ctx.network.peer_table.publish_info(
            bitcoin_rs_p2p::PeerEndpoint::Ip(addr),
            &pending,
            peer_info_at(addr)
        ));
        let accepted = disconnectnode(&ctx, &json!([address.as_str()]))
            .unwrap_or_else(|err| panic!("disconnectnode failed: {err}"));
        assert!(accepted.is_null());
        assert!(pending.is_cancelled());
        assert!(ctx.network.peer_table.is_empty());
        Ok(())
    }

    #[test]
    fn disconnectnode_identity_forms_ignore_a_session_still_handshaking()
    -> Result<(), crate::test_error::TestError> {
        let ctx = Context::new();
        let addr: SocketAddr = "127.0.0.1:8371".parse()?;
        let pending = register_pending_peer(&ctx, addr);
        let node_id = pending.node_id();
        let ctx = Arc::new(ctx);
        let address = addr.to_string();

        let handler = crate::Handler::new(Arc::clone(&ctx));
        for params in [
            json!(["", node_id]),
            json!([address.as_str(), node_id]),
            json!({ "nodeid": node_id }),
        ] {
            let refused = handler.dispatch("disconnectnode", &params);
            assert!(
                matches!(refused, Err(RpcError::NotFound(_))),
                "{params:?}: {refused:?}"
            );
            assert!(!pending.is_cancelled());
        }
        assert_eq!(ctx.network.peer_table.len(), 1);
        Ok(())
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod admin_rpc_tests {
    use super::*;
    use alloc::sync::Arc;
    use sonic_rs::{JsonContainerTrait, JsonValueTrait, json};

    #[test]
    fn getaddednodeinfo_returns_empty_array() {
        let ctx = Arc::new(Context::new());
        let result = getaddednodeinfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getaddednodeinfo failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array, got {result:?}");
        };
        assert!(arr.is_empty());
    }

    #[test]
    fn listbanned_returns_empty_array() {
        let ctx = Arc::new(Context::new());
        let result =
            listbanned(&ctx, &json!(null)).unwrap_or_else(|err| panic!("listbanned failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array, got {result:?}");
        };
        assert!(arr.is_empty());
    }

    #[test]
    fn setnetworkactive_stores_and_echoes_state() {
        for active in [true, false] {
            let ctx = Arc::new(Context::new());
            let result = setnetworkactive(&ctx, &json!([active]))
                .unwrap_or_else(|err| panic!("setnetworkactive failed: {err}"));
            assert_eq!(result.as_bool(), Some(active));
            assert_eq!(ctx.network.p2p.network_active(), active);
        }
    }

    /// Core accepts named params on setnetworkactive (`RPCHelpMan` "state";
    /// `src/rpc/net.cpp`), and `feature_loadblock.py` calls exactly that form
    /// through authproxy (`setnetworkactive(state=False)`).
    #[test]
    fn setnetworkactive_binds_the_named_state_argument() {
        let ctx = Arc::new(Context::new());
        let named = setnetworkactive(&ctx, &json!({"state": false}))
            .unwrap_or_else(|err| panic!("named setnetworkactive failed: {err}"));
        assert_eq!(named.as_bool(), Some(false));
        assert!(!ctx.network.p2p.network_active());

        // Unknown names keep Core's -8 "Unknown named parameter".
        assert!(matches!(
            setnetworkactive(&ctx, &json!({"unknown": false})),
            Err(RpcError::InvalidParameter(_))
        ));
    }

    #[test]
    fn addnode_binds_named_arguments_in_cores_order() {
        let handler = crate::Handler::new(Arc::new(Context::new()));
        let node = "127.0.0.1:8333";
        for params in [
            json!({"node": node, "command": "remove"}),
            json!([node, "remove"]),
            json!({"args": [node], "command": "remove"}),
        ] {
            handler
                .dispatch("addnode", &json!([node, "add"]))
                .expect("add node");
            let result = handler.dispatch("addnode", &params).expect("remove node");
            assert!(result.is_null());
        }
        assert!(matches!(
            handler.dispatch(
                "addnode",
                &json!({"node": node, "command": "remove", "bogus": true})
            ),
            Err(RpcError::InvalidParameter(_))
        ));
    }

    #[test]
    fn setnetworkactive_false_cancels_all_leases() {
        use bitcoin_rs_p2p::PeerLease;
        use crossbeam_channel::unbounded;

        let addr_a: SocketAddr = "127.0.0.1:8333".parse().expect("addr");
        let addr_b: SocketAddr = "127.0.0.2:8333".parse().expect("addr");
        let ctx = Context::new();
        let (tx_a, _rx_a) = unbounded();
        let (tx_b, _rx_b) = unbounded();
        let lease_a = PeerLease::new(tx_a);
        let lease_b = PeerLease::new(tx_b);
        ctx.network
            .peer_table
            .register(bitcoin_rs_p2p::PeerEndpoint::Ip(addr_a), lease_a.clone());
        ctx.network
            .peer_table
            .register(bitcoin_rs_p2p::PeerEndpoint::Ip(addr_b), lease_b.clone());
        let ctx = Arc::new(ctx);

        let _ = setnetworkactive(&ctx, &json!([false]))
            .unwrap_or_else(|err| panic!("setnetworkactive failed: {err}"));
        assert!(lease_a.is_cancelled());
        assert!(lease_b.is_cancelled());
        assert_eq!(ctx.network.peer_table.len(), 2);
    }

    #[test]
    fn getnetworkinfo_reports_network_active_state() {
        let ctx = Arc::new(Context::new());
        ctx.network.p2p.set_network_active(false);
        let result = getnetworkinfo(&ctx, &json!(null))
            .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"));
        assert_eq!(
            result
                .get("networkactive")
                .and_then(JsonValueTrait::as_bool),
            Some(false)
        );
    }
    #[test]
    fn setban_accepts_add_and_remove() {
        let ctx = Arc::new(Context::new());
        assert!(setban(&ctx, &json!(["10.0.0.1:8333", "add"])).is_ok());
        let result = match listbanned(&ctx, &json!(null)) {
            Ok(result) => result,
            Err(err) => panic!("listbanned failed: {err}"),
        };
        let Some(arr) = result.as_array() else {
            panic!("expected array, got {result:?}");
        };
        let Some(entry) = arr.first() else {
            panic!("expected one ban entry");
        };
        assert_eq!(
            entry.get("address").and_then(JsonValueTrait::as_str),
            Some("10.0.0.1/32")
        );
        assert!(setban(&ctx, &json!(["10.0.0.1:8333", "remove"])).is_ok());
        assert_eq!(ctx.network.p2p.banned().as_slice(), &[]);
    }

    #[test]
    fn setban_rejects_unknown_command() {
        let ctx = Arc::new(Context::new());
        let result = setban(&ctx, &json!(["10.0.0.1:8333", "frobnicate"]));
        assert!(result.is_err());
    }
}
#[cfg(test)]
mod ban_state_tests {
    use super::*;
    use alloc::sync::Arc;
    use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value, json};

    fn listbanned_ok(ctx: &Arc<Context>) -> Value {
        match listbanned(ctx, &json!(null)) {
            Ok(result) => result,
            Err(err) => panic!("listbanned failed: {err}"),
        }
    }

    fn setban_ok(ctx: &Arc<Context>, target: &str, command: &str) {
        if let Err(err) = setban(ctx, &json!([target, command])) {
            panic!("setban failed: {err}");
        }
    }

    fn clearbanned_ok(ctx: &Arc<Context>) {
        if let Err(err) = clearbanned(ctx, &json!(null)) {
            panic!("clearbanned failed: {err}");
        }
    }

    fn list_addresses(ctx: &Arc<Context>) -> Vec<String> {
        let result = listbanned_ok(ctx);
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        arr.iter()
            .filter_map(|entry| entry.get("address").and_then(JsonValueTrait::as_str))
            .map(str::to_owned)
            .collect()
    }

    fn sole_address(ctx: &Arc<Context>) -> String {
        let addresses = list_addresses(ctx);
        assert_eq!(addresses.len(), 1);
        let Some(address) = addresses.first() else {
            panic!("expected one ban address");
        };
        address.to_owned()
    }

    #[test]
    fn listbanned_returns_added_entries() {
        let ctx = Arc::new(Context::new());
        setban_ok(&ctx, "192.168.1.1:8333", "add");
        let result = listbanned_ok(&ctx);
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        let Some(entry) = arr.first() else {
            panic!("expected one ban entry");
        };
        assert_eq!(
            entry.get("address").and_then(JsonValueTrait::as_str),
            Some("192.168.1.1/32")
        );
        assert!(
            entry.get("ban_reason").is_none(),
            "ban_reason must stay absent from listbanned entries: {entry:?}"
        );
        let Some(created) = entry.get("ban_created").and_then(JsonValueTrait::as_u64) else {
            panic!("ban_created missing");
        };
        let Some(until) = entry.get("banned_until").and_then(JsonValueTrait::as_u64) else {
            panic!("banned_until missing");
        };
        assert!(until >= created);
    }

    #[test]
    fn setban_cidr_add_list_roundtrip() {
        let ctx = Arc::new(Context::new());
        setban_ok(&ctx, "10.0.0.0/8", "add");

        assert_eq!(sole_address(&ctx), "10.0.0.0/8");
    }

    #[test]
    fn setban_normalizes_host_bits() {
        let ctx = Arc::new(Context::new());
        setban_ok(&ctx, "192.168.1.99/24", "add");

        assert_eq!(sole_address(&ctx), "192.168.1.0/24");
    }

    #[test]
    fn setban_bare_ip_stores_single_address_subnet() {
        let ctx = Arc::new(Context::new());
        setban_ok(&ctx, "192.168.1.99", "add");

        assert_eq!(sole_address(&ctx), "192.168.1.99/32");
    }

    #[test]
    fn setban_ipv6_cidr_canonicalizes() {
        let ctx = Arc::new(Context::new());
        setban_ok(&ctx, "2001:db8::1/64", "add");

        assert_eq!(sole_address(&ctx), "2001:db8::/64");
    }

    #[test]
    fn setban_rejects_invalid_subnet() {
        let ctx = Arc::new(Context::new());
        let result = setban(&ctx, &json!(["10.0.0.1/33", "add"]));

        assert!(matches!(result, Err(RpcError::InvalidParams(_))));
    }

    #[test]
    fn setban_remove_matches_exact_subnet() {
        let ctx = Arc::new(Context::new());
        setban_ok(&ctx, "10.0.0.0/24", "add");
        setban_ok(&ctx, "10.0.0.1", "add");

        setban_ok(&ctx, "10.0.0.1", "remove");

        assert_eq!(list_addresses(&ctx), vec!["10.0.0.0/24".to_owned()]);
    }

    #[test]
    fn clearbanned_empties_vec() {
        let ctx = Arc::new(Context::new());
        setban_ok(&ctx, "192.168.1.1", "add");
        clearbanned_ok(&ctx);
        assert_eq!(ctx.network.p2p.banned().as_slice(), &[]);
    }

    #[test]
    fn getaddednodeinfo_returns_persisted_entries() {
        let ctx = Arc::new(Context::new());
        let _ = addnode(&ctx, &json!(["127.0.0.1:8333", "add"]))
            .unwrap_or_else(|err| panic!("addnode failed: {err}"));
        let result = getaddednodeinfo(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getaddednodeinfo failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        assert_eq!(arr.len(), 1);
        assert_eq!(
            arr[0].get("addednode").and_then(JsonValueTrait::as_str),
            Some("127.0.0.1:8333")
        );
        assert_eq!(
            arr[0].get("connected").and_then(JsonValueTrait::as_bool),
            Some(false)
        );
    }

    #[test]
    fn getaddednodeinfo_matches_equivalent_endpoint_spellings() {
        let ctx = Arc::new(Context::new());
        let _ = addnode(&ctx, &json!(["[::1]:8333", "add"]))
            .unwrap_or_else(|err| panic!("addnode failed: {err}"));
        let result = getaddednodeinfo(&ctx, &json!(["[0:0:0:0:0:0:0:1]:8333"]))
            .unwrap_or_else(|err| panic!("getaddednodeinfo failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        assert_eq!(arr.len(), 1);
        assert_eq!(
            arr[0].get("addednode").and_then(JsonValueTrait::as_str),
            Some("[::1]:8333")
        );
        let err = getaddednodeinfo(&ctx, &json!(["127.0.0.1:8334"]))
            .err()
            .unwrap_or_else(|| panic!("expected error for unknown node"));
        assert_eq!(err.code(), -24);
    }

    #[test]
    fn getaddednodeinfo_reports_mapped_ipv4_session_connected() {
        use bitcoin_rs_p2p::PeerLease;
        use crossbeam_channel::unbounded;

        let ctx = Context::new();
        let addr: SocketAddr = "127.0.0.1:8333"
            .parse()
            .unwrap_or_else(|error| panic!("canonical addr: {error}"));
        let (tx, _rx) = unbounded();
        let lease = PeerLease::new(tx);
        ctx.network
            .peer_table
            .register(bitcoin_rs_p2p::PeerEndpoint::Ip(addr), lease.clone());
        let ctx = Arc::new(ctx);
        let _ = addnode(&ctx, &json!(["[::ffff:127.0.0.1]:8333", "add"]))
            .unwrap_or_else(|err| panic!("addnode failed: {err}"));

        let result = getaddednodeinfo(&ctx, &json!(["[::ffff:127.0.0.1]:8333"]))
            .unwrap_or_else(|err| panic!("getaddednodeinfo failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        assert_eq!(arr.len(), 1);
        assert_eq!(
            arr[0].get("addednode").and_then(JsonValueTrait::as_str),
            Some("[::ffff:127.0.0.1]:8333")
        );
        assert_eq!(
            arr[0].get("connected").and_then(JsonValueTrait::as_bool),
            Some(true)
        );
        let Some(addresses) = arr[0].get("addresses").and_then(|value| value.as_array()) else {
            panic!("expected addresses: {result:?}");
        };
        assert_eq!(addresses.len(), 1);

        let canonical = getaddednodeinfo(&ctx, &json!(["127.0.0.1:8333"]))
            .unwrap_or_else(|err| panic!("getaddednodeinfo failed: {err}"));
        let Some(canonical_arr) = canonical.as_array() else {
            panic!("expected array: {canonical:?}");
        };
        assert_eq!(canonical_arr.len(), 1);
        assert_eq!(
            canonical_arr[0]
                .get("addednode")
                .and_then(JsonValueTrait::as_str),
            Some("[::ffff:127.0.0.1]:8333")
        );
        assert_eq!(canonical_arr[0], arr[0]);
    }

    #[test]
    fn getaddednodeinfo_reports_one_entry_for_both_alias_spellings() {
        let ctx = Arc::new(Context::new());
        let _ = addnode(&ctx, &json!(["127.0.0.1:8333", "add"]))
            .unwrap_or_else(|err| panic!("addnode failed: {err}"));
        for spelling in ["[::ffff:127.0.0.1]:8333", "127.0.0.1:8333"] {
            let err = addnode(&ctx, &json!([spelling, "add"]))
                .err()
                .unwrap_or_else(|| panic!("a duplicate endpoint must be refused: {spelling}"));
            assert_eq!(err.code(), -23);
        }
        for spelling in ["127.0.0.1:8333", "[::ffff:127.0.0.1]:8333"] {
            let result = getaddednodeinfo(&ctx, &json!([spelling]))
                .unwrap_or_else(|err| panic!("getaddednodeinfo failed: {err}"));
            let Some(arr) = result.as_array() else {
                panic!("expected array: {result:?}");
            };
            assert_eq!(arr.len(), 1, "one entry for {spelling}: {result}");
        }
        let _ = addnode(&ctx, &json!(["[::ffff:127.0.0.1]:8333", "remove"]))
            .unwrap_or_else(|err| panic!("addnode remove failed: {err}"));
        for spelling in ["127.0.0.1:8333", "[::ffff:127.0.0.1]:8333"] {
            let err = getaddednodeinfo(&ctx, &json!([spelling]))
                .err()
                .unwrap_or_else(|| panic!("removed node must not be reported: {spelling}"));
            assert_eq!(err.code(), -24);
        }
    }

    #[test]
    fn getaddednodeinfo_reports_the_connected_session_address() {
        use bitcoin_rs_p2p::PeerLease;
        use crossbeam_channel::unbounded;

        let ctx = Context::new();
        let session: SocketAddr = "127.0.0.1:8333"
            .parse()
            .unwrap_or_else(|error| panic!("session addr: {error}"));
        let (tx, _rx) = unbounded();
        let lease = PeerLease::new(tx);
        let endpoint = bitcoin_rs_p2p::PeerEndpoint::Ip(session);
        ctx.network.peer_table.register(endpoint, lease.clone());
        let info = bitcoin_rs_p2p::PeerInfo {
            addr: session.into(),
            endpoint: Some(endpoint),
            network: endpoint.net(),
            version: 70016,
            wtxid_relay: false,
            relay_transactions: true,
            compact_block_relay: false,
            send_headers: false,
            services: 9,
            user_agent: String::new(),
            start_height: 0,
            best_known_height: 0,
            conn_time: 0,
            inbound: false,
            addr_bind: bitcoin_rs_p2p::TransportRemote::new(session),
            time_offset: 0,
            counters: Arc::new(bitcoin_rs_p2p::PeerCounters::default()),
            transport: bitcoin_rs_p2p::TransportProtocol::V1,
        };
        assert!(ctx.network.peer_table.publish_info(endpoint, &lease, info));
        let ctx = Arc::new(ctx);
        let _ = addnode(&ctx, &json!(["[::ffff:127.0.0.1]:8333", "add"]))
            .unwrap_or_else(|err| panic!("addnode failed: {err}"));

        let result = getaddednodeinfo(&ctx, &json!(["[::ffff:127.0.0.1]:8333"]))
            .unwrap_or_else(|err| panic!("getaddednodeinfo failed: {err}"));
        let Some(address) = result
            .as_array()
            .and_then(|entries| entries.first())
            .and_then(|entry| entry.get("addresses"))
            .and_then(|value| value.as_array())
            .and_then(|addresses| addresses.first())
            .and_then(|address| address.get("address"))
            .and_then(JsonValueTrait::as_str)
        else {
            panic!("expected one connected address: {result:?}");
        };
        assert_eq!(address, "127.0.0.1:8333");
        assert!(
            disconnectnode(&ctx, &json!([address])).is_ok(),
            "the reported address must name the live session"
        );
        assert!(lease.is_cancelled());
    }

    #[test]
    fn addnode_removes_an_i2p_name_by_the_added_string() {
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                overlay: bitcoin_rs_p2p::overlay::OverlayConfig {
                    i2p_sam: Some(
                        "127.0.0.1:7656"
                            .parse()
                            .unwrap_or_else(|error| panic!("SAM addr: {error}")),
                    ),
                    ..bitcoin_rs_p2p::overlay::OverlayConfig::default()
                },
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        let endpoint =
            bitcoin_rs_p2p::PeerEndpoint::new(bitcoin_rs_p2p::PeerAddress::I2p([7; 32]), 8333);
        p2p.add_node(endpoint, "peername.i2p:8333")
            .unwrap_or_else(|err| panic!("addnode failed: {err}"));
        let mut ctx = Context::new();
        ctx.network.p2p = Arc::clone(&p2p);
        let ctx = Arc::new(ctx);

        let _ = addnode(&ctx, &json!(["peername.i2p:8333", "remove"]))
            .unwrap_or_else(|err| panic!("addnode remove failed: {err}"));
        assert!(p2p.added_nodes().is_empty());
        match getaddednodeinfo(&ctx, &json!(["peername.i2p:8333"])) {
            Err(err) => assert_eq!(err.code(), -24),
            Ok(value) => panic!("removed node must not be reported, got {value}"),
        }
        for absent in ["peername.i2p:8333", "never-added.invalid:8333"] {
            let err = addnode(&ctx, &json!([absent, "remove"]))
                .err()
                .unwrap_or_else(|| panic!("removing an absent node must fail: {absent}"));
            assert_eq!(err.code(), -24);
        }
    }

    #[test]
    fn addnode_rejects_a_stored_i2p_name_before_resolution() {
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                overlay: bitcoin_rs_p2p::overlay::OverlayConfig {
                    i2p_sam: Some(
                        "127.0.0.1:7656"
                            .parse()
                            .unwrap_or_else(|error| panic!("SAM addr: {error}")),
                    ),
                    ..bitcoin_rs_p2p::overlay::OverlayConfig::default()
                },
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        let endpoint =
            bitcoin_rs_p2p::PeerEndpoint::new(bitcoin_rs_p2p::PeerAddress::I2p([7; 32]), 8333);
        p2p.add_node(endpoint, "peername.i2p:8333")
            .unwrap_or_else(|err| panic!("addnode failed: {err}"));
        let mut ctx = Context::new();
        ctx.network.p2p = Arc::clone(&p2p);
        let ctx = Arc::new(ctx);

        let err = addnode(&ctx, &json!(["peername.i2p:8333", "add"]))
            .err()
            .unwrap_or_else(|| panic!("adding a stored i2p name must fail"));
        assert_eq!(err.code(), -23);
        assert_eq!(p2p.added_nodes().len(), 1);
    }

    #[test]
    fn getaddednodeinfo_matches_the_accepted_name_beside_the_endpoint() {
        let i2p_sam: SocketAddr = "127.0.0.1:7656"
            .parse()
            .unwrap_or_else(|error| panic!("SAM addr: {error}"));
        let p2p = Arc::new(bitcoin_rs_p2p::P2pService::new(
            bitcoin_rs_p2p::P2pServiceConfig {
                overlay: bitcoin_rs_p2p::overlay::OverlayConfig {
                    i2p_sam: Some(i2p_sam),
                    ..bitcoin_rs_p2p::overlay::OverlayConfig::default()
                },
                ..bitcoin_rs_p2p::P2pServiceConfig::default()
            },
            bitcoin_rs_consensus::latch::LatchReader::fixture_never(),
        ));
        let endpoint =
            bitcoin_rs_p2p::PeerEndpoint::new(bitcoin_rs_p2p::PeerAddress::I2p([7; 32]), 8333);
        p2p.add_node(endpoint, "peername.i2p:8333")
            .unwrap_or_else(|err| panic!("addnode failed: {err}"));
        let mut ctx = Context::new();
        ctx.network.p2p = Arc::clone(&p2p);
        let ctx = Arc::new(ctx);

        let result = getaddednodeinfo(&ctx, &json!(["peername.i2p:8333"]))
            .unwrap_or_else(|err| panic!("getaddednodeinfo failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        assert_eq!(arr.len(), 1);
        assert_eq!(
            arr[0].get("addednode").and_then(JsonValueTrait::as_str),
            Some("peername.i2p:8333")
        );

        let spelled = getaddednodeinfo(&ctx, &json!([endpoint.to_string()]))
            .unwrap_or_else(|err| panic!("getaddednodeinfo failed: {err}"));
        let Some(spelled_arr) = spelled.as_array() else {
            panic!("expected array: {spelled:?}");
        };
        assert_eq!(spelled_arr.len(), 1);
        assert_eq!(spelled_arr[0], arr[0]);

        let unknown = getaddednodeinfo(&ctx, &json!(["other.i2p:8333"]));
        let error = unknown
            .err()
            .unwrap_or_else(|| panic!("expected error for unknown name"));
        assert_eq!(error.code(), -24);
    }
}

#[cfg(test)]
mod peer_counter_tests {
    use alloc::sync::Arc;
    use std::io::{Read as _, Write as _};
    use std::net::SocketAddr;

    use bitcoin_rs_p2p::{CountingStream, PeerCounters, PeerInfo, PeerLease, PeerTable};
    use crossbeam_channel::unbounded;
    use sonic_rs::{JsonContainerTrait as _, JsonValueTrait, json};

    use super::{getnetworkinfo, getpeerinfo};
    use crate::context::Context;

    fn peer(addr: &str, bind: &str, time_offset: i64, counters: Arc<PeerCounters>) -> PeerInfo {
        inbound_peer(addr, bind, time_offset, counters)
    }

    fn inbound_peer(
        addr: &str,
        bind: &str,
        time_offset: i64,
        counters: Arc<PeerCounters>,
    ) -> PeerInfo {
        let parse = |text: &str| -> SocketAddr {
            text.parse()
                .unwrap_or_else(|_| panic!("test address {text} must parse"))
        };
        PeerInfo {
            wtxid_relay: false,
            relay_transactions: true,
            compact_block_relay: false,
            send_headers: false,
            endpoint: Some(bitcoin_rs_p2p::PeerEndpoint::Ip(parse(addr))),
            network: bitcoin_rs_p2p::PeerEndpoint::Ip(parse(addr)).net(),
            addr: parse(addr).into(),
            version: 70_016,
            services: 0,
            user_agent: "/test/".to_owned(),
            start_height: 0,
            best_known_height: 0,
            conn_time: 0,
            inbound: true,
            addr_bind: bitcoin_rs_p2p::TransportRemote::new(parse(bind)),
            time_offset,
            counters,
            transport: bitcoin_rs_p2p::TransportProtocol::V1,
        }
    }

    fn outbound_peer(
        addr: &str,
        bind: &str,
        time_offset: i64,
        counters: Arc<PeerCounters>,
    ) -> PeerInfo {
        let mut info = inbound_peer(addr, bind, time_offset, counters);
        info.inbound = false;
        info
    }

    fn outbound_peers(offsets: &[i64]) -> Vec<PeerInfo> {
        offsets
            .iter()
            .enumerate()
            .map(|(index, offset)| {
                outbound_peer(
                    &format!("127.0.0.1:{}", index + 1),
                    &format!("127.0.0.1:{}", 1000 + index),
                    *offset,
                    Arc::new(PeerCounters::default()),
                )
            })
            .collect()
    }

    fn context_with(peers: Vec<PeerInfo>) -> Arc<Context> {
        let peer_table = PeerTable::new();
        for info in peers {
            let (tx, _rx) = unbounded();
            let lease = PeerLease::new(tx);
            let Some(endpoint) = info.endpoint else {
                panic!("identified test peer missing endpoint");
            };
            peer_table.register(endpoint, lease.clone());
            peer_table.publish_info(endpoint, &lease, info);
        }
        let mut ctx = Context::new();
        ctx.network.peer_table = Arc::new(peer_table);
        Arc::new(ctx)
    }

    fn first_peer(ctx: &Arc<Context>) -> sonic_rs::Value {
        let result = getpeerinfo(ctx, &json!(null))
            .unwrap_or_else(|err| panic!("getpeerinfo failed: {err}"));
        let Some(entry) = result.as_array().and_then(|array| array.first()) else {
            panic!("getpeerinfo returned no peers: {result:?}");
        };
        entry.clone()
    }

    #[test]
    fn getpeerinfo_reports_what_the_connection_actually_moved() {
        let counters = Arc::new(PeerCounters::default());
        {
            let mut sent = CountingStream::new(Vec::new(), Arc::clone(&counters));
            let _written = sent
                .write(&[0_u8; 42])
                .unwrap_or_else(|error| panic!("write failed: {error}"));
            let mut received =
                CountingStream::new(std::io::Cursor::new(vec![1_u8; 7]), Arc::clone(&counters));
            let mut buffer = [0_u8; 7];
            let _read = received
                .read(&mut buffer)
                .unwrap_or_else(|error| panic!("read failed: {error}"));
        }

        let ctx = context_with(vec![peer(
            "127.0.0.1:8333",
            "10.0.0.2:51234",
            0,
            Arc::clone(&counters),
        )]);
        let entry = first_peer(&ctx);

        assert_eq!(
            entry.get("bytessent").and_then(JsonValueTrait::as_u64),
            Some(42)
        );
        assert_eq!(
            entry.get("bytesrecv").and_then(JsonValueTrait::as_u64),
            Some(7)
        );
        assert_ne!(
            entry.get("lastsend").and_then(JsonValueTrait::as_u64),
            Some(0),
            "a connection that sent something has a last-send time"
        );
        assert_ne!(
            entry.get("lastrecv").and_then(JsonValueTrait::as_u64),
            Some(0)
        );
    }

    #[test]
    fn getpeerinfo_reports_the_bind_address_not_the_peer_address() {
        let ctx = context_with(vec![peer(
            "203.0.113.7:8333",
            "10.0.0.2:51234",
            0,
            Arc::new(PeerCounters::default()),
        )]);
        let entry = first_peer(&ctx);

        assert_eq!(
            entry.get("addr").and_then(JsonValueTrait::as_str),
            Some("203.0.113.7:8333")
        );
        assert_eq!(
            entry.get("addrbind").and_then(JsonValueTrait::as_str),
            Some("10.0.0.2:51234")
        );
    }

    #[test]
    fn getpeerinfo_reports_the_peers_clock_offset() {
        for offset in [-90_i64, 0, 120] {
            let ctx = context_with(vec![peer(
                "127.0.0.1:8333",
                "127.0.0.1:1234",
                offset,
                Arc::new(PeerCounters::default()),
            )]);
            assert_eq!(
                first_peer(&ctx)
                    .get("timeoffset")
                    .and_then(JsonValueTrait::as_i64),
                Some(offset)
            );
        }
    }

    #[test]
    fn getpeerinfo_reports_the_negotiated_transport() {
        let mut session_id = [0_u8; 32];
        session_id[0] = 0xab;
        session_id[31] = 0x01;
        for (transport, kind, id) in [
            (bitcoin_rs_p2p::TransportProtocol::V1, "v1", String::new()),
            (
                bitcoin_rs_p2p::TransportProtocol::V2 { session_id },
                "v2",
                format!("ab{}01", "00".repeat(30)),
            ),
        ] {
            let mut info = peer(
                "127.0.0.1:8333",
                "127.0.0.1:1234",
                0,
                Arc::new(PeerCounters::default()),
            );
            info.transport = transport;
            let ctx = context_with(vec![info]);
            let row = first_peer(&ctx);
            assert_eq!(
                row.get("transport_protocol_type")
                    .and_then(JsonValueTrait::as_str),
                Some(kind)
            );
            assert_eq!(
                row.get("session_id").and_then(JsonValueTrait::as_str),
                Some(id.as_str())
            );
        }
    }

    #[test]
    fn getnetworkinfo_timeoffset_is_the_median_of_its_peers() {
        let ctx = context_with(outbound_peers(&[10, 20, 30, 40, 100_000]));

        let result = getnetworkinfo(&ctx, &json!(null))
            .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"));

        assert_eq!(
            result.get("timeoffset").and_then(JsonValueTrait::as_i64),
            Some(30),
            "the outlier must not move the median"
        );
    }

    #[test]
    fn getnetworkinfo_timeoffset_ignores_inbound_peers() {
        let mut peers = outbound_peers(&[10, 10, 10, 10, 10]);
        for index in 0..9 {
            peers.push(inbound_peer(
                &format!("127.0.0.2:{}", index + 1),
                &format!("127.0.0.1:{}", 2000 + index),
                3_600,
                Arc::new(PeerCounters::default()),
            ));
        }
        let ctx = context_with(peers);

        let result = getnetworkinfo(&ctx, &json!(null))
            .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"));

        assert_eq!(
            result.get("timeoffset").and_then(JsonValueTrait::as_i64),
            Some(10),
            "inbound peers must not be sampled, however many of them there are"
        );
    }

    #[test]
    fn getnetworkinfo_timeoffset_needs_five_samples() {
        let four = context_with(outbound_peers(&[3_600, 3_600, 3_600, 3_600]));
        assert_eq!(
            getnetworkinfo(&four, &json!(null))
                .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"))
                .get("timeoffset")
                .and_then(JsonValueTrait::as_i64),
            Some(0),
            "four samples is below Core's floor, so there is no offset to report"
        );

        let five = context_with(outbound_peers(&[3_600, 3_600, 3_600, 3_600, 3_600]));
        assert_eq!(
            getnetworkinfo(&five, &json!(null))
                .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"))
                .get("timeoffset")
                .and_then(JsonValueTrait::as_i64),
            Some(3_600),
            "one more sample crosses the floor and the offset is reported"
        );
    }

    #[test]
    fn extreme_offsets_are_reported_at_their_own_magnitude() {
        for extreme in [i64::MAX, i64::MIN, i64::MAX - 1, i64::MIN + 1] {
            let ctx = context_with(outbound_peers(&[
                i64::MIN,
                i64::MIN,
                extreme,
                extreme,
                i64::MAX,
                i64::MAX,
            ]));
            let reported = getnetworkinfo(&ctx, &json!(null))
                .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"))
                .get("timeoffset")
                .and_then(JsonValueTrait::as_i64);

            let Some(reported) = reported else {
                panic!("time_offset missing for {extreme}");
            };
            assert!(
                [i64::MIN, i64::MAX, extreme].contains(&reported),
                "{reported} is not one of the offsets any peer reported"
            );
            assert_ne!(
                reported,
                extreme / 2,
                "an extreme offset must not come back halved"
            );
        }
    }

    #[test]
    fn getnetworkinfo_timeoffset_does_not_interpolate() {
        let ctx = context_with(outbound_peers(&[10, 20, 30, 40, 50, 60]));

        assert_eq!(
            getnetworkinfo(&ctx, &json!(null))
                .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"))
                .get("timeoffset")
                .and_then(JsonValueTrait::as_i64),
            Some(40),
            "the upper of the two middle values, not their average"
        );
    }

    #[test]
    fn getpeerinfo_omits_ping_times_it_has_never_measured() {
        let ctx = context_with(vec![peer(
            "127.0.0.1:8333",
            "127.0.0.1:1234",
            0,
            Arc::new(PeerCounters::default()),
        )]);
        let entry = first_peer(&ctx);

        assert!(entry.get("pingtime").is_none(), "{entry:?}");
        assert!(entry.get("minping").is_none(), "{entry:?}");
        assert!(entry.get("pingwait").is_none(), "{entry:?}");
    }

    fn release_version(release: &str) -> i64 {
        release
            .split('.')
            .take(3)
            .map(|part| {
                part.chars()
                    .take_while(char::is_ascii_digit)
                    .collect::<String>()
            })
            .zip([10_000_i64, 100, 1])
            .map(|(digits, scale)| digits.parse().unwrap_or(0) * scale)
            .sum()
    }

    #[test]
    fn getnetworkinfo_version_tracks_the_release() {
        let result = getnetworkinfo(&Arc::new(Context::new()), &json!(null))
            .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"));

        let subversion = result.get("subversion").and_then(JsonValueTrait::as_str);
        let release = subversion
            .and_then(|value| value.split(':').nth(1))
            .and_then(|value| value.strip_suffix('/'))
            .unwrap_or_else(|| panic!("unexpected subversion: {subversion:?}"));
        assert_eq!(
            result.get("version").and_then(JsonValueTrait::as_i64),
            Some(release_version(release))
        );
    }

    #[test]
    fn getnetworkinfo_timeoffset_is_zero_without_peers() {
        let result = getnetworkinfo(&Arc::new(Context::new()), &json!(null))
            .unwrap_or_else(|err| panic!("getnetworkinfo failed: {err}"));
        assert_eq!(
            result.get("timeoffset").and_then(JsonValueTrait::as_i64),
            Some(0)
        );
    }

    #[test]
    fn getpeerinfo_projects_per_message_byte_accounting() {
        use std::collections::BTreeMap;

        let counters = Arc::new(PeerCounters::default());
        // A received pong frame (24 header + 8 nonce) and an unaccounted
        // command folding into *other*, plus one sent version frame.
        counters.record_msg_recv("pong", 32);
        counters.record_msg_recv("frobnicate", 99);
        counters.record_msg_sent("version", 86);

        let ctx = context_with(vec![peer(
            "127.0.0.1:9103",
            "10.0.0.2:51234",
            0,
            Arc::clone(&counters),
        )]);
        let entry = first_peer(&ctx);
        let map = |key: &str| -> BTreeMap<String, u64> {
            let value = sonic_rs::to_string(
                entry
                    .get(key)
                    .unwrap_or_else(|| panic!("{key} missing: {entry:?}")),
            )
            .unwrap_or_else(|error| panic!("serialize {key} failed: {error}"));
            sonic_rs::from_str(&value).unwrap_or_else(|error| panic!("parse {key} failed: {error}"))
        };

        assert_eq!(
            map("bytesrecv_per_msg"),
            BTreeMap::from([("*other*".to_owned(), 99), ("pong".to_owned(), 32)])
        );
        assert_eq!(
            map("bytessent_per_msg"),
            BTreeMap::from([("version".to_owned(), 86)])
        );

        // Core v31.1's functional connect_nodes polls exactly this predicate
        // on every multi-node setup (test_framework.py check_bytesrecv).
        let pong = map("bytesrecv_per_msg")["pong"];
        assert!(pong >= 29, "a framed pong must clear the framework wait");
    }
}

#[cfg(test)]
#[expect(clippy::expect_used)]
mod getnodeaddresses_tests {
    use super::*;
    use alloc::sync::Arc;
    use bitcoin_rs_p2p::{PeerInfo, PeerLease};
    use sonic_rs::{JsonContainerTrait, JsonValueTrait, json};

    fn peer(addr: &str, services: u64) -> PeerInfo {
        let parsed: SocketAddr = addr.parse().expect("addr");
        PeerInfo {
            wtxid_relay: false,
            relay_transactions: true,
            compact_block_relay: false,
            send_headers: false,
            endpoint: Some(bitcoin_rs_p2p::PeerEndpoint::Ip(parsed)),
            network: bitcoin_rs_p2p::PeerEndpoint::Ip(parsed).net(),
            addr: parsed.into(),
            version: 70_016,
            services,
            user_agent: "test".to_owned(),
            start_height: 0,
            best_known_height: 0,
            conn_time: 100,
            inbound: false,
            addr_bind: bitcoin_rs_p2p::TransportRemote::new(parsed),
            time_offset: 0,
            counters: Arc::new(bitcoin_rs_p2p::PeerCounters::default()),
            transport: bitcoin_rs_p2p::TransportProtocol::V1,
        }
    }

    fn add_peer(ctx: &Context, info: PeerInfo) {
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = PeerLease::new(tx);
        ctx.network
            .peer_table
            .register(info.endpoint.expect("identified test peer"), lease.clone());
        ctx.network.peer_table.publish_info(
            info.endpoint.expect("identified test peer"),
            &lease,
            info,
        );
    }

    #[test]
    fn anonymous_handles_are_visible_and_disconnectable_but_not_destinations() {
        let ctx = Context::new();
        let (tx, _rx) = crossbeam_channel::unbounded();
        let lease = PeerLease::new_inbound(tx);
        let remote = bitcoin_rs_p2p::PeerRemote::AnonymousTor(lease.connection_id());
        let mut info = peer("127.0.0.1:8333", 9);
        info.addr = remote;
        info.endpoint = None;
        info.network = bitcoin_rs_consensus::primitives::NetworkLabel::Onion;
        info.inbound = true;
        ctx.network.peer_table.register(remote, lease.clone());
        ctx.network.peer_table.publish_info(remote, &lease, info);
        let ctx = Arc::new(ctx);
        let listed = getpeerinfo(&ctx, &json!([])).expect("peer info");
        let row = &listed.as_array().expect("peers")[0];
        let handle = remote.to_string();
        assert_eq!(
            row.get("addr").and_then(JsonValueTrait::as_str),
            Some(handle.as_str())
        );
        assert_eq!(
            row.get("network").and_then(JsonValueTrait::as_str),
            Some("onion")
        );
        let destinations = getnodeaddresses(&ctx, &json!([0])).expect("destinations");
        assert_eq!(destinations.as_array().expect("addresses").len(), 0);
        assert!(addnode(&ctx, &json!([handle.as_str(), "add"])).is_err());
        assert!(disconnectnode(&ctx, &json!([handle.as_str()])).is_ok());
        assert!(lease.is_cancelled());
        assert!(ctx.network.peer_table.is_empty());
    }

    #[test]
    fn empty_context_returns_empty_array() {
        let ctx = Arc::new(Context::new());
        let result = getnodeaddresses(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getnodeaddresses failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        assert!(arr.is_empty());
    }

    #[test]
    fn returns_live_peer_addresses() {
        let ctx = Context::new();
        add_peer(&ctx, peer("127.0.0.1:8333", 9));
        let ctx = Arc::new(ctx);
        let result = getnodeaddresses(&ctx, &json!([0]))
            .unwrap_or_else(|err| panic!("getnodeaddresses failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        assert_eq!(arr.len(), 1);
        let entry = &arr[0];
        assert_eq!(
            entry.get("address").and_then(JsonValueTrait::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            entry.get("port").and_then(JsonValueTrait::as_u64),
            Some(8333)
        );
        assert_eq!(
            entry.get("services").and_then(JsonValueTrait::as_u64),
            Some(9)
        );
        assert_eq!(
            entry.get("network").and_then(JsonValueTrait::as_str),
            Some("ipv4")
        );
    }

    #[test]
    fn deduplicates_peer_and_added_node() {
        let ctx = Context::new();
        add_peer(&ctx, peer("127.0.0.1:8333", 9));
        ctx.network
            .p2p
            .add_node(
                bitcoin_rs_p2p::parse_endpoint("127.0.0.1:8333").expect("addr"),
                "127.0.0.1:8333",
            )
            .expect("add_node");
        let ctx = Arc::new(ctx);
        let result = getnodeaddresses(&ctx, &json!([0]))
            .unwrap_or_else(|err| panic!("getnodeaddresses failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        assert_eq!(arr.len(), 1);
    }

    #[test]
    fn count_limits_results() {
        let ctx = Context::new();
        add_peer(&ctx, peer("127.0.0.1:8333", 9));
        add_peer(&ctx, peer("127.0.0.2:8333", 9));
        add_peer(&ctx, peer("127.0.0.3:8333", 9));
        let ctx = Arc::new(ctx);
        let result = getnodeaddresses(&ctx, &json!([2]))
            .unwrap_or_else(|err| panic!("getnodeaddresses failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        assert_eq!(arr.len(), 2);
    }

    #[test]
    fn default_count_returns_one() {
        let ctx = Context::new();
        add_peer(&ctx, peer("127.0.0.1:8333", 9));
        add_peer(&ctx, peer("127.0.0.2:8333", 9));
        let ctx = Arc::new(ctx);
        let result = getnodeaddresses(&ctx, &json!([]))
            .unwrap_or_else(|err| panic!("getnodeaddresses failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        assert_eq!(arr.len(), 1);
    }

    #[test]
    fn added_nodes_appear_when_no_live_peer() {
        let ctx = Context::new();
        ctx.network
            .p2p
            .add_node(
                bitcoin_rs_p2p::parse_endpoint("10.0.0.1:8333").expect("addr"),
                "10.0.0.1:8333",
            )
            .expect("add_node");
        let ctx = Arc::new(ctx);
        let result = getnodeaddresses(&ctx, &json!([0]))
            .unwrap_or_else(|err| panic!("getnodeaddresses failed: {err}"));
        let Some(arr) = result.as_array() else {
            panic!("expected array: {result:?}");
        };
        assert_eq!(arr.len(), 1);
        assert_eq!(
            arr[0].get("address").and_then(JsonValueTrait::as_str),
            Some("10.0.0.1")
        );
        assert_eq!(
            arr[0].get("services").and_then(JsonValueTrait::as_u64),
            Some(1)
        );
    }
}

#[cfg(test)]
mod setban_absolute_time_tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::ban_until_absolute;
    use crate::error::RpcError;

    #[test]
    fn absolute_bantime_compares_whole_epoch_seconds() -> Result<(), RpcError> {
        let now_seconds = 1_000;
        for nanos in [0, 1, 999_999_999] {
            let now = UNIX_EPOCH + Duration::new(now_seconds, nanos);
            for seconds in [0, now_seconds - 1] {
                let Err(error) = ban_until_absolute(now, seconds) else {
                    panic!("past absolute timestamp must be rejected");
                };
                assert_eq!(error.code(), -8);
                assert!(matches!(error, RpcError::InvalidParameter(_)));
            }
            for seconds in [now_seconds, now_seconds + 1] {
                assert_eq!(
                    ban_until_absolute(now, seconds)?,
                    UNIX_EPOCH + Duration::from_secs(seconds),
                    "current whole second and future timestamps are accepted"
                );
            }
        }
        Ok(())
    }
}
