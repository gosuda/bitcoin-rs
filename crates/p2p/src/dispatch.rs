use std::cell::RefCell;
use std::sync::Arc;

use bitcoin::bip152::BlockTransactionsRequest;
use bitcoin::hashes::Hash as _;
use bitcoin::p2p::message_blockdata::{GetHeadersMessage, Inventory};
use bitcoin_rs_consensus::primitives::{
    BlockHash, ConsensusEncode, Hash256, Header, Tx, Txid, Wtxid,
};

use crate::fsm::step;
use crate::handshake::{feature_messages, negotiated_features};
use crate::inv::{
    TransactionId, inventory_block_hash, inventory_tx_hash, is_within_inventory_bound,
    request_witness,
};
use crate::packages::{
    AncPkgInfo, GetPkgTxns, MSG_ANCPKGINFO, MSG_PKGTXNS, PKG_RELAY_ANC, PKG_RELAY_PKGTXNS, PkgTxns,
    SendPackages, combined_package_hash,
};
use crate::peer::{PackageRequest, Peer, PeerState};
use crate::wire::{MAX_HEADERS_MESSAGE_COUNT, MAX_MESSAGE_PAYLOAD, Message, PeerError};
use smallvec::SmallVec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommittedTip {
    pub height: u32,
    pub hash: BlockHash,
    pub prev_hash: BlockHash,
}

pub(crate) use crate::wire::MAX_LOCATOR_HASHES;

#[derive(Debug, Default)]
pub struct InventoryServing {
    pub not_found: Vec<Inventory>,
    pub halted: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterRequest {
    pub request: Message,
    pub expected_end: Option<u32>,
}

impl FilterRequest {
    #[must_use]
    pub const fn new(request: Message) -> Self {
        Self {
            request,
            expected_end: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterServing {
    Done,
    Pending(FilterRequest),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StaleTipHeaders {
    Headers(crate::staletip::StaleTipAnnouncement),
    TooMany,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BlockFetchError {
    #[error("Block header missing")]
    HeaderMissing,
    #[error("Block header invalid")]
    InvalidHeader,
    #[error("Block already downloaded")]
    AlreadyDownloaded,
    #[error("Cannot fetch a block outside the pending header chain")]
    UnsupportedTarget,
    #[error("Peer does not exist")]
    PeerNotFound,
    #[error("Pre-SegWit peer")]
    PeerCannotServe,
    #[error("Already requested from this peer")]
    AlreadyRequested,
    #[error("Block download busy; retry later")]
    Busy,
    #[error("Peer not fully connected")]
    SendFailed,
    #[error("Block sync unavailable")]
    SyncUnavailable,
}

pub trait BlockFetcher: Send + Sync {
    /// Success means the peer's outbound queue accepted the request, not that a body arrived.
    fn fetch_block_from_peer(&self, hash: Hash256, peer_id: u64) -> Result<(), BlockFetchError>;
}

pub trait ChainQuery: Send + Sync {
    fn recent_transaction(&self, _id: TransactionId) -> Option<Tx> {
        None
    }

    fn compact_filters_ready(&self) -> bool {
        false
    }

    fn serve_compact_filters(
        &self,
        _request: &FilterRequest,
        _headroom: &dyn Fn() -> bool,
        _send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
    ) -> Result<FilterServing, PeerError> {
        Ok(FilterServing::Done)
    }
    fn headers_after(
        &self,
        locator_hashes: &[BlockHash],
        stop_hash: BlockHash,
        limit: usize,
    ) -> Vec<Header>;

    fn serve_inventory_blocks(
        &self,
        items: &[Inventory],
        compact_version: Option<u64>,
        headroom: &dyn Fn() -> bool,
        serve: &mut dyn FnMut(Message) -> Result<(), PeerError>,
    ) -> Result<InventoryServing, PeerError>;

    fn block_transactions(
        &self,
        request: &BlockTransactionsRequest,
        compact_version: Option<u64>,
        headroom: &dyn Fn() -> bool,
    ) -> Result<Option<Message>, PeerError>;

    fn best_block_time(&self) -> Option<u32> {
        None
    }

    fn active_height(&self, _hash: BlockHash) -> Option<u32> {
        None
    }

    fn compact_block_for(
        &self,
        _height: u32,
        _hash: BlockHash,
        _compact_version: Option<u64>,
    ) -> Option<Message> {
        None
    }

    fn committed_tip(&self) -> Option<CommittedTip> {
        None
    }

    fn stale_tip_announcement(
        &self,
        tip: Hash256,
        peer_tips: &[Hash256],
    ) -> Option<StaleTipHeaders>;
}

pub trait TxInventory: Send + Sync {
    fn have_tx(&self, hash: Hash256, hash_is_wtxid: bool) -> bool;

    fn get_tx(&self, txid: Txid, last_inv_sequence: u64) -> Option<Tx>;

    fn get_tx_by_wtxid(&self, wtxid: Wtxid, last_inv_sequence: u64) -> Option<Tx>;

    fn transaction_sent(&self, _wtxid: Wtxid) {}

    fn transaction_send_committed(&self, _wtxid: Wtxid) {}

    fn transaction_send_failed(&self, _wtxid: Wtxid) {}

    fn resident_ancestor_package(&self, wtxid: Wtxid, last_inv_sequence: u64)
    -> Option<Vec<Wtxid>>;

    fn resident_package(&self, wtxids: &[Wtxid]) -> Option<Vec<Arc<Tx>>>;

    fn package_for_relay(&self, wtxids: &[Wtxid], last_inv_sequence: u64) -> Option<Vec<Arc<Tx>>>;
}

pub fn dispatch_inbound<S>(
    peer: &mut Peer<S>,
    message: &Message,
) -> Result<Vec<Message>, PeerError> {
    let responses = RefCell::new(Vec::new());
    dispatch_inbound_full(
        peer,
        message,
        None,
        None,
        None,
        &|| true,
        &|| true,
        &mut |response| {
            responses.borrow_mut().push(response);
            Ok(())
        },
        &mut |_| {},
        &mut |items| responses.borrow_mut().push(Message::GetData(items)),
    )?;
    Ok(responses.into_inner())
}

pub fn dispatch_inbound_full<S>(
    peer: &mut Peer<S>,
    message: &Message,
    chain: Option<&dyn ChainQuery>,
    tx_inventory: Option<&dyn TxInventory>,
    last_inv_sequence: Option<u64>,
    tx_relay_open: &dyn Fn() -> bool,
    headroom: &dyn Fn() -> bool,
    send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
    announce_block: &mut dyn FnMut(Hash256),
    announce_tx: &mut dyn FnMut(Vec<Inventory>),
) -> Result<(), PeerError> {
    match message {
        Message::Version(version) => {
            step(peer, message)?;
            reply_to_version(peer, version.version, send)?;
        }
        Message::Ping(nonce) => {
            step(peer, message)?;
            send(Message::Pong(*nonce))?;
        }
        Message::Inv(items) => {
            step(peer, message)?;
            receive_inv(
                peer,
                items,
                tx_inventory,
                tx_relay_open,
                announce_block,
                announce_tx,
            )?;
        }
        Message::GetHeaders(request) => {
            ensure_block_locator_within_bounds(
                &request.locator_hashes,
                "getheaders locator too large",
            )?;
            step(peer, message)?;
            send(headers_response(chain, request))?;
        }
        Message::GetCFilters(_) | Message::GetCFHeaders(_) | Message::GetCFCheckpt(_) => {
            step(peer, message)?;
            if peer.pending_filter_request.is_some() {
                return Err(PeerError::Io(std::io::Error::other(
                    "compact filter request already pending",
                )));
            }
            if let Some(chain) = chain
                && let FilterServing::Pending(remainder) = chain.serve_compact_filters(
                    &FilterRequest::new(message.clone()),
                    headroom,
                    send,
                )?
            {
                peer.pending_filter_request = Some(crate::peer::ParkedFilter::new(
                    remainder,
                    std::time::Instant::now(),
                ));
            }
        }
        Message::GetBlocks(request) => {
            ensure_block_locator_within_bounds(
                &request.locator_hashes,
                "getblocks locator too large",
            )?;
            step(peer, message)?;
        }
        Message::GetData(items) => {
            ensure_inventory_request_within_bounds(items)?;
            step(peer, message)?;
            ensure_getdata_package_types_negotiated(peer, items)?;
            serve_inbound_getdata(
                peer,
                chain,
                tx_inventory,
                last_inv_sequence,
                items,
                headroom,
                send,
            )?;
        }
        Message::AncPkgInfo(_)
        | Message::GetPkgTxns(_)
        | Message::PkgTxns(_)
        | Message::PkgTxnsPayload(_) => {
            step(peer, message)?;
            receive_package_message(
                peer,
                message,
                tx_inventory,
                last_inv_sequence,
                tx_relay_open,
                headroom,
                send,
            )?;
        }
        Message::GetBlockTxn(request) => {
            ensure_block_txn_indexes_valid(&request.txs_request)?;
            step(peer, message)?;
            let compact_version = peer.compact_blocks.servable_version();
            serve_block_txn(chain, &request.txs_request, compact_version, headroom, send)?;
        }
        _ => step(peer, message)?,
    }

    if peer.state == PeerState::Ready {
        tracing::trace!("peer handshake ready");
    }

    Ok(())
}

fn reply_to_version<S>(
    peer: &mut Peer<S>,
    remote_version: u32,
    send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
) -> Result<(), PeerError> {
    for response in feature_messages() {
        send(response)?;
    }
    for announcement in negotiated_features(peer, remote_version) {
        send(Message::Feature(announcement))?;
    }
    if let Some(versions) = peer.package_relay.unsent_offer() {
        send(Message::SendPackages(SendPackages { versions }))?;
        peer.package_relay.record_advertised(versions);
    }
    send(Message::Verack)
}

fn receive_inv<S>(
    peer: &Peer<S>,
    items: &[Inventory],
    tx_inventory: Option<&dyn TxInventory>,
    tx_relay_open: &dyn Fn() -> bool,
    announce_block: &mut dyn FnMut(Hash256),
    announce_tx: &mut dyn FnMut(Vec<Inventory>),
) -> Result<(), PeerError> {
    if items.iter().any(is_package_inventory) {
        return Err(PeerError::Misbehavior(
            "inv of a package-relay-only inventory type",
        ));
    }
    let relay_open = peer.local_transaction_relay && tx_relay_open();
    let mut requested = Vec::new();
    for item in items {
        if let Some(hash) = inventory_block_hash(item) {
            announce_block(hash);
            continue;
        }
        let Some(hash) = inventory_tx_hash(item) else {
            continue;
        };
        if !relay_open
            || tx_inventory.is_some_and(|inv| inv.have_tx(hash, matches!(item, Inventory::WTx(_))))
        {
            continue;
        }
        requested.push(*item);
    }
    if !requested.is_empty() {
        let witness = peer.remote_version.as_ref().is_some_and(|version| {
            version.services.to_u64() & bitcoin::p2p::ServiceFlags::WITNESS.to_u64() != 0
        });
        if witness {
            request_witness(&mut requested);
        }
        announce_tx(requested);
    }
    Ok(())
}

fn receive_package_message<S>(
    peer: &mut Peer<S>,
    message: &Message,
    tx_inventory: Option<&dyn TxInventory>,
    last_inv_sequence: Option<u64>,
    tx_relay_open: &dyn Fn() -> bool,
    headroom: &dyn Fn() -> bool,
    send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
) -> Result<(), PeerError> {
    match message {
        Message::AncPkgInfo(info) => {
            ensure_package_relay(
                peer,
                PKG_RELAY_ANC,
                "ancpkginfo without negotiated ancestor package relay",
            )?;
            if peer.local_transaction_relay && tx_relay_open() {
                peer.pending_package_request = package_request(tx_inventory, info);
            }
        }
        Message::GetPkgTxns(request) => {
            ensure_package_relay(
                peer,
                PKG_RELAY_PKGTXNS,
                "getpkgtxns without negotiated package transaction relay",
            )?;
            serve_getpkgtxns(tx_inventory, last_inv_sequence, request, headroom, send)?;
        }
        _ => ensure_package_relay(
            peer,
            PKG_RELAY_PKGTXNS,
            "pkgtxns without negotiated package transaction relay",
        )?,
    }
    Ok(())
}

fn is_package_inventory(item: &Inventory) -> bool {
    matches!(
        item,
        Inventory::Unknown {
            inv_type: MSG_ANCPKGINFO | MSG_PKGTXNS,
            ..
        }
    )
}

fn ensure_package_relay<S>(peer: &Peer<S>, bit: u64, error: &'static str) -> Result<(), PeerError> {
    if peer.package_relay_versions() & bit == 0 {
        return Err(PeerError::Misbehavior(error));
    }
    Ok(())
}

fn ensure_getdata_package_types_negotiated<S>(
    peer: &Peer<S>,
    items: &[Inventory],
) -> Result<(), PeerError> {
    for item in items {
        match item {
            Inventory::Unknown {
                inv_type: MSG_PKGTXNS,
                ..
            } => {
                return Err(PeerError::Misbehavior(
                    "getdata of a notfound-only package inventory type",
                ));
            }
            Inventory::Unknown {
                inv_type: MSG_ANCPKGINFO,
                ..
            } => ensure_package_relay(
                peer,
                PKG_RELAY_ANC,
                "getdata ancpkginfo without negotiated ancestor package relay",
            )?,
            _ => {}
        }
    }
    Ok(())
}

fn package_request(
    tx_inventory: Option<&dyn TxInventory>,
    info: &AncPkgInfo,
) -> Option<PackageRequest> {
    let subject = info.subject()?;
    let resident = |wtxid: &Wtxid| {
        tx_inventory.is_some_and(|inventory| {
            inventory
                .resident_package(std::slice::from_ref(wtxid))
                .is_some()
        })
    };
    if resident(&subject) {
        return None;
    }
    let wtxids: Vec<Wtxid> = info
        .wtxids
        .iter()
        .copied()
        .filter(|wtxid| !resident(wtxid))
        .collect();
    if wtxids.len() > crate::packages::MAX_PACKAGE_COUNT {
        return None;
    }
    Some(PackageRequest { subject, wtxids })
}

struct BroadcastMarks<'a> {
    inventory: &'a dyn TxInventory,
    wtxids: SmallVec<[Wtxid; 1]>,
}

impl<'a> BroadcastMarks<'a> {
    fn mark(inventory: &'a dyn TxInventory, wtxids: &[Wtxid]) -> Self {
        let mut guard = Self {
            inventory,
            wtxids: SmallVec::with_capacity(wtxids.len()),
        };
        for wtxid in wtxids {
            inventory.transaction_sent(*wtxid);
            guard.wtxids.push(*wtxid);
        }
        guard
    }

    fn commit(mut self) {
        for wtxid in &self.wtxids {
            self.inventory.transaction_send_committed(*wtxid);
        }
        self.wtxids.clear();
    }
}

impl Drop for BroadcastMarks<'_> {
    fn drop(&mut self) {
        for wtxid in &self.wtxids {
            self.inventory.transaction_send_failed(*wtxid);
        }
    }
}

fn serve_getpkgtxns(
    tx_inventory: Option<&dyn TxInventory>,
    last_inv_sequence: Option<u64>,
    request: &GetPkgTxns,
    headroom: &dyn Fn() -> bool,
    send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
) -> Result<(), PeerError> {
    if !headroom() {
        return Ok(());
    }
    let package = last_inv_sequence
        .zip(tx_inventory)
        .and_then(|(sequence, inventory)| {
            inventory
                .package_for_relay(&request.wtxids, sequence)
                .filter(|bodies| fits_one_frame(bodies))
                .map(|bodies| (inventory, bodies))
        });
    let Some((inventory, bodies)) = package else {
        return send(Message::NotFound(vec![Inventory::Unknown {
            inv_type: MSG_PKGTXNS,
            hash: combined_package_hash(&request.wtxids),
        }]));
    };
    let marks = BroadcastMarks::mark(inventory, &request.wtxids);
    send(Message::PkgTxns(PkgTxns {
        txs: bodies.iter().map(|tx| Tx::clone(tx)).collect(),
    }))?;
    marks.commit();
    Ok(())
}

fn fits_one_frame(bodies: &[Arc<Tx>]) -> bool {
    let count = u64::try_from(bodies.len()).unwrap_or(u64::MAX);
    let mut total = bitcoin_rs_consensus::primitives::varint::encoded_len(count);
    for tx in bodies {
        total = total.saturating_add(tx.consensus_size());
        if total > MAX_MESSAGE_PAYLOAD {
            return false;
        }
    }
    true
}

fn serve_ancpkginfo_item(
    tx_inventory: Option<&dyn TxInventory>,
    last_inv_sequence: Option<u64>,
    item: &Inventory,
    subject: Wtxid,
    headroom: &dyn Fn() -> bool,
    send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
    not_found: &mut Vec<Inventory>,
) -> Result<bool, PeerError> {
    if !headroom() {
        return Ok(false);
    }
    let package = last_inv_sequence
        .zip(tx_inventory)
        .and_then(|(sequence, inventory)| inventory.resident_ancestor_package(subject, sequence))
        .map(|wtxids| AncPkgInfo { wtxids })
        .filter(|info| info.subject() == Some(subject) && info.encode().is_ok());
    match package {
        Some(info) => send(Message::AncPkgInfo(info))?,
        None => not_found.push(*item),
    }
    Ok(true)
}

fn headers_response(chain: Option<&dyn ChainQuery>, request: &GetHeadersMessage) -> Message {
    let locator_hashes: Vec<BlockHash> = request
        .locator_hashes
        .iter()
        .map(|h| BlockHash(Hash256::from_le_bytes(h.as_byte_array())))
        .collect();
    let stop_hash = BlockHash(Hash256::from_le_bytes(request.stop_hash.as_byte_array()));
    let mut headers = chain.map_or_else(Vec::new, |chain| {
        chain.headers_after(&locator_hashes, stop_hash, MAX_HEADERS_MESSAGE_COUNT)
    });
    headers.truncate(MAX_HEADERS_MESSAGE_COUNT);
    Message::Headers(headers)
}

fn serve_inbound_getdata<S>(
    peer: &mut Peer<S>,
    chain: Option<&dyn ChainQuery>,
    tx_inventory: Option<&dyn TxInventory>,
    last_inv_sequence: Option<u64>,
    items: &[Inventory],
    headroom: &dyn Fn() -> bool,
    send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
) -> Result<(), PeerError> {
    if peer.has_parked_getdata() {
        return Err(PeerError::Io(std::io::Error::other(
            "getdata already parked",
        )));
    }
    let compact_version = peer.compact_blocks.servable_version();
    let mut not_found = Vec::new();
    let tail = serve_getdata(
        chain,
        tx_inventory,
        last_inv_sequence,
        compact_version,
        items,
        &mut not_found,
        headroom,
        send,
    )?;
    peer.pending_getdata = tail;
    peer.pending_notfound.extend(not_found);
    Ok(())
}

pub fn serve_getdata(
    chain: Option<&dyn ChainQuery>,
    tx_inventory: Option<&dyn TxInventory>,
    last_inv_sequence: Option<u64>,
    compact_version: Option<u64>,
    items: &[Inventory],
    not_found: &mut Vec<Inventory>,
    headroom: &dyn Fn() -> bool,
    send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
) -> Result<Vec<Inventory>, PeerError> {
    for (index, item) in items.iter().enumerate() {
        let served = match item {
            Inventory::Unknown {
                inv_type: MSG_ANCPKGINFO,
                hash,
            } => {
                let subject = Wtxid::from(Hash256::from_le_bytes(hash));
                serve_ancpkginfo_item(
                    tx_inventory,
                    last_inv_sequence,
                    item,
                    subject,
                    headroom,
                    send,
                    not_found,
                )?
            }
            Inventory::Transaction(_) | Inventory::WitnessTransaction(_) | Inventory::WTx(_) => {
                serve_tx_item(
                    tx_inventory,
                    chain,
                    last_inv_sequence,
                    item,
                    headroom,
                    send,
                    not_found,
                )?
            }
            _ => serve_block_item(chain, compact_version, item, headroom, send, not_found)?,
        };
        if !served {
            return Ok(items[index..].to_vec());
        }
    }
    if not_found.is_empty() {
        return Ok(Vec::new());
    }
    if !headroom() {
        return Ok(Vec::new());
    }
    send(Message::NotFound(std::mem::take(not_found)))?;
    Ok(Vec::new())
}

fn serve_tx_item(
    inv: Option<&dyn TxInventory>,
    chain: Option<&dyn ChainQuery>,
    last_inv_sequence: Option<u64>,
    item: &Inventory,
    headroom: &dyn Fn() -> bool,
    send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
    not_found: &mut Vec<Inventory>,
) -> Result<bool, PeerError> {
    if !headroom() {
        return Ok(false);
    }
    let found = match item {
        Inventory::Transaction(txid) | Inventory::WitnessTransaction(txid) => {
            let native = Txid::from(Hash256::from_le_bytes(txid.as_byte_array()));
            inv.zip(last_inv_sequence)
                .and_then(|(inventory, sequence)| inventory.get_tx(native, sequence))
                .or_else(|| {
                    chain.and_then(|query| query.recent_transaction(TransactionId::Txid(native)))
                })
        }
        Inventory::WTx(wtxid) => {
            let native = Wtxid::from(Hash256::from_le_bytes(wtxid.as_byte_array()));
            inv.zip(last_inv_sequence)
                .and_then(|(inventory, sequence)| inventory.get_tx_by_wtxid(native, sequence))
                .or_else(|| {
                    chain.and_then(|query| query.recent_transaction(TransactionId::Wtxid(native)))
                })
        }
        _ => None,
    };
    match found {
        Some(mut tx) => {
            let wtxid = tx.wtxid();
            if matches!(item, Inventory::Transaction(_)) {
                for input in &mut tx.inputs {
                    input.witness.clear();
                }
            }
            let marks = inv.map(|inventory| BroadcastMarks::mark(inventory, &[wtxid]));
            send(Message::Tx(tx))?;
            if let Some(marks) = marks {
                marks.commit();
            }
        }
        None => not_found.push(*item),
    }
    Ok(true)
}

fn serve_block_item(
    chain: Option<&dyn ChainQuery>,
    compact_version: Option<u64>,
    item: &Inventory,
    headroom: &dyn Fn() -> bool,
    send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
    not_found: &mut Vec<Inventory>,
) -> Result<bool, PeerError> {
    let Some(chain) = chain else {
        not_found.push(*item);
        return Ok(true);
    };
    let outcome = chain.serve_inventory_blocks(
        std::slice::from_ref(item),
        compact_version,
        headroom,
        send,
    )?;
    if outcome.halted {
        return Ok(false);
    }
    not_found.extend(outcome.not_found);
    Ok(true)
}

fn serve_block_txn(
    chain: Option<&dyn ChainQuery>,
    request: &BlockTransactionsRequest,
    compact_version: Option<u64>,
    headroom: &dyn Fn() -> bool,
    send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
) -> Result<(), PeerError> {
    let Some(chain) = chain else {
        return Ok(());
    };
    if let Some(response) = chain.block_transactions(request, compact_version, headroom)? {
        send(response)?;
    }
    Ok(())
}

fn ensure_block_txn_indexes_valid(request: &BlockTransactionsRequest) -> Result<(), PeerError> {
    if request.indexes.is_empty() {
        return Err(PeerError::Misbehavior("getblocktxn with empty index list"));
    }
    if request.indexes.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(PeerError::Misbehavior(
            "getblocktxn indexes not strictly increasing",
        ));
    }
    Ok(())
}

fn ensure_block_locator_within_bounds(
    locator_hashes: &[bitcoin::BlockHash],
    error: &'static str,
) -> Result<(), PeerError> {
    if locator_hashes.len() > MAX_LOCATOR_HASHES {
        return Err(PeerError::Misbehavior(error));
    }
    Ok(())
}

fn ensure_inventory_request_within_bounds(items: &[Inventory]) -> Result<(), PeerError> {
    if !is_within_inventory_bound(items) {
        return Err(PeerError::Misbehavior("getdata inventory too large"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::serve_getpkgtxns;
    use std::cell::RefCell;
    use std::io::Cursor;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use bitcoin::bip152::{BlockTransactions, BlockTransactionsRequest};
    use bitcoin::hashes::Hash as _;
    use bitcoin::p2p::Magic;
    use bitcoin::p2p::message_blockdata::{GetBlocksMessage, GetHeadersMessage, Inventory};
    use bitcoin::p2p::message_compact_blocks::BlockTxn;
    use bitcoin_rs_consensus::primitives::{
        Amount, Block, BlockHash, CompactTarget, Hash256, Header, LockTime, Sequence, Tx, Txid,
        Wtxid, deserialize,
    };
    #[derive(Debug, thiserror::Error)]
    enum TestError {
        #[error(transparent)]
        Peer(#[from] crate::PeerError),
    }

    use super::{
        ChainQuery, FilterRequest, FilterServing, InventoryServing, MAX_LOCATOR_HASHES,
        StaleTipHeaders, TxInventory, dispatch_inbound, dispatch_inbound_full, serve_getdata,
    };
    use crate::connection::{OutboundBudget, PeerLease};
    use crate::feature::{FEATURE_VERSION, FeatureAnnouncement, FeatureId};
    use crate::handshake::{feature_messages, negotiated_features};
    use crate::inv::{MAX_INV_PER_MSG, TransactionId};
    use crate::packages::{
        AncPkgInfo, GetPkgTxns, MSG_ANCPKGINFO, MSG_PKGTXNS, PKG_RELAY_ANC, PKG_RELAY_PKGTXNS,
        PkgTxns, SendPackages, combined_package_hash,
    };
    use crate::peer::{PackageRequest, Peer, PeerState};
    use crate::wire::{MAX_HEADERS_MESSAGE_COUNT, Message, PROTOCOL_VERSION, PeerError};

    fn block_payload(block: &Block) -> Message {
        Message::BlockBytes(bytes::Bytes::from(
            bitcoin_rs_consensus::primitives::consensus_bytes(block),
        ))
    }

    #[derive(Default)]
    struct FakeChain {
        headers: Vec<Header>,
        blocks: Vec<Block>,
    }

    impl FakeChain {
        fn with_headers(count: u32) -> Self {
            let mut headers = Vec::new();
            let mut prev = BlockHash::default();
            for nonce in 0..count {
                let header = test_header(prev, nonce);
                prev = header.compute_hash();
                headers.push(header);
            }
            Self {
                headers,
                blocks: Vec::new(),
            }
        }

        fn with_block(mut self, block: Block) -> Self {
            self.blocks.push(block);
            self
        }
    }

    impl ChainQuery for FakeChain {
        fn recent_transaction(&self, id: TransactionId) -> Option<Tx> {
            self.blocks
                .last()?
                .txs
                .iter()
                .find(|tx| match id {
                    TransactionId::Txid(txid) => tx.txid() == txid,
                    TransactionId::Wtxid(wtxid) => tx.wtxid() == wtxid,
                })
                .cloned()
        }

        fn stale_tip_announcement(
            &self,
            _tip: Hash256,
            _peer_tips: &[Hash256],
        ) -> Option<StaleTipHeaders> {
            None
        }
        fn serve_compact_filters(
            &self,
            request: &FilterRequest,
            _: &dyn Fn() -> bool,
            _: &mut dyn FnMut(Message) -> Result<(), PeerError>,
        ) -> Result<FilterServing, PeerError> {
            Ok(FilterServing::Pending(request.clone()))
        }
        fn headers_after(
            &self,
            _locator_hashes: &[BlockHash],
            _stop_hash: BlockHash,
            limit: usize,
        ) -> Vec<Header> {
            self.headers.iter().take(limit).copied().collect()
        }

        fn serve_inventory_blocks(
            &self,
            items: &[Inventory],
            _compact_version: Option<u64>,
            headroom: &dyn Fn() -> bool,
            serve: &mut dyn FnMut(Message) -> Result<(), PeerError>,
        ) -> Result<InventoryServing, PeerError> {
            let mut outcome = InventoryServing::default();
            for item in items {
                let Some(found) = self
                    .blocks
                    .iter()
                    .find(|block| inv_hash(item) == Some(wire_hash(block)))
                else {
                    outcome.not_found.push(*item);
                    continue;
                };
                if !headroom() {
                    outcome.halted = true;
                    return Ok(outcome);
                }
                serve(block_payload(found))?;
            }
            Ok(outcome)
        }

        fn block_transactions(
            &self,
            _request: &BlockTransactionsRequest,
            _compact_version: Option<u64>,
            _headroom: &dyn Fn() -> bool,
        ) -> Result<Option<Message>, PeerError> {
            Ok(None)
        }
    }

    fn inv_hash(item: &Inventory) -> Option<[u8; 32]> {
        match item {
            Inventory::Block(hash) | Inventory::WitnessBlock(hash) => Some(hash.to_byte_array()),
            _ => None,
        }
    }

    fn wire_hash(block: &Block) -> [u8; 32] {
        *block.block_hash().as_bytes()
    }

    struct GreedyHeaders {
        headers: Vec<Header>,
    }

    impl ChainQuery for GreedyHeaders {
        fn stale_tip_announcement(
            &self,
            _tip: Hash256,
            _peer_tips: &[Hash256],
        ) -> Option<StaleTipHeaders> {
            None
        }
        fn headers_after(
            &self,
            _locator_hashes: &[BlockHash],
            _stop_hash: BlockHash,
            _limit: usize,
        ) -> Vec<Header> {
            self.headers.clone()
        }

        fn serve_inventory_blocks(
            &self,
            _items: &[Inventory],
            _compact_version: Option<u64>,
            _headroom: &dyn Fn() -> bool,
            _serve: &mut dyn FnMut(Message) -> Result<(), PeerError>,
        ) -> Result<InventoryServing, PeerError> {
            Ok(InventoryServing::default())
        }

        fn block_transactions(
            &self,
            _request: &BlockTransactionsRequest,
            _compact_version: Option<u64>,
            _headroom: &dyn Fn() -> bool,
        ) -> Result<Option<Message>, PeerError> {
            Ok(None)
        }
    }

    fn dispatch_collect<S>(
        peer: &mut Peer<S>,
        message: &Message,
        chain: Option<&dyn ChainQuery>,
    ) -> Result<Vec<Message>, PeerError> {
        let collected = RefCell::new(Vec::new());
        dispatch_inbound_full(
            peer,
            message,
            chain,
            None,
            Some(0),
            &|| true,
            &|| true,
            &mut |response| {
                collected.borrow_mut().push(response);
                Ok(())
            },
            &mut |_| {},
            &mut |items| collected.borrow_mut().push(Message::GetData(items)),
        )?;
        Ok(collected.into_inner())
    }

    #[test]
    fn getheaders_returns_chain_query_headers() -> Result<(), PeerError> {
        let chain = FakeChain::with_headers(2);
        let message = Message::GetHeaders(GetHeadersMessage::new(
            vec![bitcoin::BlockHash::all_zeros()],
            bitcoin::BlockHash::all_zeros(),
        ));
        let mut peer = ready_peer();

        let responses = dispatch_collect(&mut peer, &message, Some(&chain))?;

        let [Message::Headers(headers)] = responses.as_slice() else {
            panic!("expected one headers response, got {responses:?}");
        };
        assert_eq!(headers.len(), 2);
        Ok(())
    }

    #[test]
    fn getheaders_truncates_chain_response_above_protocol_cap() -> Result<(), PeerError> {
        let count = u32::try_from(MAX_HEADERS_MESSAGE_COUNT + 1)
            .map_err(|_| PeerError::Protocol("test header count overflow"))?;
        let chain = GreedyHeaders {
            headers: FakeChain::with_headers(count).headers,
        };
        let message = Message::GetHeaders(GetHeadersMessage::new(
            vec![bitcoin::BlockHash::all_zeros()],
            bitcoin::BlockHash::all_zeros(),
        ));
        let mut peer = ready_peer();

        let responses = dispatch_collect(&mut peer, &message, Some(&chain))?;

        let [Message::Headers(headers)] = responses.as_slice() else {
            panic!("expected one headers response, got {responses:?}");
        };
        assert_eq!(headers.len(), MAX_HEADERS_MESSAGE_COUNT);
        Ok(())
    }

    #[test]
    fn oversized_getheaders_locator_is_protocol_error() {
        let locator = vec![bitcoin::BlockHash::all_zeros(); MAX_LOCATOR_HASHES + 1];
        let message = Message::GetHeaders(GetHeadersMessage::new(
            locator,
            bitcoin::BlockHash::all_zeros(),
        ));
        let mut peer = ready_peer();
        let before = peer_snapshot(&peer);

        let result = dispatch_inbound(&mut peer, &message);

        assert!(matches!(
            result,
            Err(PeerError::Misbehavior("getheaders locator too large"))
        ));
        assert_eq!(peer_snapshot(&peer), before);
    }

    #[test]
    fn oversized_getblocks_locator_is_protocol_error() {
        let locator = vec![bitcoin::BlockHash::all_zeros(); MAX_LOCATOR_HASHES + 1];
        let message = Message::GetBlocks(GetBlocksMessage::new(
            locator,
            bitcoin::BlockHash::all_zeros(),
        ));
        let mut peer = ready_peer();
        let before = peer_snapshot(&peer);

        let result = dispatch_inbound(&mut peer, &message);

        assert!(matches!(
            result,
            Err(PeerError::Misbehavior("getblocks locator too large"))
        ));
        assert_eq!(peer_snapshot(&peer), before);
    }

    #[test]
    fn getblocks_locator_at_cap_is_accepted() -> Result<(), PeerError> {
        let locator = vec![bitcoin::BlockHash::all_zeros(); MAX_LOCATOR_HASHES];
        let message = Message::GetBlocks(GetBlocksMessage::new(
            locator,
            bitcoin::BlockHash::all_zeros(),
        ));
        let mut peer = ready_peer();

        let responses = dispatch_inbound(&mut peer, &message)?;

        assert_eq!(responses, []);
        assert_eq!(peer.state, PeerState::Ready);
        Ok(())
    }

    #[test]
    fn getdata_serves_available_blocks_and_reports_missing_inventory() -> Result<(), PeerError> {
        let chain = FakeChain::with_headers(1);
        let block = Block {
            header: chain.headers[0],
            txs: Vec::new(),
        };
        let missing = Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array([7; 32]));
        let chain = chain.with_block(block);
        let message = Message::GetData(vec![
            Inventory::Block(bitcoin::BlockHash::from_byte_array(
                *chain.headers[0].compute_hash().as_bytes(),
            )),
            missing,
        ]);
        let mut peer = ready_peer();

        let responses = dispatch_collect(&mut peer, &message, Some(&chain))?;

        let [Message::BlockBytes(found), Message::NotFound(not_found)] = responses.as_slice()
        else {
            panic!("expected block payload plus notfound, got {responses:?}");
        };
        let found = deserialize::<Block>(found)
            .unwrap_or_else(|error| panic!("served payload must decode: {error}"));
        assert_eq!(found.block_hash(), chain.headers[0].compute_hash());
        assert_eq!(not_found, &vec![missing]);
        Ok(())
    }

    #[test]
    fn getdata_without_chain_reports_notfound() -> Result<(), PeerError> {
        let hash = bitcoin::BlockHash::all_zeros();
        let message = Message::GetData(vec![Inventory::Block(hash)]);
        let mut peer = ready_peer();

        let responses = dispatch_inbound(&mut peer, &message)?;

        let [Message::NotFound(not_found)] = responses.as_slice() else {
            panic!("expected notfound, got {responses:?}");
        };
        assert_eq!(not_found, &vec![Inventory::Block(hash)]);
        Ok(())
    }

    #[test]
    fn getblocktxn_is_answered_with_blocktxn_from_the_chain() -> Result<(), PeerError> {
        struct ServingChain;
        impl ChainQuery for ServingChain {
            fn stale_tip_announcement(
                &self,
                _tip: Hash256,
                _peer_tips: &[Hash256],
            ) -> Option<StaleTipHeaders> {
                None
            }
            fn headers_after(
                &self,
                _locator_hashes: &[BlockHash],
                _stop_hash: BlockHash,
                _limit: usize,
            ) -> Vec<Header> {
                Vec::new()
            }

            fn serve_inventory_blocks(
                &self,
                _items: &[Inventory],
                _compact_version: Option<u64>,
                _headroom: &dyn Fn() -> bool,
                _serve: &mut dyn FnMut(Message) -> Result<(), PeerError>,
            ) -> Result<InventoryServing, PeerError> {
                Ok(InventoryServing::default())
            }

            fn block_transactions(
                &self,
                request: &BlockTransactionsRequest,
                _compact_version: Option<u64>,
                _headroom: &dyn Fn() -> bool,
            ) -> Result<Option<Message>, PeerError> {
                Ok(Some(Message::BlockTxn(BlockTxn {
                    transactions: BlockTransactions {
                        block_hash: request.block_hash,
                        transactions: Vec::new(),
                    },
                })))
            }
        }

        let mut peer = ready_peer();
        let responses = dispatch_collect(
            &mut peer,
            &Message::GetBlockTxn(bitcoin::p2p::message_compact_blocks::GetBlockTxn {
                txs_request: BlockTransactionsRequest {
                    block_hash: bitcoin::BlockHash::from_byte_array([7; 32]),
                    indexes: vec![0],
                },
            }),
            Some(&ServingChain),
        )?;

        assert!(matches!(responses.as_slice(), [Message::BlockTxn(_)]));
        Ok(())
    }

    fn assert_getblocktxn_refused(indexes: Vec<u64>) {
        let chain = FakeChain::with_headers(2);
        let message = Message::GetBlockTxn(bitcoin::p2p::message_compact_blocks::GetBlockTxn {
            txs_request: BlockTransactionsRequest {
                block_hash: bitcoin::BlockHash::from_byte_array([7; 32]),
                indexes,
            },
        });
        let view: &dyn ChainQuery = &chain;
        for case in [Some(view), None] {
            let mut peer = ready_peer();
            let outcome = dispatch_collect(&mut peer, &message, case);
            assert!(
                matches!(outcome, Err(PeerError::Misbehavior(_))),
                "a malformed getblocktxn must disconnect, got {outcome:?}",
            );
        }
    }

    #[test]
    fn invalid_getblocktxn_indexes_disconnect() {
        assert_getblocktxn_refused(Vec::new());
        assert_getblocktxn_refused(vec![1, 1]);
        assert_getblocktxn_refused(vec![3, 2]);
        assert_getblocktxn_refused(vec![0, 1, 1, 2]);
        assert_getblocktxn_refused(vec![1, 3, 2]);
        assert_getblocktxn_refused(vec![10, 10]);
    }

    #[test]
    fn getblocktxn_is_unanswered_while_the_production_gate_is_saturated() -> Result<(), TestError> {
        struct GatedChain {
            observed: AtomicUsize,
            loads: AtomicUsize,
        }
        impl ChainQuery for GatedChain {
            fn stale_tip_announcement(
                &self,
                _tip: Hash256,
                _peer_tips: &[Hash256],
            ) -> Option<StaleTipHeaders> {
                None
            }
            fn headers_after(
                &self,
                _locator_hashes: &[BlockHash],
                _stop_hash: BlockHash,
                _limit: usize,
            ) -> Vec<Header> {
                Vec::new()
            }

            fn serve_inventory_blocks(
                &self,
                _items: &[Inventory],
                _compact_version: Option<u64>,
                _headroom: &dyn Fn() -> bool,
                _serve: &mut dyn FnMut(Message) -> Result<(), PeerError>,
            ) -> Result<InventoryServing, PeerError> {
                Ok(InventoryServing::default())
            }

            fn block_transactions(
                &self,
                request: &BlockTransactionsRequest,
                _compact_version: Option<u64>,
                headroom: &dyn Fn() -> bool,
            ) -> Result<Option<Message>, PeerError> {
                self.observed.fetch_add(1, Ordering::Relaxed);
                if !headroom() {
                    return Ok(None);
                }
                self.loads.fetch_add(1, Ordering::Relaxed);
                Ok(Some(Message::BlockTxn(BlockTxn {
                    transactions: BlockTransactions {
                        block_hash: request.block_hash,
                        transactions: Vec::new(),
                    },
                })))
            }
        }

        let chain = GatedChain {
            observed: AtomicUsize::new(0),
            loads: AtomicUsize::new(0),
        };
        let message = Message::GetBlockTxn(bitcoin::p2p::message_compact_blocks::GetBlockTxn {
            txs_request: BlockTransactionsRequest {
                block_hash: bitcoin::BlockHash::from_byte_array([7; 32]),
                indexes: vec![0],
            },
        });
        let mut peer = ready_peer();
        let collected = RefCell::new(Vec::new());
        dispatch_inbound_full(
            &mut peer,
            &message,
            Some(&chain),
            None,
            Some(0),
            &|| true,
            &|| false,
            &mut |response| {
                collected.borrow_mut().push(response);
                Ok(())
            },
            &mut |_| {},
            &mut |items| collected.borrow_mut().push(Message::GetData(items)),
        )?;

        assert_eq!(chain.observed.load(Ordering::Relaxed), 1);
        assert_eq!(
            chain.loads.load(Ordering::Relaxed),
            0,
            "a saturated gate must not produce a reply body"
        );
        assert!(
            collected.borrow().is_empty(),
            "the request stays unanswered"
        );
        Ok(())
    }

    struct StreamingChain {
        blocks: Vec<Block>,
        loads: AtomicUsize,
        headroom_calls: AtomicUsize,
        load_tripwire: Option<usize>,
    }
    impl ChainQuery for StreamingChain {
        fn stale_tip_announcement(
            &self,
            _tip: Hash256,
            _peer_tips: &[Hash256],
        ) -> Option<StaleTipHeaders> {
            None
        }
        fn headers_after(
            &self,
            _locator_hashes: &[BlockHash],
            _stop_hash: BlockHash,
            _limit: usize,
        ) -> Vec<Header> {
            Vec::new()
        }

        fn serve_inventory_blocks(
            &self,
            items: &[Inventory],
            _compact_version: Option<u64>,
            headroom: &dyn Fn() -> bool,
            serve: &mut dyn FnMut(Message) -> Result<(), PeerError>,
        ) -> Result<InventoryServing, PeerError> {
            let mut outcome = InventoryServing::default();
            for item in items {
                let Some(hash) = inv_hash(item) else {
                    outcome.not_found.push(*item);
                    continue;
                };
                let Some(found) = self.blocks.iter().find(|block| wire_hash(block) == hash) else {
                    outcome.not_found.push(*item);
                    continue;
                };
                self.headroom_calls.fetch_add(1, Ordering::Relaxed);
                if !headroom() {
                    outcome.halted = true;
                    return Ok(outcome);
                }
                if let Some(limit) = self.load_tripwire {
                    assert!(
                        self.loads.load(Ordering::Relaxed) < limit,
                        "hostile getdata materialized beyond the derived bound"
                    );
                }
                self.loads.fetch_add(1, Ordering::Relaxed);
                serve(block_payload(found))?;
            }
            Ok(outcome)
        }

        fn block_transactions(
            &self,
            _request: &BlockTransactionsRequest,
            _compact_version: Option<u64>,
            _headroom: &dyn Fn() -> bool,
        ) -> Result<Option<Message>, PeerError> {
            Ok(None)
        }
    }

    #[test]
    fn streamed_getdata_preserves_batch_wire_order() -> Result<(), PeerError> {
        let headers = FakeChain::with_headers(2).headers;
        let block_a = Block {
            header: headers[0],
            txs: Vec::new(),
        };
        let block_b = Block {
            header: headers[1],
            txs: Vec::new(),
        };
        let inv_a = Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array(
            *headers[0].compute_hash().as_bytes(),
        ));
        let inv_b = Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array(
            *headers[1].compute_hash().as_bytes(),
        ));
        let tx_inv = Inventory::Transaction(bitcoin::Txid::from_byte_array([1; 32]));
        let unknown = Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array([9; 32]));
        let chain = StreamingChain {
            blocks: vec![block_a.clone(), block_b.clone()],
            loads: AtomicUsize::new(0),
            headroom_calls: AtomicUsize::new(0),
            load_tripwire: None,
        };
        let mut peer = ready_peer();

        let emitted = dispatch_collect(
            &mut peer,
            &Message::GetData(vec![tx_inv, inv_a, inv_b, unknown]),
            Some(&chain),
        )?;

        assert_eq!(
            emitted,
            vec![
                block_payload(&block_a),
                block_payload(&block_b),
                Message::NotFound(vec![tx_inv, unknown]),
            ],
            "streamed emission must equal the pre-change batch shape (I8)"
        );
        assert_eq!(chain.loads.load(Ordering::Relaxed), 2);
        assert_eq!(chain.headroom_calls.load(Ordering::Relaxed), 2);
        Ok(())
    }

    #[test]
    fn headroom_false_before_first_load_parks_without_loading() {
        let headers = FakeChain::with_headers(1).headers;
        let block = Block {
            header: headers[0],
            txs: Vec::new(),
        };
        let known = Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array(
            *headers[0].compute_hash().as_bytes(),
        ));
        let chain = StreamingChain {
            blocks: vec![block],
            loads: AtomicUsize::new(0),
            headroom_calls: AtomicUsize::new(0),
            load_tripwire: None,
        };
        let mut peer = ready_peer();
        let emitted = RefCell::new(Vec::new());

        let result = dispatch_inbound_full(
            &mut peer,
            &Message::GetData(vec![known]),
            Some(&chain),
            None,
            Some(0),
            &|| true,
            &|| false,
            &mut |response| {
                emitted.borrow_mut().push(response);
                Ok(())
            },
            &mut |_| {},
            &mut |_| {},
        );

        assert!(
            result.is_ok(),
            "a saturated gate parks the request instead of failing the peer"
        );
        assert_eq!(chain.headroom_calls.load(Ordering::Relaxed), 1);
        assert_eq!(chain.loads.load(Ordering::Relaxed), 0);
        assert!(
            emitted.into_inner().is_empty(),
            "halt never emits a trailing notfound (I9)"
        );
        assert_eq!(peer.pending_getdata, vec![known]);
        assert_eq!(peer.pending_notfound, Vec::new());
    }

    fn wire_len_of(message: &Message) -> usize {
        crate::wire::wire_len(message).unwrap_or_else(|_| panic!("test message must encode"))
    }

    #[test]
    fn hostile_50000_item_getdata_parks_the_tail() {
        let block = Block::default();
        let block_wire_len = wire_len_of(&block_payload(&block));
        let (outbound_tx, _undrained_rx) = crossbeam_channel::unbounded();
        let lease = PeerLease::new_with_budget(
            outbound_tx,
            false,
            OutboundBudget::with_block_reserve(100_000, 4 * 2 * block_wire_len, 2 * block_wire_len),
        );
        let budget = lease.budget_handle();
        let known = Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array(
            *block.block_hash().as_bytes(),
        ));
        let chain = StreamingChain {
            blocks: vec![block],
            loads: AtomicUsize::new(0),
            headroom_calls: AtomicUsize::new(0),
            load_tripwire: Some(8),
        };
        let mut peer = ready_peer();

        let result = dispatch_inbound_full(
            &mut peer,
            &Message::GetData(vec![known; MAX_INV_PER_MSG]),
            Some(&chain),
            None,
            Some(0),
            &|| true,
            &|| budget.may_reserve_production(),
            &mut |message| {
                lease
                    .send(message)
                    .map_err(|_| PeerError::Protocol("outbound queue closed or saturated"))
            },
            &mut |_| {},
            &mut |_| {},
        );

        assert!(result.is_ok(), "a saturated gate parks the tail");
        assert_eq!(chain.loads.load(Ordering::Relaxed), 7);
        assert_eq!(chain.headroom_calls.load(Ordering::Relaxed), 8);
        assert_eq!(budget.pending(), (7, 7 * block_wire_len));
        assert_eq!(peer.pending_getdata.len(), MAX_INV_PER_MSG - 7);
        assert_eq!(peer.pending_notfound, Vec::new());
        assert!(!lease.is_cancelled(), "parking never cancels the lease");
    }

    #[test]
    fn halted_mixed_getdata_parks_ordered_tail_and_unsent_misses() -> Result<(), PeerError> {
        let headers = FakeChain::with_headers(2).headers;
        let block_a = Block {
            header: headers[0],
            txs: Vec::new(),
        };
        let block_b = Block {
            header: headers[1],
            txs: Vec::new(),
        };
        let inv_a =
            Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array(wire_hash(&block_a)));
        let inv_b =
            Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array(wire_hash(&block_b)));
        let held = dummy_tx(1);
        let tx_hit =
            Inventory::WitnessTransaction(bitcoin::Txid::from_byte_array(*held.txid().as_bytes()));
        let tx_miss = Inventory::WitnessTransaction(bitcoin::Txid::from_byte_array([7; 32]));
        let unknown_block = Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array([9; 32]));
        let inventory = FakeTxInventory::empty().with_tx(held.clone());
        let chain = StreamingChain {
            blocks: vec![block_a.clone(), block_b.clone()],
            loads: AtomicUsize::new(0),
            headroom_calls: AtomicUsize::new(0),
            load_tripwire: None,
        };
        let mut peer = ready_peer();
        let emitted = RefCell::new(Vec::new());
        let consulted = std::cell::Cell::new(0_usize);

        dispatch_inbound_full(
            &mut peer,
            &Message::GetData(vec![tx_miss, inv_a, tx_hit, inv_b, unknown_block]),
            Some(&chain),
            Some(&inventory),
            Some(0),
            &|| true,
            &|| {
                consulted.set(consulted.get() + 1);
                consulted.get() <= 2
            },
            &mut |response| {
                emitted.borrow_mut().push(response);
                Ok(())
            },
            &mut |_| {},
            &mut |_| {},
        )?;

        assert_eq!(
            emitted.take(),
            vec![block_payload(&block_a)],
            "only what was served before the gate closed is on the wire"
        );
        assert_eq!(peer.pending_notfound, vec![tx_miss]);
        assert_eq!(peer.pending_getdata, vec![tx_hit, inv_b, unknown_block]);

        let mut misses = Vec::new();
        let rest = serve_getdata(
            Some(&chain),
            Some(&inventory),
            Some(0),
            None,
            &peer.pending_getdata,
            &mut misses,
            &|| true,
            &mut |response| {
                emitted.borrow_mut().push(response);
                Ok(())
            },
        )?;

        assert!(rest.is_empty(), "an open gate finishes the tail");
        assert_eq!(
            emitted.take(),
            vec![
                Message::Tx(held),
                block_payload(&block_b),
                Message::NotFound(vec![unknown_block]),
            ],
            "the resumed tail keeps request order and ends in one notfound"
        );
        assert!(
            misses.is_empty(),
            "the trailing notfound drained the misses when the gate stayed open"
        );
        Ok(())
    }

    #[test]
    fn gate_closed_at_the_trailing_report_parks_the_misses() -> Result<(), PeerError> {
        let headers = FakeChain::with_headers(1).headers;
        let block = Block {
            header: headers[0],
            txs: Vec::new(),
        };
        let served = Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array(
            *headers[0].compute_hash().as_bytes(),
        ));
        let miss = Inventory::WitnessTransaction(bitcoin::Txid::from_byte_array([6; 32]));
        let chain = StreamingChain {
            blocks: vec![block.clone()],
            loads: AtomicUsize::new(0),
            headroom_calls: AtomicUsize::new(0),
            load_tripwire: None,
        };
        let inventory = FakeTxInventory::empty();
        let emitted = RefCell::new(Vec::new());
        let consulted = std::cell::Cell::new(0_usize);
        let mut not_found = Vec::new();

        let tail = serve_getdata(
            Some(&chain),
            Some(&inventory),
            Some(0),
            None,
            &[miss, served],
            &mut not_found,
            &|| {
                consulted.set(consulted.get() + 1);
                consulted.get() <= 2
            },
            &mut |response| {
                emitted.borrow_mut().push(response);
                Ok(())
            },
        )?;

        assert!(tail.is_empty(), "the whole request was handled");
        assert_eq!(
            emitted.into_inner(),
            vec![block_payload(&block)],
            "the block was served while the gate was open"
        );
        assert_eq!(
            not_found,
            vec![miss],
            "the trailing report must keep the misses parked, unsent"
        );
        Ok(())
    }

    #[test]
    fn getdata_while_one_is_parked_is_refused_and_keeps_the_tail() {
        let parked = Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array([4; 32]));
        let mut peer = ready_peer();
        peer.pending_getdata = vec![parked];
        let emitted = RefCell::new(Vec::new());

        let result = dispatch_inbound_full(
            &mut peer,
            &Message::GetData(vec![Inventory::WitnessBlock(
                bitcoin::BlockHash::from_byte_array([5; 32]),
            )]),
            None,
            None,
            Some(0),
            &|| true,
            &|| true,
            &mut |response| {
                emitted.borrow_mut().push(response);
                Ok(())
            },
            &mut |_| {},
            &mut |_| {},
        );

        assert!(matches!(result, Err(PeerError::Io(_))));
        assert_eq!(
            peer.pending_getdata,
            vec![parked],
            "the earlier tail survives"
        );
        assert_eq!(emitted.into_inner(), Vec::new());
    }

    #[test]
    fn send_refusal_mid_stream_aborts_production() {
        let block = Block::default();
        let block_wire_len = wire_len_of(&block_payload(&block));
        let (outbound_tx, _undrained_rx) = crossbeam_channel::unbounded();
        let lease = PeerLease::new_with_budget(
            outbound_tx,
            false,
            OutboundBudget::with_block_reserve(100_000, 3 * block_wire_len, 0),
        );
        let budget = lease.budget_handle();
        let known = Inventory::WitnessBlock(bitcoin::BlockHash::from_byte_array(
            *block.block_hash().as_bytes(),
        ));
        let chain = StreamingChain {
            blocks: vec![block.clone(), block.clone(), block.clone(), block],
            loads: AtomicUsize::new(0),
            headroom_calls: AtomicUsize::new(0),
            load_tripwire: None,
        };
        let mut peer = ready_peer();

        let result = dispatch_inbound_full(
            &mut peer,
            &Message::GetData(vec![known; 4]),
            Some(&chain),
            None,
            Some(0),
            &|| true,
            &|| true,
            &mut |message| {
                lease
                    .send(message)
                    .map_err(|_| PeerError::Protocol("outbound queue closed or saturated"))
            },
            &mut |_| {},
            &mut |_| {},
        );

        assert!(matches!(
            result,
            Err(PeerError::Protocol("outbound queue closed or saturated"))
        ));
        assert_eq!(
            chain.loads.load(Ordering::Relaxed),
            4,
            "three admitted plus one refused load"
        );
        assert!(lease.is_cancelled());
        assert_eq!(budget.pending(), (3, 3 * block_wire_len));
    }

    #[test]
    fn oversized_getdata_inventory_is_protocol_error() {
        let hash = bitcoin::BlockHash::all_zeros();
        let inventory = vec![Inventory::Block(hash); MAX_INV_PER_MSG + 1];
        let message = Message::GetData(inventory);
        let mut peer = ready_peer();
        let before = peer_snapshot(&peer);

        let result = dispatch_inbound(&mut peer, &message);

        assert!(matches!(
            result,
            Err(PeerError::Misbehavior("getdata inventory too large"))
        ));
        assert_eq!(peer_snapshot(&peer), before);
    }

    #[test]
    fn panicking_package_send_reverts_every_broadcast_mark() {
        let tx = dummy_tx(0x51);
        let inventory = FakeTxInventory::empty().with_resident_tx(tx.clone());
        let request = GetPkgTxns {
            wtxids: vec![tx.wtxid()],
        };
        let headroom = || true;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut send = |_message: Message| -> Result<(), PeerError> { panic!("writer died") };
            serve_getpkgtxns(Some(&inventory), Some(0), &request, &headroom, &mut send)
        }));
        assert!(result.is_err(), "the panic must propagate");
        assert_eq!(
            *inventory.marks.lock(),
            vec!["sent", "reverted"],
            "an unwinding serve must revert the mark it took"
        );
    }

    struct FakeTxInventory {
        txs_by_txid: hashbrown::HashMap<bitcoin::Txid, Tx>,
        txs_by_wtxid: hashbrown::HashMap<bitcoin::Wtxid, Tx>,
        have_hashes: hashbrown::HashSet<[u8; 32]>,
        resident: Vec<Arc<Tx>>,
        ancestor_packages: hashbrown::HashMap<Wtxid, Vec<Wtxid>>,
        marks: parking_lot::Mutex<Vec<&'static str>>,
    }

    impl FakeTxInventory {
        fn empty() -> Self {
            Self {
                txs_by_txid: hashbrown::HashMap::new(),
                txs_by_wtxid: hashbrown::HashMap::new(),
                have_hashes: hashbrown::HashSet::new(),
                resident: Vec::new(),
                ancestor_packages: hashbrown::HashMap::new(),
                marks: parking_lot::Mutex::new(Vec::new()),
            }
        }

        fn with_resident_tx(mut self, tx: Tx) -> Self {
            self.resident.push(Arc::new(tx.clone()));
            self.with_tx(tx)
        }

        fn with_ancestor_package(mut self, subject: Wtxid, package: Vec<Wtxid>) -> Self {
            self.ancestor_packages.insert(subject, package);
            self
        }

        fn with_tx(mut self, tx: Tx) -> Self {
            let txid = bitcoin::Txid::from_byte_array(*tx.txid().as_bytes());
            let wtxid = bitcoin::Wtxid::from_byte_array(*tx.wtxid().as_bytes());
            self.txs_by_txid.insert(txid, tx.clone());
            self.txs_by_wtxid.insert(wtxid, tx);
            self
        }

        fn with_have(mut self, hash: [u8; 32]) -> Self {
            self.have_hashes.insert(hash);
            self
        }
    }

    impl TxInventory for FakeTxInventory {
        fn transaction_sent(&self, _wtxid: Wtxid) {
            self.marks.lock().push("sent");
        }

        fn transaction_send_committed(&self, _wtxid: Wtxid) {
            self.marks.lock().push("committed");
        }

        fn transaction_send_failed(&self, _wtxid: Wtxid) {
            self.marks.lock().push("reverted");
        }

        fn have_tx(&self, hash: Hash256, _hash_is_wtxid: bool) -> bool {
            self.have_hashes.contains(hash.as_byte_array())
        }

        fn get_tx(&self, txid: Txid, _last_inv_sequence: u64) -> Option<Tx> {
            let btid = bitcoin::Txid::from_byte_array(*txid.as_bytes());
            self.txs_by_txid.get(&btid).cloned()
        }

        fn get_tx_by_wtxid(&self, wtxid: Wtxid, _last_inv_sequence: u64) -> Option<Tx> {
            let bwid = bitcoin::Wtxid::from_byte_array(*wtxid.as_bytes());
            self.txs_by_wtxid.get(&bwid).cloned()
        }

        fn resident_ancestor_package(
            &self,
            wtxid: Wtxid,
            _last_inv_sequence: u64,
        ) -> Option<Vec<Wtxid>> {
            self.ancestor_packages.get(&wtxid).cloned()
        }

        fn resident_package(&self, wtxids: &[Wtxid]) -> Option<Vec<Arc<Tx>>> {
            wtxids
                .iter()
                .map(|wtxid| {
                    self.resident
                        .iter()
                        .find(|tx| tx.wtxid() == *wtxid)
                        .map(Arc::clone)
                })
                .collect()
        }

        fn package_for_relay(
            &self,
            wtxids: &[Wtxid],
            _last_inv_sequence: u64,
        ) -> Option<Vec<Arc<Tx>>> {
            self.resident_package(wtxids)
        }
    }

    fn dummy_tx(byte: u8) -> Tx {
        use bitcoin_rs_consensus::primitives::{OutPoint, TxIn, TxOut, Witness};
        Tx {
            version: 2,
            inputs: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from(Hash256::from_le_bytes(&[byte; 32])),
                    vout: 0,
                },
                script_sig: vec![byte].into(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: vec![0x6A].into(),
            }],
            lock_time: LockTime::ZERO,
        }
    }

    #[test]
    fn announced_transactions_request_witness_without_changing_hashes() {
        let inventory = FakeTxInventory::empty();
        for witness in [false, true] {
            for filtered in [false, true] {
                let mut peer = ready_peer();
                let mut version = crate::handshake::version_message(
                    1,
                    0,
                    crate::peer_info::PeerRole::FullRelay,
                    bitcoin::p2p::ServiceFlags::NETWORK | bitcoin::p2p::ServiceFlags::WITNESS,
                    bitcoin_rs_consensus::primitives::USER_AGENT,
                );
                version.services = if witness {
                    bitcoin::p2p::ServiceFlags::WITNESS
                } else {
                    bitcoin::p2p::ServiceFlags::NETWORK
                };
                peer.remote_version = Some(version);
                let txid = bitcoin::Txid::from_byte_array([1; 32]);
                let wtxid = Inventory::WTx(bitcoin::Wtxid::from_byte_array([2; 32]));
                let block_hash = bitcoin::BlockHash::from_byte_array([3; 32]);
                let block = Inventory::Block(block_hash);
                let requested_tx = if witness {
                    Inventory::WitnessTransaction(txid)
                } else {
                    Inventory::Transaction(txid)
                };
                let view: Option<&dyn TxInventory> = filtered.then_some(&inventory);
                let (responses, announced) = dispatch_collect_announcements_gated(
                    &mut peer,
                    &Message::Inv(vec![Inventory::Transaction(txid), wtxid, block]),
                    None,
                    view,
                    RelayGate::Open,
                );
                assert_eq!(
                    responses,
                    vec![Message::GetData(vec![requested_tx, wtxid])],
                    "announced transactions keep their witness serialization and \
                     no block body is requested"
                );
                assert_eq!(announced, vec![announced_hash(block_hash)]);
            }
        }
    }

    // P2P-07
    #[test]
    fn blocksonly_ignores_tx_inventory_but_keeps_block_announcements() -> Result<(), PeerError> {
        let block = bitcoin::BlockHash::from_byte_array([3; 32]);
        let witness_block = bitcoin::BlockHash::from_byte_array([4; 32]);
        let tx = Inventory::Transaction(bitcoin::Txid::from_byte_array([1; 32]));
        let wtx = Inventory::WTx(bitcoin::Wtxid::from_byte_array([2; 32]));
        let witness_tx = Inventory::WitnessTransaction(bitcoin::Txid::from_byte_array([5; 32]));
        let inv = Message::Inv(vec![
            tx,
            Inventory::Block(block),
            wtx,
            Inventory::WitnessBlock(witness_block),
            witness_tx,
        ]);
        for blocksonly in [true, false] {
            let mut peer = Peer::new(Cursor::new(Vec::<u8>::new()), Magic::BITCOIN);
            if blocksonly {
                peer.disable_transaction_relay();
            }
            let mut remote = crate::handshake::version_message(
                1,
                0,
                crate::peer_info::PeerRole::FullRelay,
                bitcoin::p2p::ServiceFlags::NETWORK,
                bitcoin_rs_consensus::primitives::USER_AGENT,
            );
            remote.relay = blocksonly;
            dispatch_inbound(&mut peer, &Message::Version(remote))?;
            dispatch_inbound(&mut peer, &Message::Verack)?;
            let (requests, announcements) =
                dispatch_collect_announcements_gated(&mut peer, &inv, None, None, RelayGate::Open);
            if blocksonly {
                assert!(requests.is_empty());
            } else {
                assert_eq!(requests, [Message::GetData(vec![tx, wtx, witness_tx])]);
            }
            assert_eq!(
                announcements,
                [announced_hash(block), announced_hash(witness_block)]
            );
        }
        Ok(())
    }

    #[test]
    fn inv_tx_vectors_not_requested_while_tx_relay_closed() {
        let txid = bitcoin::Txid::from_byte_array([1; 32]);
        let wtxid = Inventory::WTx(bitcoin::Wtxid::from_byte_array([2; 32]));
        let block_hash = bitcoin::BlockHash::from_byte_array([3; 32]);
        let block = Inventory::Block(block_hash);

        let mut peer = ready_peer();
        let (gated, announced) = dispatch_collect_announcements_gated(
            &mut peer,
            &Message::Inv(vec![Inventory::Transaction(txid), wtxid, block]),
            None,
            None,
            RelayGate::Closed,
        );
        assert!(
            gated.is_empty(),
            "a closed relay gate must request no announced vector"
        );
        assert_eq!(
            announced,
            vec![announced_hash(block_hash)],
            "the block is announced to header sync either way"
        );

        let mut peer = ready_peer();
        let (open, announced) = dispatch_collect_announcements_gated(
            &mut peer,
            &Message::Inv(vec![Inventory::Transaction(txid), wtxid, block]),
            None,
            None,
            RelayGate::Open,
        );
        assert_eq!(
            open,
            vec![Message::GetData(vec![Inventory::Transaction(txid), wtxid])],
            "an open relay gate must request every announced tx"
        );
        assert_eq!(announced, vec![announced_hash(block_hash)]);
    }

    #[test]
    fn inv_wtx_vectors_not_requested_while_tx_relay_closed() {
        let inventory = FakeTxInventory::empty();
        let wtxid = Inventory::WTx(bitcoin::Wtxid::from_byte_array([2; 32]));
        let witness_txid = Inventory::WitnessTransaction(bitcoin::Txid::from_byte_array([1; 32]));
        let block_hash = bitcoin::BlockHash::from_byte_array([3; 32]);
        let block = Inventory::Block(block_hash);

        let mut peer = ready_peer();
        let (responses, announced) = dispatch_collect_announcements_gated(
            &mut peer,
            &Message::Inv(vec![witness_txid, wtxid, block]),
            None,
            Some(&inventory),
            RelayGate::Closed,
        );
        assert!(
            responses.is_empty(),
            "a closed relay gate must suppress txid and wtxid vectors the node does not hold"
        );
        assert_eq!(announced, vec![announced_hash(block_hash)]);
    }

    #[test]
    fn inv_block_uses_headers_not_body_getdata() {
        let block_hash = bitcoin::BlockHash::from_byte_array([3; 32]);
        for relay_open in [false, true] {
            for witness in [false, true] {
                let mut peer = ready_peer();
                let mut version = crate::handshake::version_message(
                    1,
                    0,
                    crate::peer_info::PeerRole::FullRelay,
                    bitcoin::p2p::ServiceFlags::NETWORK | bitcoin::p2p::ServiceFlags::WITNESS,
                    bitcoin_rs_consensus::primitives::USER_AGENT,
                );
                version.services = if witness {
                    bitcoin::p2p::ServiceFlags::WITNESS
                } else {
                    bitcoin::p2p::ServiceFlags::NETWORK
                };
                peer.remote_version = Some(version);
                let (responses, announced) = dispatch_collect_announcements_gated(
                    &mut peer,
                    &Message::Inv(vec![
                        Inventory::Block(block_hash),
                        Inventory::WitnessBlock(block_hash),
                    ]),
                    None,
                    None,
                    if relay_open {
                        RelayGate::Open
                    } else {
                        RelayGate::Closed
                    },
                );
                assert!(
                    responses.is_empty(),
                    "block inventory must not emit a body getdata"
                );
                assert_eq!(
                    announced,
                    vec![announced_hash(block_hash); 2],
                    "both block flavors reach the announcement sink"
                );
            }
        }
    }

    #[test]
    fn inv_filter_suppresses_held_tx() {
        let tx = dummy_tx(1);
        let txid = tx.txid();
        let inv_tx = Inventory::Transaction(bitcoin::Txid::from_byte_array(*txid.as_bytes()));
        let inventory = FakeTxInventory::empty().with_have(*txid.as_bytes());
        let mut peer = ready_peer();

        let responses = dispatch_collect_full(
            &mut peer,
            &Message::Inv(vec![inv_tx]),
            None,
            Some(&inventory),
        );

        assert!(
            responses.is_empty(),
            "inv for a held tx must produce no getdata"
        );
    }

    #[test]
    fn inv_filter_passes_unheld_tx() {
        let tx = dummy_tx(2);
        let txid = tx.txid();
        let inv_tx = Inventory::Transaction(bitcoin::Txid::from_byte_array(*txid.as_bytes()));
        let inventory = FakeTxInventory::empty();
        let mut peer = ready_peer();

        let responses = dispatch_collect_full(
            &mut peer,
            &Message::Inv(vec![inv_tx]),
            None,
            Some(&inventory),
        );

        assert_eq!(
            responses,
            vec![Message::GetData(vec![inv_tx])],
            "inv for an unheld tx must produce a getdata"
        );
    }

    #[test]
    fn getdata_serves_held_tx_and_notfound_for_missing() {
        let tx = dummy_tx(3);
        let txid = tx.txid();
        let inv_held = Inventory::Transaction(bitcoin::Txid::from_byte_array(*txid.as_bytes()));
        let inv_missing = Inventory::Transaction(bitcoin::Txid::from_byte_array([0xFF; 32]));
        let inventory = FakeTxInventory::empty().with_tx(tx);
        let mut peer = ready_peer();

        let responses = dispatch_collect_full(
            &mut peer,
            &Message::GetData(vec![inv_held, inv_missing]),
            None,
            Some(&inventory),
        );

        assert_eq!(responses.len(), 2, "expected tx + notfound");
        assert!(
            matches!(responses[0], Message::Tx(_)),
            "first response must be the held tx body"
        );
        assert_eq!(
            responses[1],
            Message::NotFound(vec![inv_missing]),
            "second response must be notfound for the missing tx"
        );
    }

    #[test]
    fn getdata_wtxid_serves_held_tx() {
        let tx = dummy_tx(4);
        let wtxid = tx.wtxid();
        let inv_wtx = Inventory::WTx(bitcoin::Wtxid::from_byte_array(*wtxid.as_bytes()));
        let inventory = FakeTxInventory::empty().with_tx(tx);
        let mut peer = ready_peer();

        let responses = dispatch_collect_full(
            &mut peer,
            &Message::GetData(vec![inv_wtx]),
            None,
            Some(&inventory),
        );

        assert_eq!(responses.len(), 1, "expected one tx response");
        assert!(
            matches!(responses[0], Message::Tx(_)),
            "wtxid-typed getdata for a held tx must serve its body"
        );
    }

    // P2P-01
    #[test]
    fn chain_only_getdata_serves_recent_transactions_without_inventory() -> Result<(), PeerError> {
        let mut tx = dummy_tx(0x47);
        tx.inputs[0].witness =
            bitcoin_rs_consensus::primitives::Witness::from_stack(vec![vec![0x51]]);
        let txid = bitcoin::Txid::from_byte_array(*tx.txid().as_bytes());
        let wtxid = bitcoin::Wtxid::from_byte_array(*tx.wtxid().as_bytes());
        let chain = FakeChain::default().with_block(Block {
            header: test_header(BlockHash::default(), 1),
            txs: vec![tx.clone()],
        });
        let missing = Inventory::WTx(bitcoin::Wtxid::from_byte_array([0xee; 32]));
        for item in [
            Inventory::Transaction(txid),
            Inventory::WitnessTransaction(txid),
            Inventory::WTx(wtxid),
        ] {
            for cutoff in [None, Some(0)] {
                let mut expected = tx.clone();
                if matches!(item, Inventory::Transaction(_)) {
                    expected.inputs[0].witness.clear();
                }
                let mut responses = Vec::new();
                assert!(
                    serve_getdata(
                        Some(&chain),
                        None,
                        cutoff,
                        None,
                        &[item, missing],
                        &mut Vec::new(),
                        &|| true,
                        &mut |message| {
                            responses.push(message);
                            Ok(())
                        },
                    )?
                    .is_empty()
                );
                assert_eq!(
                    responses,
                    vec![Message::Tx(expected), Message::NotFound(vec![missing])]
                );
            }
        }
        assert_eq!(chain.blocks[0].txs[0], tx);
        Ok(())
    }

    #[test]
    fn getdata_tx_without_inventory_reports_notfound() {
        let inv_tx = Inventory::Transaction(bitcoin::Txid::from_byte_array([1; 32]));
        let mut peer = ready_peer();

        let responses =
            dispatch_collect_full(&mut peer, &Message::GetData(vec![inv_tx]), None, None);

        assert_eq!(
            responses,
            vec![Message::NotFound(vec![inv_tx])],
            "getdata for tx without TxInventory must report notfound"
        );
    }

    #[test]
    fn inv_filter_bip339_wtxid() {
        let tx = dummy_tx(5);
        let wtxid = tx.wtxid();
        let inv_wtx = Inventory::WTx(bitcoin::Wtxid::from_byte_array(*wtxid.as_bytes()));
        let inventory = FakeTxInventory::empty().with_have(*wtxid.as_bytes());
        let mut peer = ready_peer();
        peer.wtxid_relay.mark_peer_supported();

        let responses = dispatch_collect_full(
            &mut peer,
            &Message::Inv(vec![inv_wtx]),
            None,
            Some(&inventory),
        );

        assert!(
            responses.is_empty(),
            "BIP339 wtxid inv for a held tx must produce no getdata"
        );
    }

    fn announced_hash(block_hash: bitcoin::BlockHash) -> Hash256 {
        use bitcoin::hashes::Hash as _;
        Hash256::from_le_bytes(block_hash.as_byte_array())
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum RelayGate {
        Open,
        Closed,
    }

    fn dispatch_collect_full<S>(
        peer: &mut Peer<S>,
        message: &Message,
        chain: Option<&dyn ChainQuery>,
        tx_inventory: Option<&dyn TxInventory>,
    ) -> Vec<Message> {
        dispatch_collect_announcements_gated(peer, message, chain, tx_inventory, RelayGate::Open).0
    }

    fn dispatch_collect_closed_relay<S>(
        peer: &mut Peer<S>,
        message: &Message,
        chain: Option<&dyn ChainQuery>,
        tx_inventory: Option<&dyn TxInventory>,
    ) -> Vec<Message> {
        dispatch_collect_announcements_gated(peer, message, chain, tx_inventory, RelayGate::Closed)
            .0
    }

    #[expect(clippy::expect_used)]
    fn dispatch_collect_announcements_gated<S>(
        peer: &mut Peer<S>,
        message: &Message,
        chain: Option<&dyn ChainQuery>,
        tx_inventory: Option<&dyn TxInventory>,
        gate: RelayGate,
    ) -> (Vec<Message>, Vec<Hash256>) {
        let collected = RefCell::new(Vec::new());
        let mut announced = Vec::new();
        let relay_open = gate == RelayGate::Open;
        dispatch_inbound_full(
            peer,
            message,
            chain,
            tx_inventory,
            Some(0),
            &|| relay_open,
            &|| true,
            &mut |response| {
                collected.borrow_mut().push(response);
                Ok(())
            },
            &mut |hash| announced.push(hash),
            &mut |items| collected.borrow_mut().push(Message::GetData(items)),
        )
        .expect("dispatch must succeed");
        (collected.into_inner(), announced)
    }

    #[derive(Debug, PartialEq, Eq)]
    struct PeerSnapshot {
        state: PeerState,
        handshake: (bool, bool),
        capabilities: (bool, bool, bool),
    }

    fn peer_snapshot<S>(peer: &Peer<S>) -> PeerSnapshot {
        PeerSnapshot {
            state: peer.state,
            handshake: (peer.received_verack, peer.remote_version.is_some()),
            capabilities: (
                peer.capabilities.send_headers,
                peer.capabilities.addr_v2,
                peer.wtxid_relay.peer_supported(),
            ),
        }
    }

    fn ready_peer() -> Peer<Cursor<Vec<u8>>> {
        let mut peer = Peer::new(Cursor::new(Vec::new()), Magic::BITCOIN);
        peer.state = PeerState::Ready;
        peer
    }

    #[test]
    fn deferred_filter_request_keeps_ping_responsive_and_bounds_pending_work()
    -> Result<(), PeerError> {
        let mut peer = ready_peer();
        let chain = FakeChain::default();
        let request = Message::GetCFilters(bitcoin::p2p::message_filter::GetCFilters {
            filter_type: 0,
            start_height: 0,
            stop_hash: bitcoin::BlockHash::all_zeros(),
        });
        let dispatch = |peer: &mut Peer<Cursor<Vec<u8>>>| {
            dispatch_inbound_full(
                peer,
                &request,
                Some(&chain),
                None,
                Some(0),
                &|| true,
                &|| true,
                &mut |_| panic!("index not published"),
                &mut |_| {},
                &mut |_| {},
            )
        };
        dispatch(&mut peer)?;
        assert!(peer.pending_filter_request.is_some());
        assert_eq!(
            dispatch_inbound(&mut peer, &Message::Ping(42))?,
            vec![Message::Pong(42)]
        );
        assert!(matches!(dispatch(&mut peer), Err(PeerError::Io(_))));
        Ok(())
    }

    struct NarrowingChain;

    impl ChainQuery for NarrowingChain {
        fn stale_tip_announcement(
            &self,
            _tip: Hash256,
            _peer_tips: &[Hash256],
        ) -> Option<StaleTipHeaders> {
            None
        }
        fn serve_compact_filters(
            &self,
            request: &FilterRequest,
            _: &dyn Fn() -> bool,
            send: &mut dyn FnMut(Message) -> Result<(), PeerError>,
        ) -> Result<FilterServing, PeerError> {
            let Message::GetCFilters(first) = &request.request else {
                return Ok(FilterServing::Done);
            };
            send(Message::Pong(u64::from(first.start_height)))?;
            Ok(FilterServing::Pending(FilterRequest {
                request: Message::GetCFilters(bitcoin::p2p::message_filter::GetCFilters {
                    filter_type: first.filter_type,
                    start_height: first.start_height + 1,
                    stop_hash: first.stop_hash,
                }),
                expected_end: Some(9),
            }))
        }

        fn headers_after(&self, _: &[BlockHash], _: BlockHash, _: usize) -> Vec<Header> {
            Vec::new()
        }

        fn serve_inventory_blocks(
            &self,
            _: &[Inventory],
            _: Option<u64>,
            _: &dyn Fn() -> bool,
            _: &mut dyn FnMut(Message) -> Result<(), PeerError>,
        ) -> Result<InventoryServing, PeerError> {
            Ok(InventoryServing::default())
        }

        fn block_transactions(
            &self,
            _: &BlockTransactionsRequest,
            _: Option<u64>,
            _: &dyn Fn() -> bool,
        ) -> Result<Option<Message>, PeerError> {
            Ok(None)
        }
    }

    #[test]
    fn filter_remainder_is_the_parked_requests_only_cursor() -> Result<(), PeerError> {
        let mut peer = ready_peer();
        let request = Message::GetCFilters(bitcoin::p2p::message_filter::GetCFilters {
            filter_type: 0,
            start_height: 3,
            stop_hash: bitcoin::BlockHash::all_zeros(),
        });
        let mut sent = Vec::new();

        dispatch_inbound_full(
            &mut peer,
            &request,
            Some(&NarrowingChain),
            None,
            Some(0),
            &|| true,
            &|| true,
            &mut |message| {
                sent.push(message);
                Ok(())
            },
            &mut |_| {},
            &mut |_| {},
        )?;

        assert_eq!(sent, vec![Message::Pong(3)]);
        let parked = peer
            .pending_filter_request
            .as_ref()
            .ok_or(PeerError::Protocol("the remainder was not parked"))?;
        assert_eq!(
            parked.pending,
            FilterRequest {
                request: Message::GetCFilters(bitcoin::p2p::message_filter::GetCFilters {
                    filter_type: 0,
                    start_height: 4,
                    stop_hash: bitcoin::BlockHash::all_zeros(),
                }),
                expected_end: Some(9),
            }
        );
        Ok(())
    }

    fn version_at(version: u32) -> Message {
        Message::Version(bitcoin::p2p::message_network::VersionMessage {
            version,
            ..crate::handshake::version_message(
                1,
                0,
                crate::peer_info::PeerRole::FullRelay,
                bitcoin::p2p::ServiceFlags::NETWORK,
                bitcoin_rs_consensus::primitives::USER_AGENT,
            )
        })
    }

    #[test]
    fn version_reply_orders_features_between_feature_messages_and_verack() -> Result<(), PeerError>
    {
        for version in [FEATURE_VERSION - 1, PROTOCOL_VERSION] {
            let mut peer = Peer::new(Cursor::new(Vec::<u8>::new()), Magic::BITCOIN);
            peer.offer_stale_tip_relay(true);

            let responses = dispatch_inbound(&mut peer, &version_at(version))?;

            let mut expected = feature_messages().to_vec();
            expected.extend(
                negotiated_features(&peer, version)
                    .into_iter()
                    .map(Message::Feature),
            );
            expected.push(Message::Verack);
            assert_eq!(responses, expected);
            let announced = responses
                .iter()
                .any(|response| matches!(response, Message::Feature(_)));
            assert_eq!(announced, version >= FEATURE_VERSION);
        }
        Ok(())
    }

    #[test]
    fn remote_feature_is_accepted_before_verack_and_rejected_after() -> Result<(), PeerError> {
        let feature = Message::Feature(FeatureAnnouncement::new(
            FeatureId::from_raw_unchecked(b"BIP332".to_vec()),
            vec![1],
        ));
        let mut peer = Peer::new(Cursor::new(Vec::<u8>::new()), Magic::BITCOIN);
        dispatch_inbound(&mut peer, &version_at(PROTOCOL_VERSION))?;

        assert_eq!(dispatch_inbound(&mut peer, &feature)?, []);
        assert_eq!(peer.remote_feature(b"BIP332"), Some([1].as_slice()));

        dispatch_inbound(&mut peer, &Message::Verack)?;
        assert_eq!(peer.state, PeerState::Ready);
        let before = peer_snapshot(&peer);
        assert!(matches!(
            dispatch_inbound(&mut peer, &feature),
            Err(PeerError::Misbehavior(_))
        ));
        assert_eq!(peer_snapshot(&peer), before);
        assert_eq!(peer.remote_feature(b"BIP332"), Some([1].as_slice()));
        Ok(())
    }

    #[test]
    fn version_reply_sends_the_offered_sendpackages_once_before_verack() -> Result<(), PeerError> {
        let both = PKG_RELAY_PKGTXNS | PKG_RELAY_ANC;
        let mut peer = Peer::new(Cursor::new(Vec::<u8>::new()), Magic::BITCOIN);
        peer.offer_package_relay(both | (1 << 40));
        peer.offer_stale_tip_relay(true);

        let first = dispatch_inbound(&mut peer, &version_at(PROTOCOL_VERSION))?;

        let mut expected = feature_messages().to_vec();
        expected.extend(
            negotiated_features(&peer, PROTOCOL_VERSION)
                .into_iter()
                .map(Message::Feature),
        );
        expected.push(Message::SendPackages(SendPackages { versions: both }));
        expected.push(Message::Verack);
        assert_eq!(first, expected);

        let before = peer_snapshot(&peer);
        let remote_version = peer.remote_version.clone();
        assert!(matches!(
            dispatch_inbound(&mut peer, &version_at(PROTOCOL_VERSION - 1)),
            Err(PeerError::Misbehavior("duplicate version message"))
        ));
        assert_eq!(peer_snapshot(&peer), before);
        assert_eq!(peer.remote_version, remote_version);
        Ok(())
    }

    const BOTH_PACKAGE_BITS: u64 = PKG_RELAY_PKGTXNS | PKG_RELAY_ANC;

    fn package_peer(bits: u64) -> Result<Peer<Cursor<Vec<u8>>>, PeerError> {
        let mut peer = Peer::new(Cursor::new(Vec::new()), Magic::BITCOIN);
        peer.offer_package_relay(bits);
        dispatch_inbound(&mut peer, &version_at(PROTOCOL_VERSION))?;
        dispatch_inbound(&mut peer, &Message::WtxidRelay)?;
        dispatch_inbound(
            &mut peer,
            &Message::SendPackages(SendPackages { versions: bits }),
        )?;
        dispatch_inbound(&mut peer, &Message::Verack)?;
        assert_eq!(peer.package_relay_versions(), bits);
        Ok(peer)
    }

    fn package_item(inv_type: u32, wtxid: Wtxid) -> Inventory {
        Inventory::Unknown {
            inv_type,
            hash: *wtxid.as_bytes(),
        }
    }

    fn dispatch_over<S>(
        peer: &mut Peer<S>,
        message: &Message,
        inventory: &dyn TxInventory,
    ) -> Result<Vec<Message>, PeerError> {
        let collected = RefCell::new(Vec::new());
        dispatch_inbound_full(
            peer,
            message,
            None,
            Some(inventory),
            Some(0),
            &|| true,
            &|| true,
            &mut |response| {
                collected.borrow_mut().push(response);
                Ok(())
            },
            &mut |_| {},
            &mut |_| {},
        )?;
        Ok(collected.into_inner())
    }

    #[test]
    fn package_messages_without_negotiation_are_protocol_violations() {
        let wtxid = dummy_tx(1).wtxid();
        for message in [
            Message::AncPkgInfo(AncPkgInfo {
                wtxids: vec![wtxid],
            }),
            Message::GetPkgTxns(GetPkgTxns {
                wtxids: vec![wtxid],
            }),
            Message::PkgTxnsPayload(bytes::Bytes::new()),
            Message::GetData(vec![package_item(MSG_ANCPKGINFO, wtxid)]),
            Message::GetData(vec![package_item(MSG_PKGTXNS, wtxid)]),
            Message::Inv(vec![package_item(MSG_ANCPKGINFO, wtxid)]),
            Message::Inv(vec![package_item(MSG_PKGTXNS, wtxid)]),
        ] {
            let mut peer = ready_peer();
            let before = peer_snapshot(&peer);

            assert!(
                matches!(
                    dispatch_inbound(&mut peer, &message),
                    Err(PeerError::Misbehavior(_))
                ),
                "{message:?}"
            );
            assert_eq!(peer_snapshot(&peer), before);
            assert!(peer.take_package_request().is_none());
        }
    }

    #[test]
    fn a_negotiated_bit_admits_only_its_own_messages() -> Result<(), PeerError> {
        let wtxid = dummy_tx(1).wtxid();
        let ancestor_only = [
            Message::GetPkgTxns(GetPkgTxns {
                wtxids: vec![wtxid],
            }),
            Message::PkgTxnsPayload(bytes::Bytes::new()),
        ];
        for message in ancestor_only {
            let mut peer = package_peer(PKG_RELAY_ANC)?;
            assert!(matches!(
                dispatch_inbound(&mut peer, &message),
                Err(PeerError::Misbehavior(_))
            ));
        }
        let batch_only = [
            Message::AncPkgInfo(AncPkgInfo {
                wtxids: vec![wtxid],
            }),
            Message::GetData(vec![package_item(MSG_ANCPKGINFO, wtxid)]),
        ];
        for message in batch_only {
            let mut peer = package_peer(PKG_RELAY_PKGTXNS)?;
            assert!(matches!(
                dispatch_inbound(&mut peer, &message),
                Err(PeerError::Misbehavior(_))
            ));
        }
        let mut peer = package_peer(PKG_RELAY_PKGTXNS)?;
        assert_eq!(
            dispatch_inbound(&mut peer, &Message::PkgTxnsPayload(bytes::Bytes::new()))?,
            []
        );
        Ok(())
    }

    #[test]
    fn package_only_inventory_types_are_never_valid_in_inv_or_getdata6() -> Result<(), PeerError> {
        let wtxid = dummy_tx(1).wtxid();
        for message in [
            Message::Inv(vec![package_item(MSG_ANCPKGINFO, wtxid)]),
            Message::Inv(vec![package_item(MSG_PKGTXNS, wtxid)]),
            Message::GetData(vec![package_item(MSG_PKGTXNS, wtxid)]),
        ] {
            let mut peer = package_peer(BOTH_PACKAGE_BITS)?;
            assert!(
                matches!(
                    dispatch_inbound(&mut peer, &message),
                    Err(PeerError::Misbehavior(_))
                ),
                "{message:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn getdata_ancpkginfo_serves_the_resident_package_and_reports_the_rest() -> Result<(), PeerError>
    {
        let parent = dummy_tx(1);
        let child = dummy_tx(2);
        let orphan = dummy_tx(3);
        let unknown = dummy_tx(4).wtxid();
        let misdirected = dummy_tx(5);
        let inventory = FakeTxInventory::empty()
            .with_resident_tx(parent.clone())
            .with_resident_tx(child.clone())
            .with_resident_tx(misdirected.clone())
            .with_tx(orphan.clone())
            .with_ancestor_package(child.wtxid(), vec![parent.wtxid(), child.wtxid()])
            .with_ancestor_package(
                misdirected.wtxid(),
                vec![misdirected.wtxid(), parent.wtxid()],
            );
        let mut peer = package_peer(BOTH_PACKAGE_BITS)?;

        let responses = dispatch_over(
            &mut peer,
            &Message::GetData(vec![
                package_item(MSG_ANCPKGINFO, child.wtxid()),
                package_item(MSG_ANCPKGINFO, orphan.wtxid()),
                package_item(MSG_ANCPKGINFO, unknown),
                package_item(MSG_ANCPKGINFO, misdirected.wtxid()),
            ]),
            &inventory,
        )?;

        assert_eq!(
            responses,
            vec![
                Message::AncPkgInfo(AncPkgInfo {
                    wtxids: vec![parent.wtxid(), child.wtxid()],
                }),
                Message::NotFound(vec![
                    package_item(MSG_ANCPKGINFO, orphan.wtxid()),
                    package_item(MSG_ANCPKGINFO, unknown),
                    package_item(MSG_ANCPKGINFO, misdirected.wtxid()),
                ]),
            ]
        );
        Ok(())
    }

    #[test]
    fn getdata_ancpkginfo_without_an_inventory_is_reported_missing() -> Result<(), PeerError> {
        let subject = dummy_tx(1).wtxid();
        let mut peer = package_peer(BOTH_PACKAGE_BITS)?;

        let responses = dispatch_inbound(
            &mut peer,
            &Message::GetData(vec![package_item(MSG_ANCPKGINFO, subject)]),
        )?;

        assert_eq!(
            responses,
            vec![Message::NotFound(vec![package_item(
                MSG_ANCPKGINFO,
                subject
            )])]
        );
        Ok(())
    }

    // P2P-01
    #[test]
    fn package_requests_without_inventory_cutoff_reveal_nothing() -> Result<(), PeerError> {
        let tx = dummy_tx(1);
        let wtxid = tx.wtxid();
        let inventory = FakeTxInventory::empty()
            .with_resident_tx(tx)
            .with_ancestor_package(wtxid, vec![wtxid]);
        let loaded = AtomicUsize::new(0);
        let counting = CountingResident {
            inner: &inventory,
            loaded: &loaded,
        };
        let ancestor = package_item(MSG_ANCPKGINFO, wtxid);
        for (message, expected) in [
            (
                Message::GetData(vec![ancestor]),
                Message::NotFound(vec![ancestor]),
            ),
            (
                Message::GetPkgTxns(GetPkgTxns {
                    wtxids: vec![wtxid],
                }),
                Message::NotFound(vec![Inventory::Unknown {
                    inv_type: MSG_PKGTXNS,
                    hash: combined_package_hash(&[wtxid]),
                }]),
            ),
        ] {
            let mut responses = Vec::new();
            dispatch_inbound_full(
                &mut package_peer(BOTH_PACKAGE_BITS)?,
                &message,
                None,
                Some(&counting),
                None,
                &|| true,
                &|| true,
                &mut |response| {
                    responses.push(response);
                    Ok(())
                },
                &mut |_| {},
                &mut |_| {},
            )?;
            assert_eq!(responses, vec![expected]);
        }
        assert_eq!(loaded.load(Ordering::SeqCst), 0);
        assert!(inventory.marks.lock().is_empty());
        Ok(())
    }

    #[test]
    fn getpkgtxns_is_all_resident_in_request_order_or_one_notfound() -> Result<(), PeerError> {
        let parent = dummy_tx(1);
        let child = dummy_tx(2);
        let orphan = dummy_tx(3);
        let unknown = dummy_tx(4).wtxid();
        let inventory = FakeTxInventory::empty()
            .with_resident_tx(parent.clone())
            .with_resident_tx(child.clone())
            .with_tx(orphan.clone());
        let mut peer = package_peer(BOTH_PACKAGE_BITS)?;

        let served = dispatch_over(
            &mut peer,
            &Message::GetPkgTxns(GetPkgTxns {
                wtxids: vec![child.wtxid(), parent.wtxid(), child.wtxid()],
            }),
            &inventory,
        )?;
        assert_eq!(
            served,
            vec![Message::PkgTxns(PkgTxns {
                txs: vec![child.clone(), parent.clone(), child.clone()],
            })]
        );

        for unavailable in [orphan.wtxid(), unknown] {
            let wtxids = vec![parent.wtxid(), unavailable, child.wtxid()];
            let responses = dispatch_over(
                &mut peer,
                &Message::GetPkgTxns(GetPkgTxns {
                    wtxids: wtxids.clone(),
                }),
                &inventory,
            )?;
            assert_eq!(
                responses,
                vec![Message::NotFound(vec![Inventory::Unknown {
                    inv_type: MSG_PKGTXNS,
                    hash: combined_package_hash(&wtxids),
                }])]
            );
        }
        Ok(())
    }

    #[test]
    fn getpkgtxns_without_an_inventory_is_one_notfound() -> Result<(), PeerError> {
        let wtxids = vec![dummy_tx(1).wtxid(), dummy_tx(2).wtxid()];
        let mut peer = package_peer(BOTH_PACKAGE_BITS)?;

        let responses = dispatch_inbound(
            &mut peer,
            &Message::GetPkgTxns(GetPkgTxns {
                wtxids: wtxids.clone(),
            }),
        )?;

        assert_eq!(
            responses,
            vec![Message::NotFound(vec![Inventory::Unknown {
                inv_type: MSG_PKGTXNS,
                hash: combined_package_hash(&wtxids),
            }])]
        );
        Ok(())
    }

    #[test]
    fn getpkgtxns_that_cannot_fit_one_frame_is_unavailable() -> Result<(), PeerError> {
        let bulky: Vec<Tx> = (1..=3_u8)
            .map(|byte| {
                let mut tx = dummy_tx(byte);
                tx.inputs[0].script_sig = vec![byte; 1_500_000].into();
                tx
            })
            .collect();
        let wtxids: Vec<Wtxid> = bulky.iter().map(Tx::wtxid).collect();
        let inventory = bulky
            .into_iter()
            .fold(FakeTxInventory::empty(), FakeTxInventory::with_resident_tx);
        let mut peer = package_peer(BOTH_PACKAGE_BITS)?;

        let responses = dispatch_over(
            &mut peer,
            &Message::GetPkgTxns(GetPkgTxns {
                wtxids: wtxids.clone(),
            }),
            &inventory,
        )?;

        assert_eq!(
            responses,
            vec![Message::NotFound(vec![Inventory::Unknown {
                inv_type: MSG_PKGTXNS,
                hash: combined_package_hash(&wtxids),
            }])]
        );
        Ok(())
    }

    #[test]
    fn getpkgtxns_is_left_unanswered_while_the_production_gate_is_closed() -> Result<(), PeerError>
    {
        let tx = dummy_tx(1);
        let inventory = FakeTxInventory::empty().with_resident_tx(tx.clone());
        let mut peer = package_peer(BOTH_PACKAGE_BITS)?;
        let loaded = AtomicUsize::new(0);
        let counting = CountingResident {
            inner: &inventory,
            loaded: &loaded,
        };

        dispatch_inbound_full(
            &mut peer,
            &Message::GetPkgTxns(GetPkgTxns {
                wtxids: vec![tx.wtxid()],
            }),
            None,
            Some(&counting),
            Some(0),
            &|| true,
            &|| false,
            &mut |response| panic!("a closed gate queued {response:?}"),
            &mut |_| {},
            &mut |_| {},
        )?;

        assert_eq!(loaded.load(Ordering::SeqCst), 0, "no body was loaded");
        Ok(())
    }

    struct CountingResident<'a> {
        inner: &'a FakeTxInventory,
        loaded: &'a AtomicUsize,
    }

    impl TxInventory for CountingResident<'_> {
        fn have_tx(&self, hash: Hash256, hash_is_wtxid: bool) -> bool {
            self.inner.have_tx(hash, hash_is_wtxid)
        }

        fn get_tx(&self, txid: Txid, _last_inv_sequence: u64) -> Option<Tx> {
            self.inner.get_tx(txid, _last_inv_sequence)
        }

        fn get_tx_by_wtxid(&self, wtxid: Wtxid, _last_inv_sequence: u64) -> Option<Tx> {
            self.inner.get_tx_by_wtxid(wtxid, _last_inv_sequence)
        }

        fn resident_ancestor_package(
            &self,
            wtxid: Wtxid,
            _last_inv_sequence: u64,
        ) -> Option<Vec<Wtxid>> {
            self.inner
                .resident_ancestor_package(wtxid, _last_inv_sequence)
        }

        fn resident_package(&self, wtxids: &[Wtxid]) -> Option<Vec<Arc<Tx>>> {
            self.loaded.fetch_add(1, Ordering::SeqCst);
            self.inner.resident_package(wtxids)
        }

        fn package_for_relay(
            &self,
            wtxids: &[Wtxid],
            _last_inv_sequence: u64,
        ) -> Option<Vec<Arc<Tx>>> {
            self.resident_package(wtxids)
        }
    }

    #[test]
    fn ancpkginfo_hands_the_missing_members_to_the_request_owner_once() -> Result<(), PeerError> {
        let parent = dummy_tx(1);
        let child = dummy_tx(2);
        let message = Message::AncPkgInfo(AncPkgInfo {
            wtxids: vec![parent.wtxid(), child.wtxid()],
        });
        let mut peer = package_peer(BOTH_PACKAGE_BITS)?;

        let refused = FakeTxInventory::empty()
            .with_tx(child.clone())
            .with_have(*parent.wtxid().as_bytes())
            .with_have(*child.wtxid().as_bytes());
        assert_eq!(dispatch_over(&mut peer, &message, &refused)?, []);
        assert_eq!(
            peer.take_package_request(),
            Some(PackageRequest {
                subject: child.wtxid(),
                wtxids: vec![parent.wtxid(), child.wtxid()],
            })
        );
        assert_eq!(peer.take_package_request(), None, "one handoff per message");

        let resident_parent = FakeTxInventory::empty().with_resident_tx(parent);
        dispatch_over(&mut peer, &message, &resident_parent)?;
        assert_eq!(
            peer.take_package_request(),
            Some(PackageRequest {
                subject: child.wtxid(),
                wtxids: vec![child.wtxid()],
            })
        );
        Ok(())
    }

    #[test]
    fn ancpkginfo_requests_nothing_when_nothing_is_missing_or_the_package_is_too_large()
    -> Result<(), PeerError> {
        let max = crate::packages::MAX_PACKAGE_COUNT;
        let held: Vec<Tx> = (1..=3_u8).map(dummy_tx).collect();
        let everything = held
            .iter()
            .cloned()
            .fold(FakeTxInventory::empty(), FakeTxInventory::with_resident_tx);
        let mut peer = package_peer(BOTH_PACKAGE_BITS)?;
        dispatch_over(
            &mut peer,
            &Message::AncPkgInfo(AncPkgInfo {
                wtxids: held.iter().map(Tx::wtxid).collect(),
            }),
            &everything,
        )?;
        assert_eq!(
            peer.take_package_request(),
            None,
            "subject already resident"
        );

        let too_many: Vec<Wtxid> = (0..=max)
            .map(|index| {
                let byte = u8::try_from(index).unwrap_or(u8::MAX);
                Wtxid::from(Hash256::from_le_bytes(&[byte.wrapping_add(1); 32]))
            })
            .collect();
        assert_eq!(too_many.len(), max + 1);
        dispatch_over(
            &mut peer,
            &Message::AncPkgInfo(AncPkgInfo { wtxids: too_many }),
            &FakeTxInventory::empty(),
        )?;
        assert_eq!(peer.take_package_request(), None, "above admission bound");

        let exact: Vec<Wtxid> = (1..=u8::try_from(max).unwrap_or(u8::MAX))
            .map(|byte| Wtxid::from(Hash256::from_le_bytes(&[byte; 32])))
            .collect();
        dispatch_over(
            &mut peer,
            &Message::AncPkgInfo(AncPkgInfo {
                wtxids: exact.clone(),
            }),
            &FakeTxInventory::empty(),
        )?;
        assert_eq!(
            peer.take_package_request().map(|request| request.wtxids),
            Some(exact),
            "a package at the bound is requested whole"
        );
        Ok(())
    }

    #[test]
    fn ancpkginfo_is_not_requested_while_transaction_relay_is_closed() -> Result<(), PeerError> {
        let wtxid = dummy_tx(1).wtxid();
        let mut peer = package_peer(BOTH_PACKAGE_BITS)?;

        let responses = dispatch_collect_closed_relay(
            &mut peer,
            &Message::AncPkgInfo(AncPkgInfo {
                wtxids: vec![wtxid],
            }),
            None,
            None,
        );

        assert_eq!(responses, []);
        assert_eq!(peer.take_package_request(), None);
        Ok(())
    }

    fn test_header(prev_blockhash: BlockHash, nonce: u32) -> Header {
        Header {
            version: 1,
            prev_blockhash,
            merkle_root: Hash256::from_le_bytes(&[0; 32]),
            time: nonce,
            bits: CompactTarget::from_consensus(0x207fffff),
            nonce,
        }
    }
}
