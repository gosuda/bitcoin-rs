use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, Read};
use std::path::{Path, PathBuf};

use bitcoin_rs_consensus::primitives::{Block, BlockHash, BlockImage, Network, OutPoint, hex};
use bitcoin_rs_consensus::verify_block::{BIP360_P2MR_PROFILE_NAME, RuleProfile};
use bitcoin_rs_consensus::{
    BlockRuleContext, ConsensusError, MAX_BLOCK_SERIALIZED_SIZE, UtxoCoin, check_image_body_binding,
};
use bitcoin_rs_storage::utxo::UtxoError;
use bitcoin_rs_storage::utxo::contract::{
    BlockChangeError, BlockChangeInputs, BlockSpendsError, CoinEntryError, SpentOutputLookup,
    block_spent_outputs, build_block_changes, populate_block_changes, resolve_coin_entries,
};
use bitcoin_rs_storage::utxo::core_snapshot::SnapshotError;
use bitcoin_rs_storage::utxo::record::UtxoRecord;
use bitcoin_rs_storage::{CoinKey, CoinStore, ColumnFamily, KvStore, StorageError};
use hashbrown::{HashMap, HashSet};
use serde::Serialize;
use thiserror::Error;

use crate::classify::{Classification, Level, classify_output};
use crate::dormant::Dormant;
use crate::evidence::Disclosures;

pub(crate) const SCHEMA_VERSION: &str = "bip362-census.v1";
pub(crate) const DRAFT_REV: &str = "368072350c18c441693c096ec2b9e94089262413";
pub(crate) const VECTOR_REV: &str = "735bb6fc7022ef3f644e7b27fe92083ddb5e60b7";
pub(crate) const PUBLISHED_HEIGHT: u32 = 975_019;
pub(crate) const PUBLISHED_HASH: &str =
    "0000000000000000000158c9898f947463d71d98c97f1dad1639e25114a1dae6";

#[derive(Debug, Error)]
pub(crate) enum Error {
    #[error("cannot open {path}: {source}")]
    Open {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Coins(#[from] UtxoError),
    #[error(transparent)]
    Snapshot(#[from] SnapshotError),
    #[error(transparent)]
    Prevout(#[from] CoinEntryError),
    #[error(transparent)]
    Changes(#[from] BlockChangeError),
    #[error(transparent)]
    Spends(#[from] BlockSpendsError),
    #[error(transparent)]
    Body(#[from] ConsensusError),
    #[error(transparent)]
    Decode(#[from] bitcoin_rs_consensus::primitives::DecodeError),
    #[error(transparent)]
    Hash(#[from] bitcoin_rs_consensus::primitives::HashError),
    #[error(transparent)]
    Hex(#[from] hex::HexError),
    #[error(transparent)]
    Json(#[from] sonic_rs::Error),
    #[error("at block height {height}: {source}")]
    Block {
        height: u32,
        #[source]
        source: Box<Error>,
    },
    #[error("{0}")]
    Input(String),
    #[error("UTXO count or satoshi amount overflow")]
    Overflow,
}

pub(crate) fn validate_rule_profile(name: &str) -> Result<RuleProfile, Error> {
    match name {
        _ if name == RuleProfile::BITCOIN.name() => Ok(RuleProfile::BITCOIN),
        BIP360_P2MR_PROFILE_NAME | "bip360-p2mr" | "bip360-p2mr-pqsig" => {
            Err(Error::Input(format!(
                "rule profile {name} is not supported: exposure-census implements BIP 362 v0.8.1 pre-BIP-360, pre-PQ disclosure rules"
            )))
        }
        _ => Err(Error::Input(format!(
            "unknown rule profile {name} (expected {})",
            RuleProfile::BITCOIN.name()
        ))),
    }
}

pub(crate) fn open_input(path: &Path) -> Result<File, Error> {
    File::open(path).map_err(|source| Error::Open {
        path: path.to_owned(),
        source,
    })
}

#[derive(Clone, Copy)]
pub(crate) struct Anchor {
    pub network: Network,
    pub height: u32,
    pub hash: BlockHash,
}

impl Anchor {
    pub(crate) fn published(self) -> bool {
        self.network == Network::Mainnet
            && self.height == PUBLISHED_HEIGHT
            && self.hash.to_string() == PUBLISHED_HASH
    }
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct Totals {
    pub outputs: u64,
    pub sats: u64,
}

impl Totals {
    pub(crate) fn add(&mut self, sats: u64) -> Result<(), Error> {
        self.merge(Self { outputs: 1, sats })
    }
    fn merge(&mut self, other: Self) -> Result<(), Error> {
        self.outputs = self
            .outputs
            .checked_add(other.outputs)
            .ok_or(Error::Overflow)?;
        self.sats = self.sats.checked_add(other.sats).ok_or(Error::Overflow)?;
        Ok(())
    }
}

#[derive(Serialize)]
struct Row {
    #[serde(flatten)]
    pub class: Classification,
    #[serde(flatten)]
    pub totals: Totals,
}

#[derive(Serialize)]
pub(crate) struct Breakdown {
    pub total: Totals,
    by_level: BTreeMap<Level, Totals>,
    rows: Vec<Row>,
}

pub(crate) struct Census {
    rule_profile: RuleProfile,
    rows: BTreeMap<Classification, Totals>,
}

impl Census {
    pub(crate) fn new(rule_profile: RuleProfile) -> Self {
        Self {
            rule_profile,
            rows: BTreeMap::new(),
        }
    }
    pub(crate) fn observe(
        &mut self,
        script: &[u8],
        sats: u64,
        complete: bool,
        db: &dyn KvStore,
    ) -> Result<(), Error> {
        let class = classify_output(
            script,
            complete,
            self.rule_profile.enforces_bip360_p2mr(),
            |s| db.get(ColumnFamily::IdxMeta, s).map(|v| v.is_some()),
        )?;
        self.rows.entry(class).or_default().add(sats)
    }
    pub(crate) fn finish(self) -> Result<Breakdown, Error> {
        let mut total = Totals::default();
        let mut by_level: BTreeMap<_, _> =
            Level::ALL.map(|level| (level, Totals::default())).into();
        let mut rows = Vec::with_capacity(self.rows.len());
        for (class, totals) in self.rows {
            total.merge(totals)?;
            by_level.entry(class.level).or_default().merge(totals)?;
            rows.push(Row { class, totals });
        }
        Ok(Breakdown {
            total,
            by_level,
            rows,
        })
    }
}

pub(crate) struct MatchWriter<'a> {
    store: &'a dyn KvStore,
    pending: HashSet<Vec<u8>>,
}

impl<'a> MatchWriter<'a> {
    pub(crate) fn new(store: &'a dyn KvStore) -> Self {
        Self {
            store,
            pending: HashSet::new(),
        }
    }
    pub(crate) fn add(&mut self, disclosures: &Disclosures) -> Result<(), Error> {
        disclosures.visit_matches(|script| {
            if !self.pending.contains(script) {
                self.pending.insert(script.to_vec());
            }
            if self.pending.len() >= 8192 {
                self.flush()?;
            }
            Ok(())
        })
    }
    pub(crate) fn flush(&mut self) -> Result<(), Error> {
        if !self.pending.is_empty() {
            let mut batch = self.store.new_batch();
            for script in self.pending.drain() {
                batch.put(ColumnFamily::IdxMeta, &script, &[]);
            }
            self.store.write_deferred(batch)?;
        }
        Ok(())
    }
}

struct Prevouts(HashMap<OutPoint, UtxoCoin>);

impl SpentOutputLookup for Prevouts {
    fn entry(&self, outpoint: &OutPoint) -> Option<&UtxoCoin> {
        self.0.get(outpoint)
    }
}

pub(crate) struct Replay<'a, 'db> {
    pub anchor: Anchor,
    pub coins: &'a CoinStore,
    pub writer: &'a mut MatchWriter<'db>,
    pub dormant: Option<&'a mut Dormant>,
}

fn read_block(
    text: &str,
    height: u32,
    previous: BlockHash,
    anchor: Anchor,
) -> Result<BlockImage, Error> {
    let image = BlockImage::from_raw(hex::hex_decode(text)?.into())?;
    let hash = image.block_hash();
    if image.header().prev_blockhash != previous
        || (height == 0 && hash.0 != anchor.network.genesis_block_hash())
    {
        return Err(Error::Input(format!(
            "unexpected genesis or parent for {hash}"
        )));
    }
    if height == anchor.height && hash != anchor.hash {
        return Err(Error::Input(format!(
            "expected anchor {}, got {hash}",
            anchor.hash
        )));
    }
    check_image_body_binding(
        &image,
        BlockRuleContext {
            segwit_active: anchor.network.is_segwit_active(height),
        },
    )?;
    Ok(image)
}

fn replay_block(
    replay: &mut Replay<'_, '_>,
    text: &str,
    height: u32,
    previous: BlockHash,
) -> Result<BlockHash, Error> {
    let image = read_block(text, height, previous, replay.anchor)?;
    let block = image.materialize();
    let txids: Vec<_> = image.identities().iter().map(|id| id.txid()).collect();
    let mut earlier = HashSet::new();
    let mut same_block = HashSet::new();
    let mut external = Vec::new();
    for (tx, txid) in block.txs.iter().zip(&txids) {
        let inputs = if tx.is_coinbase() {
            &[][..]
        } else {
            tx.inputs.as_slice()
        };
        for input in inputs {
            let prev = input.previous_output;
            if !earlier.contains(&prev.txid) {
                external.push(prev);
            } else if !same_block.insert(prev) {
                return Err(Error::Input("duplicate same-block spend".into()));
            }
        }
        if !earlier.insert(*txid) {
            return Err(Error::Input("duplicate transaction".into()));
        }
    }
    let resolved = Prevouts(
        resolve_coin_entries(replay.coins, &external)?
            .into_iter()
            .flatten()
            .map(|c| (c.outpoint, c))
            .collect(),
    );
    if resolved.0.len() != external.len() {
        return Err(Error::Input("missing or duplicate prevout".into()));
    }
    let (changes, undo, _) = build_block_changes(
        &BlockChangeInputs {
            block: &image,
            height,
            txids: &txids,
            same_block_spent: Some(&same_block),
            add_capacity: 0,
            remove_capacity: external.len(),
            max_script_size: bitcoin_rs_consensus::script::MAX_SCRIPT_SIZE,
        },
        &resolved,
    )?;
    let spent = block_spent_outputs(&block, height, &undo)?;
    let tip = replay.dormant.take_if(|_| height == replay.anchor.height);
    replay
        .writer
        .add(&block_disclosures(&block, &spent, height, tip)?)?;
    populate_block_changes(replay.coins, &changes)?;
    Ok(image.block_hash())
}

fn block_disclosures(
    block: &Block,
    spent: &[Vec<UtxoCoin>],
    height: u32,
    mut tip: Option<&mut Dormant>,
) -> Result<Disclosures, Error> {
    let mut evidence = Disclosures::default();
    for (tx, prevouts) in block.txs.iter().zip(spent) {
        for output in &tx.outputs {
            evidence.output(&output.script_pubkey);
        }
        if tx.is_coinbase() {
            evidence.input(&tx.inputs[0], None);
            continue;
        }
        for (input, coin) in tx.inputs.iter().zip(prevouts) {
            if let Some(dormant) = &mut tip {
                dormant.observe_tip(height, coin)?;
            }
            let script = coin.txout.script_pubkey.as_bytes();
            evidence.confirmed_spend(script);
            evidence.input(input, Some(script));
        }
    }
    Ok(evidence)
}

pub(crate) fn replay(mut reader: impl BufRead, mut replay: Replay<'_, '_>) -> Result<(), Error> {
    let mut line = String::new();
    let mut previous = BlockHash::default();
    let max_hex = MAX_BLOCK_SERIALIZED_SIZE * 2;
    for height in 0..=replay.anchor.height {
        line.clear();
        let read = reader.by_ref().take(max_hex + 2).read_line(&mut line)?;
        let text = line.strip_suffix('\n').unwrap_or(&line);
        let text = text.strip_suffix('\r').unwrap_or(text);
        if read == 0
            || text.is_empty()
            || u64::try_from(text.len()).map_err(|_| Error::Overflow)? > max_hex
        {
            return Err(Error::Input(format!(
                "missing, empty or oversized raw block at height {height}"
            )));
        }
        previous =
            replay_block(&mut replay, text, height, previous).map_err(|source| Error::Block {
                height,
                source: Box::new(source),
            })?;
    }
    if !reader.fill_buf()?.is_empty() {
        return Err(Error::Input(
            "archive continues past the requested anchor".into(),
        ));
    }
    replay.writer.flush()
}

pub(crate) fn visit_replayed(
    coins: &CoinStore,
    mut visit: impl FnMut(&UtxoRecord) -> Result<(), Error>,
) -> Result<(), Error> {
    let snapshot = coins.scan_snapshot()?;
    for row in snapshot.iter_prefix(ColumnFamily::Coins, &[])? {
        let (key, bytes) = row?;
        let key = CoinKey::from_slice(&key)?;
        visit(&UtxoRecord::from_encoded(&key, bytes.into_boxed_slice())?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bitcoin_rs_consensus::primitives::Hash256;
    use bitcoin_rs_storage::MemoryKvStore;
    use bitcoin_rs_storage::utxo::record::OwnedUtxoOut;

    use super::*;

    #[test]
    fn replay_uses_only_exact_width_coin_keys_for_txids() -> Result<(), Error> {
        let record = UtxoRecord::from_owned_outputs(
            Hash256::default(),
            &[OwnedUtxoOut::new(0, 1, vec![0x51], false, 1)],
        )?;
        let mut key = [0x42; 32];
        key[0] = 0x21;
        for raw_key in [&key[..31], key.as_slice(), &[0x42; 33]] {
            let coins = CoinStore::open(Arc::new(MemoryKvStore::new()), 1024);
            coins
                .store()
                .put(ColumnFamily::Coins, raw_key, record.bytes())?;
            let mut seen = None;
            let result = visit_replayed(&coins, |row| {
                seen = Some(row.txid().to_le_bytes());
                Ok(())
            });
            if raw_key.len() == key.len() {
                result?;
                assert_eq!(seen, Some(key));
            } else {
                assert!(matches!(
                    result,
                    Err(Error::Storage(StorageError::InvalidOperation(_)))
                ));
                assert_eq!(seen, None);
            }
        }
        Ok(())
    }

    #[test]
    fn validate_rule_profile_accepts_only_default_bitcoin_profile() {
        assert_eq!(
            validate_rule_profile("bitcoin").ok(),
            Some(RuleProfile::BITCOIN)
        );
        for unsupported in [BIP360_P2MR_PROFILE_NAME, "bip360-p2mr", "bip360-p2mr-pqsig"] {
            match validate_rule_profile(unsupported) {
                Err(Error::Input(message)) => {
                    assert!(message.contains(unsupported), "{message}");
                    assert!(message.contains("BIP 362 v0.8.1"), "{message}");
                }
                other => panic!("expected input error for {unsupported}, got {other:?}"),
            }
        }
        match validate_rule_profile("unknown") {
            Err(Error::Input(message)) => assert!(message.contains("unknown rule profile")),
            other => panic!("expected unknown profile error, got {other:?}"),
        }
    }
}
