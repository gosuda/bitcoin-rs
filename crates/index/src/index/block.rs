use super::{
    capability::{IndexCapabilities, IndexCapability},
    error::IndexError,
    rows::{LiveOp, PendingRows},
};
use crate::segment::tail::PreparedTail;
use crate::{
    types::MAX_POSITION_END_BYTES, types::ScriptHash, types::U24_MAX, types::encode_height,
};
use bitcoin_rs_consensus::ConsensusError;
use bitcoin_rs_consensus::primitives::{
    BlockImage, Hash256, OutPoint, TransactionView, Txid, layout::ByteSpan,
};

/// Pre-image of a spent coin: the fields a self-contained `ScriptLive` delete
/// must carry so rollback undo can restore the row byte-for-byte (`PRJ-11`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SpentCoin<'a> {
    pub script: &'a [u8],
    pub value: u64,
    pub height: u32,
    pub coinbase: bool,
}

pub trait SpentCoins {
    fn spent_coin(&self, txid: &[u8; 32], vout: u32) -> Option<SpentCoin<'_>>;

    /// Gives the source the parsed block whose inputs the next `spent_coin` calls name.
    ///
    /// The preparation calls it one time for each parse, after the block hash matches.
    ///
    /// A source that uses input positions must authenticate the image's transaction commitment.
    fn bind_block(&self, _image: &BlockImage) -> Result<(), ConsensusError> {
        Ok(())
    }
}

pub(crate) struct NoSpentScripts;

impl SpentCoins for NoSpentScripts {
    fn spent_coin(&self, _txid: &[u8; 32], _vout: u32) -> Option<SpentCoin<'_>> {
        None
    }
}
pub use bitcoin_rs_consensus::script::MAX_SCRIPT_SIZE as MAX_LIVE_SCRIPT_SIZE;

/// `BLK-01`: the fallback path builds one owned block image per body and both
/// the live rows and the committed facts borrow from it.
pub(crate) fn parse_body(block: &[u8]) -> Result<BlockImage, IndexError> {
    BlockImage::from_raw(bitcoin_rs_storage::Bytes::copy_from_slice(block))
        .map_err(IndexError::BlockParse)
}

pub(crate) struct CommittedBlockSpentCoins<'a> {
    map: hashbrown::HashMap<([u8; 32], u32), SpentCoin<'a>>,
}

impl<'a> CommittedBlockSpentCoins<'a> {
    #[must_use]
    pub(crate) fn new(block: &'a bitcoin_rs_storage::CommittedBlock) -> Self {
        let mut map = hashbrown::HashMap::new();
        for tx in &block.txs {
            for input in &tx.inputs {
                if is_null_prevout(&input.txid, input.vout) {
                    continue;
                }
                map.insert(
                    (input.txid, input.vout),
                    SpentCoin {
                        script: input.script.as_ref(),
                        value: input.value,
                        height: input.height,
                        coinbase: input.coinbase,
                    },
                );
            }
        }
        Self { map }
    }
}

impl SpentCoins for CommittedBlockSpentCoins<'_> {
    fn spent_coin(&self, txid: &[u8; 32], vout: u32) -> Option<SpentCoin<'_>> {
        self.map.get(&(*txid, vout)).copied()
    }
}

/// `PRJ-01`: the live rows come from the committed facts the runtime already
/// holds; this path never parses a block.
pub(super) fn pending_rows_for_facts(
    block: &bitcoin_rs_storage::CommittedBlock,
    capabilities: IndexCapabilities,
    tail: &PreparedTail,
) -> Result<PendingRows, IndexError> {
    let mut rows = PendingRows::default();
    rows.header_rows.push(block.header);
    if !capabilities.contains(IndexCapability::ScriptLive) {
        return Ok(rows);
    }
    let height_bytes = encode_height(block.height);
    let mut live_created: Vec<LiveCreation> = Vec::new();
    let mut live_spent: Vec<([u8; 32], u32, Option<[u8; 32]>)> = Vec::new();
    let history = !tail.outputs.is_empty();
    for (tx_index, tx) in block.txs.iter().enumerate() {
        let input_digests = tail.inputs.get(tx_index).map(Vec::as_slice).unwrap_or(&[]);
        for (input_index, input) in tx.inputs.iter().enumerate() {
            if is_null_prevout(&input.txid, input.vout) {
                continue;
            }
            let digest = input_digests.get(input_index).copied().flatten();
            live_spent.push((input.txid, input.vout, digest));
        }
        if height_bytes == [0_u8; crate::types::HEIGHT_SIZE] {
            continue;
        }
        let output_digests = tail.outputs.get(tx_index).map(Vec::as_slice).unwrap_or(&[]);
        for (output_index, output) in tx.outputs.iter().enumerate() {
            let digest = output_digests.get(output_index).copied().flatten();
            let scripthash = match digest {
                Some(bytes) if output.script.len() <= MAX_LIVE_SCRIPT_SIZE => {
                    Some(ScriptHash::from_byte_array(bytes))
                }
                Some(_) => None,
                None if history => None,
                None => live_admission(output.script.as_ref()),
            };
            live_created.push(LiveCreation {
                txid: tx.txid,
                vout: output.vout,
                scripthash,
                value: output.value,
                coinbase: tx
                    .inputs
                    .iter()
                    .all(|input| is_null_prevout(&input.txid, input.vout)),
            });
        }
    }
    let spent_coins = CommittedBlockSpentCoins::new(block);
    push_live_ops(
        &mut rows,
        live_created,
        live_spent,
        block.height,
        &spent_coins,
        &NoSpentScripts,
    )?;
    Ok(rows)
}

/// `BLK-01`, `BLK-04`: the body fallback derives its live rows from the one
/// block image; the caller passes the same image to `committed_block_from_image`.
pub(super) fn pending_rows_for_image(
    image: &BlockImage,
    height: u32,
    capabilities: IndexCapabilities,
    spent_coins: &dyn SpentCoins,
    tail: &PreparedTail,
) -> Result<PendingRows, IndexError> {
    let mut rows = PendingRows::default();
    rows.header_rows.push(image.header_bytes());
    if !capabilities.contains(IndexCapability::ScriptLive) {
        return Ok(rows);
    }
    let height_bytes = encode_height(height);
    let mut live_created: Vec<LiveCreation> = Vec::new();
    let mut live_spent: Vec<([u8; 32], u32, Option<[u8; 32]>)> = Vec::new();
    let history = !tail.outputs.is_empty();
    for index in 0..image.tx_count() {
        let tx = image.tx(index);
        let txid = *tx.txid().as_bytes();
        let input_digests = tail.inputs.get(index).map(Vec::as_slice).unwrap_or(&[]);
        for input in 0..tx.input_count() {
            let outpoint = tx.input_outpoint(input);
            let prevout_txid = *outpoint.txid.as_bytes();
            if is_null_prevout(&prevout_txid, outpoint.vout) {
                continue;
            }
            let digest = input_digests.get(input).copied().flatten();
            live_spent.push((prevout_txid, outpoint.vout, digest));
        }
        if height_bytes == [0_u8; crate::types::HEIGHT_SIZE] {
            continue;
        }
        let coinbase = tx.is_coinbase();
        let output_digests = tail.outputs.get(index).map(Vec::as_slice).unwrap_or(&[]);
        for output in 0..tx.output_count() {
            let Ok(vout) = u32::try_from(output) else {
                continue;
            };
            let script = tx.output_script(output);
            let digest = output_digests.get(output).copied().flatten();
            let scripthash = match digest {
                Some(bytes) if script.len() <= MAX_LIVE_SCRIPT_SIZE => {
                    Some(ScriptHash::from_byte_array(bytes))
                }
                Some(_) => None,
                None if history => None,
                None => live_admission(script),
            };
            live_created.push(LiveCreation {
                txid,
                vout,
                scripthash,
                value: output_value_at(&tx, output),
                coinbase,
            });
        }
    }
    push_live_ops(
        &mut rows,
        live_created,
        live_spent,
        height,
        spent_coins,
        spent_coins,
    )?;
    Ok(rows)
}

struct LiveCreation {
    txid: [u8; 32],
    vout: u32,
    scripthash: Option<ScriptHash>,
    value: u64,
    coinbase: bool,
}
pub(crate) const PROJECTION_LAYOUT_BYTES_PER_ELEMENT: usize = 4
    * (core::mem::size_of::<LiveCreation>()
        + core::mem::size_of::<LiveOp>()
        + core::mem::size_of::<([u8; 32], u32, Option<[u8; 32]>)>() * 3
        + core::mem::size_of::<(([u8; 32], u32), CreatedCoin)>()
        + core::mem::size_of::<(([u8; 32], u32), SpentCoin<'static>)>());

fn output_value_at(tx: &TransactionView<'_>, vout: usize) -> u64 {
    tx.output_value(vout).to_sat()
}

/// `created_lookup` answers only for coins that existed before this block, so
/// the block's own outputs never produce a delete for themselves.
fn push_live_ops(
    rows: &mut PendingRows,
    mut created: Vec<LiveCreation>,
    spent: Vec<([u8; 32], u32, Option<[u8; 32]>)>,
    height: u32,
    spent_coins: &dyn SpentCoins,
    created_lookup: &dyn SpentCoins,
) -> Result<(), IndexError> {
    let mut created_index: hashbrown::HashMap<([u8; 32], u32), usize> =
        hashbrown::HashMap::with_capacity(created.len());
    let mut duplicates: Vec<(([u8; 32], u32), usize)> = Vec::new();
    for (index, creation) in created.iter().enumerate() {
        let key = (creation.txid, creation.vout);
        match created_index.entry(key) {
            hashbrown::hash_map::Entry::Occupied(_) => duplicates.push((key, index)),
            hashbrown::hash_map::Entry::Vacant(slot) => {
                slot.insert(index);
            }
        }
    }
    let mut deletes = Vec::new();
    for (txid, vout, digest) in spent {
        if let Some(&first) = created_index.get(&(txid, vout)) {
            created[first].scripthash = None;
            for (key, index) in &duplicates {
                if *key == (txid, vout) {
                    created[*index].scripthash = None;
                }
            }
            continue;
        }
        let coin = spent_coins
            .spent_coin(&txid, vout)
            .ok_or(IndexError::MissingSpentCoin { txid, vout, height })?;
        let outpoint = OutPoint::new(Txid(Hash256::from_le_bytes(&txid)), vout);
        let scripthash = digest
            .map(ScriptHash::from_byte_array)
            .unwrap_or_else(|| ScriptHash::from_script_bytes(coin.script));
        deletes.push(LiveOp::Delete {
            row: crate::types::ScriptLiveRow::new(scripthash, &outpoint),
            coin: crate::types::ScriptLiveCoin::new(
                scripthash,
                coin.value,
                coin.height,
                coin.coinbase,
            ),
        });
    }
    for creation in created {
        let Some(scripthash) = creation.scripthash else {
            continue;
        };
        let outpoint = OutPoint::new(Txid(Hash256::from_le_bytes(&creation.txid)), creation.vout);
        if let Some(old_coin) = created_lookup.spent_coin(&creation.txid, creation.vout) {
            let old_scripthash = ScriptHash::from_script_bytes(old_coin.script);
            rows.live_ops.push(LiveOp::Delete {
                row: crate::types::ScriptLiveRow::new(old_scripthash, &outpoint),
                coin: crate::types::ScriptLiveCoin::new(
                    old_scripthash,
                    old_coin.value,
                    old_coin.height,
                    old_coin.coinbase,
                ),
            });
        }
        rows.live_ops.push(LiveOp::Insert {
            row: crate::types::ScriptLiveRow::new(scripthash, &outpoint),
            coin: crate::types::ScriptLiveCoin::new(
                scripthash,
                creation.value,
                height,
                creation.coinbase,
            ),
        });
    }
    rows.live_ops.extend(deletes);
    Ok(())
}

fn is_null_prevout(prevout_txid: &[u8], vout: u32) -> bool {
    vout == u32::MAX && prevout_txid.iter().all(|byte| *byte == 0)
}

#[inline]
pub(super) fn is_op_return_script(script: &[u8]) -> bool {
    matches!(script.first(), Some(0x6a))
}

pub fn live_admission(script: &[u8]) -> Option<ScriptHash> {
    let admitted = !is_op_return_script(script) && script.len() <= MAX_LIVE_SCRIPT_SIZE;
    admitted.then(|| ScriptHash::from_script_bytes(script))
}

pub(crate) struct BodyFacts<'a> {
    pub height: u32,
    pub needs_scripts: bool,
    pub spent_coins: &'a dyn SpentCoins,
}

#[derive(Clone)]
struct CreatedCoin {
    script: bitcoin_rs_storage::FactsScript,
    value: u64,
    height: u32,
    coinbase: bool,
}

type CreatedCoins = hashbrown::HashMap<([u8; 32], u32), CreatedCoin>;

fn check_position(span: ByteSpan) -> Result<(), IndexError> {
    let end = u64::from(span.start()).saturating_add(u64::from(span.len()));
    let past_cap = u64::try_from(MAX_POSITION_END_BYTES).map_or(true, |cap| end > cap);
    if span.start() > U24_MAX || span.len() > U24_MAX || past_cap {
        return Err(IndexError::UnaddressablePosition {
            offset: u64::from(span.start()),
        });
    }
    Ok(())
}

#[cfg(feature = "silent-payments")]
pub(crate) fn committed_tweak_block(
    height: u32,
    hash: [u8; 32],
    image: &BlockImage,
    spent_coins: &dyn SpentCoins,
) -> Result<bitcoin_rs_storage::CommittedBlock, IndexError> {
    let actual = *image.block_hash().as_bytes();
    if actual != hash {
        return Err(IndexError::BlockIdentityMismatch {
            height,
            expected: hash,
            actual,
        });
    }
    spent_coins
        .bind_block(image)
        .map_err(|source| IndexError::BlockTransactionCommitment { height, source })?;
    committed_block_from_image(
        image,
        hash,
        *image.header().prev_blockhash.as_bytes(),
        &BodyFacts {
            height,
            needs_scripts: true,
            spent_coins,
        },
    )
}

pub(crate) fn committed_block_from_image(
    image: &BlockImage,
    hash: [u8; 32],
    parent_hash: [u8; 32],
    facts: &BodyFacts<'_>,
) -> Result<bitcoin_rs_storage::CommittedBlock, IndexError> {
    let mut created = CreatedCoins::new();
    let mut txs = Vec::with_capacity(image.tx_count());
    for index in 0..image.tx_count() {
        let tx = image.tx(index);
        let span = tx.layout().span();
        check_position(span)?;
        let txid = *tx.txid().as_bytes();
        let inputs = committed_inputs(&tx, facts, &created)?;
        let outputs = committed_outputs(&tx, txid, facts.height, &mut created);
        txs.push(bitcoin_rs_storage::committed_facts::TxFacts {
            txid,
            offset: span.start(),
            len: span.len(),
            inputs,
            outputs,
        });
    }
    Ok(bitcoin_rs_storage::CommittedBlock {
        height: facts.height,
        hash,
        parent_hash,
        header: image.header_bytes(),
        txs,
    })
}

fn committed_inputs(
    tx: &TransactionView<'_>,
    facts: &BodyFacts<'_>,
    created: &CreatedCoins,
) -> Result<Vec<bitcoin_rs_storage::committed_facts::SpentPrevout>, IndexError> {
    let mut inputs = Vec::with_capacity(tx.input_count());
    for input in 0..tx.input_count() {
        let outpoint = tx.input_outpoint(input);
        let prev_txid = *outpoint.txid.as_bytes();
        let vout = outpoint.vout;
        if is_null_prevout(&prev_txid, vout) {
            inputs.push(bitcoin_rs_storage::committed_facts::SpentPrevout {
                txid: [0u8; 32],
                vout: u32::MAX,
                value: 0,
                script: bitcoin_rs_storage::FactsScript::default(),
                height: facts.height,
                coinbase: true,
            });
            continue;
        }
        let coin = resolve_spent_coin(prev_txid, vout, facts, created)?;
        inputs.push(bitcoin_rs_storage::committed_facts::SpentPrevout {
            txid: prev_txid,
            vout,
            value: coin.value,
            script: coin.script,
            height: coin.height,
            coinbase: coin.coinbase,
        });
    }
    Ok(inputs)
}

fn resolve_spent_coin(
    prev_txid: [u8; 32],
    vout: u32,
    facts: &BodyFacts<'_>,
    created: &CreatedCoins,
) -> Result<CreatedCoin, IndexError> {
    if let Some(coin) = created.get(&(prev_txid, vout)) {
        return Ok(coin.clone());
    }
    if let Some(coin) = facts.spent_coins.spent_coin(&prev_txid, vout) {
        return Ok(CreatedCoin {
            script: bitcoin_rs_storage::FactsScript::copy_from_slice(coin.script),
            value: coin.value,
            height: coin.height,
            coinbase: coin.coinbase,
        });
    }
    if facts.needs_scripts {
        return Err(IndexError::MissingSpentCoin {
            txid: prev_txid,
            vout,
            height: facts.height,
        });
    }
    Ok(CreatedCoin {
        script: bitcoin_rs_storage::FactsScript::default(),
        value: 0,
        height: 0,
        coinbase: false,
    })
}

fn committed_outputs(
    tx: &TransactionView<'_>,
    txid: [u8; 32],
    height: u32,
    created: &mut CreatedCoins,
) -> Vec<bitcoin_rs_storage::committed_facts::CreatedOutput> {
    let coinbase = tx.is_coinbase();
    let mut outputs = Vec::with_capacity(tx.output_count());
    for index in 0..tx.output_count() {
        let Ok(vout) = u32::try_from(index) else {
            break;
        };
        let script = bitcoin_rs_storage::FactsScript::copy_from_slice(tx.output_script(index));
        let value = output_value_at(tx, index);
        created.insert(
            (txid, vout),
            CreatedCoin {
                script: script.clone(),
                value,
                height,
                coinbase,
            },
        );
        outputs.push(bitcoin_rs_storage::committed_facts::CreatedOutput {
            vout,
            value,
            script,
        });
    }
    outputs
}

#[cfg(test)]
mod tests {
    use super::pending_rows_for_facts;
    use crate::index::capability::IndexCapabilities;
    use bitcoin_rs_storage::CommittedBlock;
    use bitcoin_rs_storage::FactsScript;
    use bitcoin_rs_storage::committed_facts::{CreatedOutput, SpentPrevout, TxFacts};

    fn block_with_spend() -> CommittedBlock {
        CommittedBlock {
            height: 1,
            hash: [3; 32],
            parent_hash: [4; 32],
            header: [5; 80],
            txs: vec![TxFacts {
                txid: [6; 32],
                offset: 0,
                len: 0,
                inputs: vec![SpentPrevout {
                    txid: [7; 32],
                    vout: 0,
                    value: 5,
                    script: FactsScript::copy_from_slice(&[0x51]),
                    height: 0,
                    coinbase: false,
                }],
                outputs: vec![CreatedOutput {
                    vout: 0,
                    value: 4,
                    script: FactsScript::copy_from_slice(&[0x51]),
                }],
            }],
        }
    }

    #[cfg(feature = "silent-payments")]
    mod tweak_inputs {
        use super::super::{CommittedBlockSpentCoins, NoSpentScripts, committed_tweak_block};
        use super::block_with_spend;
        use crate::IndexError;
        use crate::portable::TestError;
        use crate::silent_payments::committed_block_tweaks;
        use bitcoin::hex::FromHex as _;
        use bitcoin_rs_chain::chain::regtest_fixture::{coinbase, mined_block_with_prev_hash};
        use bitcoin_rs_consensus::primitives::{
            Amount, Block, BlockImage, Hash256, OutPoint, Tx, TxIn, TxOut, Txid, Witness,
            encode::double_sha256,
        };
        use bitcoin_rs_consensus::{BlockRuleContext, compute_merkle_root};
        use bitcoin_rs_storage::utxo::contract::BlockSpendsError;

        const SEGWIT: BlockRuleContext = BlockRuleContext {
            segwit_active: true,
        };

        fn witness_spend() -> Result<(Block, [u8; 33]), TestError> {
            let key = <[u8; 33]>::from_hex(
                "025a1e61f898173040e20616d43e9f496fba90338a39faa1ed98fcbaeee4dd9be5",
            )?;
            let funding = Tx {
                inputs: vec![TxIn {
                    previous_output: OutPoint::new(Txid(Hash256::from_le_bytes(&[7; 32])), 0),
                    ..TxIn::default()
                }],
                outputs: vec![
                    TxOut {
                        value: Amount::from_sat(3),
                        script_pubkey: Vec::from_hex(
                            "001419c2f3ae0ca3b642bd3e49598b8da89f50c14161",
                        )?
                        .into(),
                    },
                    TxOut {
                        value: Amount::from_sat(1),
                        ..TxOut::default()
                    },
                ],
                ..Tx::default()
            };
            let spend = Tx {
                inputs: vec![
                    TxIn {
                        previous_output: OutPoint::new(funding.txid(), 0),
                        witness: vec![vec![1; 71], key.to_vec()].into(),
                        ..TxIn::default()
                    },
                    TxIn {
                        previous_output: OutPoint::new(funding.txid(), 1),
                        script_sig: vec![0x51].into(),
                        ..TxIn::default()
                    },
                ],
                outputs: vec![TxOut {
                    value: Amount::from_sat(2),
                    script_pubkey: [vec![0x51, 0x20], vec![0x11; 32]].concat().into(),
                }],
                ..Tx::default()
            };
            let mut leaves = vec![
                [0; 32],
                *funding.wtxid().as_bytes(),
                *spend.wtxid().as_bytes(),
            ];
            let mut preimage = [0; 64];
            preimage[..32]
                .copy_from_slice(&compute_merkle_root(&mut leaves).ok_or("witness root")?);
            let commitment = double_sha256(&preimage).to_le_bytes();
            let mut reward = coinbase(2);
            reward.inputs[0].witness.push(&[0; 32]);
            reward.outputs.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: [&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed][..], &commitment]
                    .concat()
                    .into(),
            });
            let block =
                mined_block_with_prev_hash(Default::default(), 2, vec![reward, funding, spend])?;
            Ok((block, key))
        }

        #[test]
        fn committed_projection_binds_witness_and_same_block_spends() -> Result<(), TestError> {
            let (mut block, key) = witness_spend()?;
            let image = BlockImage::from_local(block.clone());
            let hash = *image.block_hash().as_bytes();
            let external = block_with_spend();
            let source = CommittedBlockSpentCoins::new(&external);
            let mut facts = committed_tweak_block(2, hash, &image, &source)?;
            let result = committed_block_tweaks(&facts, &image, SEGWIT, true);
            assert!(
                matches!(&result, Ok(tweaks) if matches!(tweaks.transactions.as_slice(), [tx]
                    if tx.txid == block.txs[2].txid() && tx.input_public_key_sum == key)),
                "{result:?}"
            );
            facts.txs[0].inputs.clear();
            assert_eq!(
                committed_block_tweaks(&facts, &image, SEGWIT, true).ok(),
                result.ok()
            );
            assert!(
                committed_block_tweaks(&facts, &image, SEGWIT, false)
                    .is_ok_and(|tweaks| tweaks.transactions.is_empty())
            );
            block.txs[2].inputs[0].witness.push(&[0x50]);
            let swapped = BlockImage::from_local(block);
            assert_eq!(swapped.block_hash(), image.block_hash());
            assert!(matches!(
                committed_block_tweaks(&facts, &swapped, SEGWIT, true),
                Err(BlockSpendsError::Corrupt(_))
            ));
            Ok(())
        }

        // BLK-06, FLG-01
        #[test]
        fn pre_taproot_projection_enforces_segwit_even_when_witnesses_are_stripped()
        -> Result<(), TestError> {
            let (mut block, _) = witness_spend()?;
            let image = BlockImage::from_local(block.clone());
            let external = block_with_spend();
            let source = CommittedBlockSpentCoins::new(&external);
            let facts = committed_tweak_block(2, *image.block_hash().as_bytes(), &image, &source)?;
            for input in block.txs.iter_mut().flat_map(|tx| &mut tx.inputs) {
                input.witness = Witness::new();
            }
            let stripped = BlockImage::from_local(block);
            assert_eq!(stripped.block_hash(), image.block_hash());
            assert!(!stripped.has_witness());
            let pre_segwit = BlockRuleContext {
                segwit_active: false,
            };
            assert!(
                committed_block_tweaks(&facts, &stripped, pre_segwit, false)
                    .is_ok_and(|tweaks| tweaks.transactions.is_empty())
            );
            assert!(matches!(
                committed_block_tweaks(&facts, &stripped, SEGWIT, false),
                Err(BlockSpendsError::Corrupt(_))
            ));
            assert!(matches!(
                committed_block_tweaks(&facts, &image, pre_segwit, false),
                Err(BlockSpendsError::Corrupt(_))
            ));
            Ok(())
        }

        #[test]
        fn incomplete_or_reordered_tweak_inputs_never_publish_empty_success()
        -> Result<(), TestError> {
            let (block, _) = witness_spend()?;
            let image = BlockImage::from_local(block);
            let hash = *image.block_hash().as_bytes();
            assert!(matches!(
                committed_tweak_block(2, hash, &image, &NoSpentScripts),
                Err(IndexError::MissingSpentCoin { txid, vout: 0, height: 2 }) if txid == [7; 32]
            ));
            let external = block_with_spend();
            let source = CommittedBlockSpentCoins::new(&external);
            let mut facts = committed_tweak_block(2, hash, &image, &source)?;
            facts.txs[2].inputs.reverse();
            assert!(matches!(
                committed_block_tweaks(&facts, &image, SEGWIT, true),
                Err(BlockSpendsError::Corrupt(_))
            ));
            facts.txs[2].inputs.reverse();
            facts.txs[1].inputs.clear();
            for active in [false, true] {
                assert!(matches!(
                    committed_block_tweaks(&facts, &image, SEGWIT, active),
                    Err(BlockSpendsError::Corrupt(_))
                ));
            }
            Ok(())
        }
    }

    // PRJ-03
    #[test]
    fn disabled_projections_allocate_no_live_row_buffers() -> Result<(), crate::portable::TestError>
    {
        let block = block_with_spend();
        let tail =
            crate::segment::tail::PreparedTail::for_capabilities(&block, IndexCapabilities::NONE);
        let rows = pending_rows_for_facts(&block, IndexCapabilities::NONE, &tail)?;
        assert_eq!(
            rows.header_rows.len(),
            1,
            "the header family is always on and keeps its row"
        );
        assert_eq!(
            rows.live_ops.capacity(),
            0,
            "a disabled ScriptLive projection must not allocate its row buffer"
        );
        assert!(rows.live_ops.is_empty());
        Ok(())
    }

    #[test]
    fn enabled_script_live_turns_the_spend_into_a_live_op() -> Result<(), crate::portable::TestError>
    {
        let block = block_with_spend();
        let tail = crate::segment::tail::PreparedTail::for_capabilities(
            &block,
            IndexCapabilities::SCRIPT_LIVE,
        );
        let rows = pending_rows_for_facts(&block, IndexCapabilities::SCRIPT_LIVE, &tail)?;
        assert!(
            !rows.live_ops.is_empty(),
            "the spend must produce a live delete when ScriptLive is enabled"
        );
        Ok(())
    }
}
