use bitcoin_hashes::hash160;
use bitcoin_rs_consensus::primitives::{
    BlockHash, BlockImage, Hash256, OutPoint, Script, Tx, TxView, Txid,
};
use bitcoin_rs_consensus::{BlockRuleContext, check_image_body_binding};
use bitcoin_rs_storage::CommittedBlock;
use bitcoin_rs_storage::utxo::contract::{BlockSpends, BlockSpendsError};
use secp256k1::{PublicKey, Scalar};
use sha2::{Digest as _, Sha256};

pub const MAX_BODY_BYTES: usize = 4_000_000;
pub const MAX_PREVOUT_BYTES: usize = 64 * 1024 * 1024;

const NUMS_H: [u8; 32] = [
    0x50, 0x92, 0x9b, 0x74, 0xc1, 0xa0, 0x49, 0x54, 0xb7, 0x8b, 0x4b, 0x60, 0x35, 0xe9, 0x7a, 0x5e,
    0x07, 0x8a, 0x5a, 0x0f, 0x28, 0xec, 0x96, 0xd5, 0x47, 0xbf, 0xee, 0x9a, 0xce, 0x80, 0x3a, 0xc0,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransactionTweak {
    pub txid: Txid,
    pub input_public_key_sum: [u8; 33],
    pub input_hash: [u8; 32],
    pub tweak: [u8; 33],
    pub outputs: Vec<TaprootCandidate>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaprootCandidate {
    pub vout: u32,
    pub output_key: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockTweaks {
    pub hash: BlockHash,
    pub transactions: Vec<TransactionTweak>,
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum TweakError {
    #[error("prevout scripts must be in complete input order")]
    PrevoutCount,
    #[error("silent payment input {input} prevout unavailable")]
    Unavailable { input: usize },
    #[error("invalid validated input material at input {input}")]
    InvalidInput { input: usize },
    #[error("BIP352 input hash is not a nonzero secp256k1 scalar")]
    InvalidInputHash,
    #[error("silent payment projection exceeds its work budget")]
    ResourceLimit,
}

pub fn transaction_tweak(
    tx: &Tx,
    prevouts: &[Option<&Script>],
    taproot_active: bool,
) -> Result<Option<TransactionTweak>, TweakError> {
    if tx.total_size() > MAX_BODY_BYTES {
        return Err(TweakError::ResourceLimit);
    }
    if tx.is_coinbase() {
        return Ok(None);
    }
    if prevouts.len() != tx.inputs.len() {
        return Err(TweakError::PrevoutCount);
    }
    let mut bytes = 0_usize;
    for (input, script) in prevouts.iter().enumerate() {
        let script = script.ok_or(TweakError::Unavailable { input })?;
        bytes = bytes.saturating_add(script.len());
        if bytes > MAX_PREVOUT_BYTES {
            return Err(TweakError::ResourceLimit);
        }
    }
    if !taproot_active {
        return Ok(None);
    }
    derive_tweak(
        tx.into(),
        prevouts.iter().flatten().map(|script| script.as_bytes()),
    )
}

fn derive_tweak<'a>(
    tx: TxView<'_>,
    scripts: impl Iterator<Item = &'a [u8]>,
) -> Result<Option<TransactionTweak>, TweakError> {
    let outputs = (0..tx.output_count())
        .filter_map(|vout| {
            taproot_key(tx.output_script(vout)).map(|output_key| {
                u32::try_from(vout)
                    .map(|vout| TaprootCandidate { vout, output_key })
                    .map_err(|_| TweakError::ResourceLimit)
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if outputs.is_empty() {
        return Ok(None);
    }
    let mut keys = Vec::new();
    for (index, script) in scripts.enumerate() {
        if future_witness(script) {
            return Ok(None);
        }
        if let Some(key) = input_key(tx, script, index)? {
            keys.push(key);
        }
    }
    let refs: Vec<_> = keys.iter().collect();
    let Ok(sum) = PublicKey::combine_keys(&refs) else {
        return Ok(None);
    };
    let Some((lowest_txid, lowest_vout)) = (0..tx.input_count())
        .map(|index| {
            let outpoint = tx.input_outpoint(index);
            (*outpoint.txid.as_bytes(), outpoint.vout.to_le_bytes())
        })
        .min()
    else {
        return Ok(None);
    };
    let tag = Sha256::digest(b"BIP0352/Inputs");
    let mut hash = Sha256::new();
    hash.update(tag);
    hash.update(tag);
    hash.update(lowest_txid);
    hash.update(lowest_vout);
    hash.update(sum.serialize());
    let input_hash: [u8; 32] = hash.finalize().into();
    let scalar = Scalar::from_be_bytes(input_hash).map_err(|_| TweakError::InvalidInputHash)?;
    if scalar == Scalar::ZERO {
        return Err(TweakError::InvalidInputHash);
    }
    let tweak = sum
        .mul_tweak(&scalar)
        .map_err(|_| TweakError::InvalidInputHash)?
        .serialize();
    Ok(Some(TransactionTweak {
        txid: match tx {
            TxView::Owned(tx) => tx.txid(),
            TxView::View(tx) => tx.txid(),
        },
        input_public_key_sum: sum.serialize(),
        input_hash,
        tweak,
        outputs,
    }))
}

pub fn block_tweaks(
    view: &BlockSpends,
    taproot_active: bool,
) -> Result<BlockTweaks, BlockSpendsError> {
    let spent = view
        .spent
        .as_ref()
        .map_err(|reason| BlockSpendsError::History(*reason))?;
    if view.block.total_size() > MAX_BODY_BYTES {
        return Err(BlockSpendsError::ResourceLimit);
    }
    if spent.len() != view.block.txs.len() {
        return Err(BlockSpendsError::Corrupt(
            "silent payment spent transaction count differs",
        ));
    }
    let mut bytes = 0;
    let mut transactions = Vec::new();
    for (tx, coins) in view.block.txs.iter().zip(spent) {
        let inputs = coins
            .iter()
            .map(|coin| (coin.outpoint, coin.txout.script_pubkey.as_bytes()));
        transactions.extend(spend_tweak(tx.into(), inputs, taproot_active, &mut bytes)?);
    }
    Ok(BlockTweaks {
        hash: view.block.block_hash(),
        transactions,
    })
}

/// The committed state transition supplies complete spent scripts. The matching
/// image supplies scriptSigs and witnesses. Transaction IDs do not bind witness data.
pub fn committed_block_tweaks(
    block: &CommittedBlock,
    image: &BlockImage,
    taproot_active: bool,
) -> Result<BlockTweaks, BlockSpendsError> {
    if image.bytes().len() > MAX_BODY_BYTES {
        return Err(BlockSpendsError::ResourceLimit);
    }
    let hash = image.block_hash();
    if block.hash != *hash.as_bytes()
        || block.header != image.header_bytes()
        || block.parent_hash != *image.header().prev_blockhash.as_bytes()
        || block.txs.len() != image.tx_count()
    {
        return Err(BlockSpendsError::Corrupt(
            "silent payment block identity differs",
        ));
    }
    check_image_body_binding(
        image,
        BlockRuleContext {
            segwit_active: taproot_active || image.has_witness(),
        },
    )
    .map_err(|_| BlockSpendsError::Corrupt("silent payment body commitment differs"))?;

    let mut bytes = 0;
    let mut transactions = Vec::new();
    for (index, facts) in block.txs.iter().enumerate() {
        let tx = image.tx(index);
        if facts.txid != *tx.txid().as_bytes() {
            return Err(BlockSpendsError::Corrupt(
                "silent payment transaction identity differs",
            ));
        }
        let inputs: &[_] = match facts.inputs.as_slice() {
            [marker]
                if tx.is_coinbase()
                    && marker.txid == [0; 32]
                    && marker.vout == u32::MAX
                    && marker.coinbase
                    && marker.value == 0
                    && marker.script.is_empty() =>
            {
                &[]
            }
            inputs => inputs,
        };
        let spent = inputs.iter().map(|input| {
            (
                OutPoint::new(Txid(Hash256::from_le_bytes(&input.txid)), input.vout),
                input.script.as_ref(),
            )
        });
        transactions.extend(spend_tweak(tx.into(), spent, taproot_active, &mut bytes)?);
    }
    Ok(BlockTweaks { hash, transactions })
}

fn spend_tweak<'a>(
    tx: TxView<'_>,
    spent: impl ExactSizeIterator<Item = (OutPoint, &'a [u8])> + Clone,
    taproot_active: bool,
    bytes: &mut usize,
) -> Result<Option<TransactionTweak>, BlockSpendsError> {
    let coinbase = tx.is_coinbase();
    let expected = if coinbase { 0 } else { tx.input_count() };
    if spent.len() != expected {
        return Err(BlockSpendsError::Corrupt(
            "silent payment prevout count differs",
        ));
    }
    for (index, (outpoint, script)) in spent.clone().enumerate() {
        if tx.input_outpoint(index) != outpoint {
            return Err(BlockSpendsError::Corrupt(
                "silent payment prevout order differs",
            ));
        }
        *bytes = bytes.saturating_add(script.len());
        if *bytes > MAX_PREVOUT_BYTES {
            return Err(BlockSpendsError::ResourceLimit);
        }
    }
    if coinbase || !taproot_active {
        return Ok(None);
    }
    derive_tweak(tx, spent.map(|(_, script)| script)).map_err(|error| match error {
        TweakError::ResourceLimit => BlockSpendsError::ResourceLimit,
        _ => BlockSpendsError::Corrupt("invalid silent payment input material"),
    })
}

fn taproot_key(script: &[u8]) -> Option<[u8; 32]> {
    (script.len() == 34 && script[..2] == [0x51, 0x20]).then(|| {
        let mut key = [0; 32];
        key.copy_from_slice(&script[2..]);
        key
    })
}

fn future_witness(script: &[u8]) -> bool {
    (4..=42).contains(&script.len())
        && (0x52..=0x60).contains(&script[0])
        && usize::from(script[1]) == script.len() - 2
}

fn is_p2sh(script: &[u8]) -> bool {
    script.len() == 23 && script[..2] == [0xa9, 0x14] && script[22] == 0x87
}

fn is_p2wpkh(script: &[u8]) -> bool {
    script.len() == 22 && script[..2] == [0x00, 0x14]
}

fn redeem_script(bytes: &[u8]) -> Option<&[u8]> {
    let (&len, program) = bytes.split_first()?;
    (usize::from(len) == program.len() && len <= 75).then_some(program)
}

fn compressed_key(bytes: &[u8]) -> Option<PublicKey> {
    (bytes.len() == 33)
        .then(|| PublicKey::from_slice(bytes).ok())
        .flatten()
}

fn taproot_key_eligible(tx: TxView<'_>, index: usize) -> Result<bool, TweakError> {
    let mut len = tx.witness_item_count(index);
    if len > 1 && tx.witness_item(index, len - 1).first() == Some(&0x50) {
        len -= 1;
    }
    if len == 0 {
        return Err(TweakError::InvalidInput { input: index });
    }
    if len == 1 {
        return Ok(true);
    }
    let control = tx.witness_item(index, len - 1);
    if control.len() < 33
        || control.len() > 33 + 32 * 128
        || !(control.len() - 33).is_multiple_of(32)
    {
        return Err(TweakError::InvalidInput { input: index });
    }
    Ok(control[1..33] != NUMS_H)
}

fn input_key(tx: TxView<'_>, script: &[u8], index: usize) -> Result<Option<PublicKey>, TweakError> {
    if let Some(xonly) = taproot_key(script) {
        if !taproot_key_eligible(tx, index)? {
            return Ok(None);
        }
        let mut encoded = [0x02; 33];
        encoded[1..].copy_from_slice(&xonly);
        return PublicKey::from_slice(&encoded)
            .map(Some)
            .map_err(|_| TweakError::InvalidInput { input: index });
    }
    if is_p2wpkh(script)
        || (is_p2sh(script) && redeem_script(tx.input_script_sig(index)).is_some_and(is_p2wpkh))
    {
        return Ok(tx
            .witness_item_count(index)
            .checked_sub(1)
            .and_then(|last| compressed_key(tx.witness_item(index, last))));
    }
    if script.len() == 25 && script[..3] == [0x76, 0xa9, 0x14] && script[23..] == [0x88, 0xac] {
        return Ok(tx
            .input_script_sig(index)
            .windows(33)
            .rev()
            .find_map(|bytes| {
                (hash160::Hash::hash(bytes).as_byte_array()[..] == script[3..23])
                    .then(|| compressed_key(bytes))
                    .flatten()
            }));
    }
    Ok(None)
}
