use crate::primitives::{
    Block, BlockImage, Hash256, Network, TransactionView, Tx, Txid, Wtxid, encode::double_sha256,
    layout::TxIdentity,
};

use crate::ConsensusError;
use crate::bip9::SoftforkState;
use crate::block_view::{BlockFacts, HEADER_LEN};
use crate::sha256d64::{self, Kernel, detect_kernel};

const WITNESS_COMMITMENT_PREFIX: [u8; 6] = [0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];

const MINIMUM_WITNESS_COMMITMENT: usize = 38;

const AVX2_MERKLE_MIN_LEAVES: usize = sha256d64::AVX2_LANES * 2;

pub const MAX_BLOCK_WEIGHT: u64 = 4_000_000;

pub const MAX_BLOCK_SERIALIZED_SIZE: u64 = 4_000_000;

const MERKLE_NODE_SERIALIZED_SIZE: usize = 64;

pub const WITNESS_SCALE_FACTOR: u64 = 4;

#[must_use]
pub fn is_sixty_four_byte_mutation(txs: &[Tx]) -> bool {
    txs.first().is_some_and(|first| !first.is_coinbase())
        && txs
            .iter()
            .any(|tx| tx.base_size() == MERKLE_NODE_SERIALIZED_SIZE)
}

pub const BIP360_P2MR_PROFILE_NAME: &str = "bip360-p2mr-v0.13.0-pqsig";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleProfile {
    bip360_p2mr: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExperimentProfileError {
    #[error("the {BIP360_P2MR_PROFILE_NAME} rule profile runs only on regtest, not on {network}")]
    Network { network: &'static str },
    #[error(
        "the {BIP360_P2MR_PROFILE_NAME} rule profile needs the post-quantum signature verifiers: this build has none (enable the `p2mr-pqsig` feature)"
    )]
    VerifiersNotBuilt,
}

impl RuleProfile {
    pub const BITCOIN: Self = Self { bip360_p2mr: false };

    pub const fn bip360_p2mr(network: Network) -> Result<Self, ExperimentProfileError> {
        match network {
            Network::Regtest if crate::script::Verifiers::built().is_some() => {
                Ok(Self { bip360_p2mr: true })
            }
            Network::Regtest => Err(ExperimentProfileError::VerifiersNotBuilt),
            Network::Mainnet | Network::Testnet3 | Network::Testnet4 | Network::Signet => {
                Err(ExperimentProfileError::Network {
                    network: network.identity_name(),
                })
            }
        }
    }

    #[must_use]
    pub const fn enforces_bip360_p2mr(self) -> bool {
        self.bip360_p2mr
    }

    #[must_use]
    pub const fn name(self) -> &'static str {
        if self.bip360_p2mr {
            BIP360_P2MR_PROFILE_NAME
        } else {
            "bitcoin"
        }
    }
}

impl core::fmt::Display for RuleProfile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

const BIP16_EXCEPTION_MAINNET: Hash256 = Hash256::from_le_bytes(&[
    0x22, 0x9c, 0x4f, 0xac, 0x88, 0xba, 0xb1, 0x94, 0xeb, 0x08, 0xf1, 0xa5, 0x28, 0xcc, 0x30, 0x8d,
    0xed, 0x23, 0x97, 0xf4, 0xf4, 0xeb, 0x6e, 0x75, 0xdc, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

const BIP16_EXCEPTION_TESTNET3: Hash256 = Hash256::from_le_bytes(&[
    0x05, 0xb1, 0x32, 0xa4, 0xf7, 0x4a, 0x87, 0x99, 0xa5, 0x7a, 0x42, 0x02, 0xd0, 0xee, 0xb0, 0x96,
    0x12, 0xcc, 0x08, 0xd2, 0x95, 0x40, 0x1f, 0x00, 0x7c, 0x45, 0x30, 0xdd, 0x00, 0x00, 0x00, 0x00,
]);

const TAPROOT_EXCEPTION_MAINNET: Hash256 = Hash256::from_le_bytes(&[
    0xad, 0x95, 0xe3, 0xa1, 0x5e, 0xe5, 0xff, 0xd5, 0x85, 0xc5, 0xe8, 0x1d, 0x44, 0xb5, 0x6a, 0x98,
    0x1e, 0x84, 0x2d, 0x5b, 0xc3, 0x14, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
]);

fn script_flag_exception(
    network: Network,
    block_hash: Hash256,
) -> Option<crate::script::VerifyFlags> {
    use crate::script::VerifyFlags;

    match network {
        Network::Mainnet if block_hash == BIP16_EXCEPTION_MAINNET => Some(VerifyFlags::NONE),
        Network::Mainnet if block_hash == TAPROOT_EXCEPTION_MAINNET => {
            Some(VerifyFlags::P2SH.union(VerifyFlags::WITNESS))
        }
        Network::Testnet3 if block_hash == BIP16_EXCEPTION_TESTNET3 => Some(VerifyFlags::NONE),
        Network::Mainnet
        | Network::Testnet3
        | Network::Testnet4
        | Network::Signet
        | Network::Regtest => None,
    }
}

#[must_use]
pub fn verify_flags(
    network: Network,
    rule_profile: RuleProfile,
    height: u32,
    block_hash: Hash256,
    softfork_state: SoftforkState,
) -> crate::script::VerifyFlags {
    use crate::script::VerifyFlags;

    let mut flags = script_flag_exception(network, block_hash).unwrap_or(
        VerifyFlags::P2SH
            .union(VerifyFlags::WITNESS)
            .union(VerifyFlags::TAPROOT),
    );
    if network.is_bip66_active(height) {
        flags = flags.union(VerifyFlags::DERSIG);
    }
    if network.is_bip65_active(height) {
        flags = flags.union(VerifyFlags::CHECKLOCKTIMEVERIFY);
    }
    if softfork_state.csv_active {
        flags = flags.union(VerifyFlags::CHECKSEQUENCEVERIFY);
    }
    if softfork_state.segwit_active {
        flags = flags.union(VerifyFlags::NULLDUMMY);
    }
    if rule_profile.enforces_bip360_p2mr() && network == Network::Regtest {
        flags = flags
            .union(VerifyFlags::P2MR)
            .union(VerifyFlags::P2MR_PQSIG);
    }
    flags
}

#[derive(Clone, Copy, Debug)]
pub struct BlockRuleContext {
    pub segwit_active: bool,
}

pub fn verify_block_rules(block: &Block) -> Result<(), ConsensusError> {
    let txids: Vec<Txid> = block.txs.iter().map(Tx::txid).collect();
    let mut facts = BlockFacts::from_txids(&block.txs, txids);
    if facts.has_witness() {
        facts.or_insert_wtxids_from(&block.txs);
    }
    let context = BlockRuleContext {
        segwit_active: true,
    };
    verify_block_rules_precomputed(block, context, &facts)
}

pub fn verify_block_rules_precomputed(
    block: &Block,
    context: BlockRuleContext,
    facts: &BlockFacts,
) -> Result<(), ConsensusError> {
    verify_block_merkle_and_size(block, facts)?;
    verify_coinbase_placement(&block.txs)?;
    verify_block_transactions_and_legacy_sigops(&block.txs)?;
    verify_block_witness_rules(block, context, facts)?;
    verify_block_weight(facts)
}

/// The image entry of the same rules: the header and the merkle root are read
/// from the image bytes, and the per-transaction structure checks read
/// `TransactionView`s, so no owned transaction graph is built.
pub fn verify_block_image_rules(
    image: &BlockImage,
    context: BlockRuleContext,
    facts: &BlockFacts,
) -> Result<(), ConsensusError> {
    verify_image_merkle_and_size(image, facts)?;
    verify_image_coinbase_placement(image)?;
    verify_image_transactions_and_legacy_sigops(image)?;
    verify_image_witness_rules(image, context, facts)?;
    verify_block_weight(facts)
}

fn verify_image_merkle_and_size(
    image: &BlockImage,
    facts: &BlockFacts,
) -> Result<(), ConsensusError> {
    let (root, mutated): (Hash256, bool) = match facts.merkle_root() {
        Some(root) => (root.into(), facts.merkle_mutated()),
        None if image.tx_count() == 0 => (Hash256::from_le_bytes(&[0; 32]), false),
        None => return Err(ConsensusError::MerkleRoot),
    };
    if image.header().merkle_root != root {
        return Err(ConsensusError::MerkleRoot);
    }
    if mutated {
        return Err(ConsensusError::MerkleMutation);
    }
    let stripped = HEADER_LEN
        .saturating_add(u64::from(image.layout().tx_count().len()))
        .saturating_add(
            image
                .identities()
                .iter()
                .map(|identity| u64::from(identity.base_size()))
                .sum(),
        );
    let max = MAX_BLOCK_WEIGHT / WITNESS_SCALE_FACTOR;
    if image.tx_count() == 0 || stripped > max {
        return Err(ConsensusError::BlockBaseSize {
            size: stripped,
            max,
        });
    }
    Ok(())
}

fn verify_image_coinbase_placement(image: &BlockImage) -> Result<(), ConsensusError> {
    let tx_count = image.tx_count();
    if tx_count == 0 {
        return Ok(());
    }
    if !image.tx(0).is_coinbase() {
        return Err(if is_image_sixty_four_byte_mutation(image) {
            ConsensusError::SixtyFourByteMutation
        } else {
            ConsensusError::MissingCoinbase
        });
    }
    for tx_index in 1..tx_count {
        if image.tx(tx_index).is_coinbase() {
            return Err(ConsensusError::ExtraCoinbase { tx_index });
        }
    }
    Ok(())
}

#[must_use]
pub fn is_image_sixty_four_byte_mutation(image: &BlockImage) -> bool {
    image.tx_count() > 0
        && !image.tx(0).is_coinbase()
        && (0..image.tx_count())
            .any(|index| image.tx(index).base_size() == MERKLE_NODE_SERIALIZED_SIZE)
}

fn verify_image_transactions_and_legacy_sigops(image: &BlockImage) -> Result<(), ConsensusError> {
    let mut sigop_cost = 0_u32;
    for index in 0..image.tx_count() {
        let tx = image.tx(index);
        crate::verify_tx::verify_transaction_structure_view(tx.into())?;
        sigop_cost = sigop_cost.saturating_add(
            crate::script::sigops::count_tx_legacy_view(tx.into()).saturating_mul(4),
        );
    }
    if sigop_cost > crate::MAX_BLOCK_SIGOPS_COST {
        return Err(ConsensusError::SigopsLimit {
            cost: sigop_cost,
            max: crate::MAX_BLOCK_SIGOPS_COST,
        });
    }
    Ok(())
}

#[must_use]
pub fn block_image_legacy_sigop_cost(image: &BlockImage) -> u32 {
    let mut sigop_cost = 0_u32;
    for index in 0..image.tx_count() {
        sigop_cost = sigop_cost.saturating_add(
            crate::script::sigops::count_tx_legacy_view(image.tx(index).into()).saturating_mul(4),
        );
    }
    sigop_cost
}

/// The proven image entry of the same rules, for a block whose
/// per-transaction work has already been done by the prove step.
///
/// The caller must guarantee that the prove step established the block's
/// transaction structure and per-transaction checks for every transaction
/// in `image`. This entry point skips those checks and reuses the carried
/// `legacy_sigop_cost` only for the block sigop budget; that cost alone
/// does not re-establish the transaction structure or per-transaction
/// checks, so it must not be used for an image that has not been through
/// the prove step.
pub fn verify_block_image_rules_proven(
    image: &BlockImage,
    context: BlockRuleContext,
    facts: &BlockFacts,
    legacy_sigop_cost: u32,
) -> Result<(), ConsensusError> {
    verify_image_merkle_and_size(image, facts)?;
    verify_image_coinbase_placement(image)?;
    if legacy_sigop_cost > crate::MAX_BLOCK_SIGOPS_COST {
        return Err(ConsensusError::SigopsLimit {
            cost: legacy_sigop_cost,
            max: crate::MAX_BLOCK_SIGOPS_COST,
        });
    }
    verify_image_witness_rules(image, context, facts)?;
    verify_block_weight(facts)
}

fn verify_image_witness_rules(
    image: &BlockImage,
    context: BlockRuleContext,
    facts: &BlockFacts,
) -> Result<(), ConsensusError> {
    if let Some(wtxids) = facts.wtxids() {
        return check_image_witness_malleation(
            image,
            context,
            wtxids,
            facts.witness_merkle_root().as_ref(),
        );
    }
    if context.segwit_active && image_witness_commitment(image).is_some() {
        return Err(ConsensusError::WitnessNonceSize);
    }
    if facts.has_witness() {
        return Err(ConsensusError::UnexpectedWitness);
    }
    Ok(())
}

fn image_witness_commitment(image: &BlockImage) -> Option<&[u8]> {
    if image.tx_count() == 0 {
        return None;
    }
    let coinbase = image.tx(0);
    let index = image_witness_commitment_index(&coinbase)?;
    coinbase
        .output_script(index)
        .get(6..MINIMUM_WITNESS_COMMITMENT)
}

pub(crate) fn image_witness_commitment_index(coinbase: &TransactionView<'_>) -> Option<usize> {
    (0..coinbase.output_count()).rev().find(|index| {
        let script = coinbase.output_script(*index);
        script.len() >= MINIMUM_WITNESS_COMMITMENT && script[..6] == WITNESS_COMMITMENT_PREFIX
    })
}

fn check_image_witness_malleation(
    image: &BlockImage,
    context: BlockRuleContext,
    wtxids: &[Wtxid],
    witness_root: Option<&Txid>,
) -> Result<(), ConsensusError> {
    if context.segwit_active {
        if let Some(commitment) = image_witness_commitment(image) {
            let coinbase = image.tx(0);
            if coinbase.input_count() == 0 {
                return Err(ConsensusError::WitnessNonceSize);
            }
            if coinbase.witness_item_count(0) != 1 || coinbase.witness_item(0, 0).len() != 32 {
                return Err(ConsensusError::WitnessNonceSize);
            }
            if !image_witness_commitment_hash_matches(
                image,
                wtxids,
                witness_root,
                commitment,
                coinbase.witness_item(0, 0),
            ) {
                return Err(ConsensusError::WitnessCommitment);
            }
            return Ok(());
        }
    }
    if image.has_witness() {
        return Err(ConsensusError::UnexpectedWitness);
    }
    Ok(())
}

fn image_witness_commitment_hash_matches(
    image: &BlockImage,
    wtxids: &[Wtxid],
    witness_root: Option<&Txid>,
    commitment: &[u8],
    reserved: &[u8],
) -> bool {
    if wtxids.len() != image.tx_count() {
        return false;
    }
    let root = match witness_root {
        Some(root) => *root.as_bytes(),
        None => {
            let Some(root) = compute_witness_merkle_root(wtxids) else {
                return false;
            };
            root
        }
    };
    commitment_matches_root(commitment, &root, reserved)
}

fn verify_block_merkle_and_size(block: &Block, facts: &BlockFacts) -> Result<(), ConsensusError> {
    if facts.tx_count() != block.txs.len() {
        return Err(ConsensusError::MerkleRoot);
    }
    verify_merkle_root_and_mutation(block, facts)?;
    let size = u64::try_from(block.stripped_size()).unwrap_or(u64::MAX);
    let max = MAX_BLOCK_WEIGHT / WITNESS_SCALE_FACTOR;
    if block.txs.is_empty() || size > max {
        return Err(ConsensusError::BlockBaseSize { size, max });
    }
    Ok(())
}

fn verify_merkle_root_and_mutation(
    block: &Block,
    facts: &BlockFacts,
) -> Result<(), ConsensusError> {
    let (root, mutated): (Hash256, bool) = match facts.merkle_root() {
        Some(root) => (root.into(), facts.merkle_mutated()),
        None if block.txs.is_empty() => (Hash256::from_le_bytes(&[0; 32]), false),
        None => return Err(ConsensusError::MerkleRoot),
    };
    if block.header.merkle_root != root {
        return Err(ConsensusError::MerkleRoot);
    }
    if mutated {
        return Err(ConsensusError::MerkleMutation);
    }
    Ok(())
}

fn verify_coinbase_placement(txs: &[Tx]) -> Result<(), ConsensusError> {
    let Some((first, _)) = txs.split_first() else {
        return Ok(());
    };
    if !first.is_coinbase() {
        return Err(if is_sixty_four_byte_mutation(txs) {
            ConsensusError::SixtyFourByteMutation
        } else {
            ConsensusError::MissingCoinbase
        });
    }
    for (tx_index, tx) in txs.iter().enumerate().skip(1) {
        if tx.is_coinbase() {
            return Err(ConsensusError::ExtraCoinbase { tx_index });
        }
    }
    Ok(())
}

fn verify_block_witness_rules(
    block: &Block,
    context: BlockRuleContext,
    facts: &BlockFacts,
) -> Result<(), ConsensusError> {
    if let Some(wtxids) = facts.wtxids() {
        return check_witness_malleation(block, context, wtxids);
    }
    if context.segwit_active && witness_commitment(block).is_some() {
        return Err(ConsensusError::WitnessNonceSize);
    }
    if facts.has_witness() {
        return Err(ConsensusError::UnexpectedWitness);
    }
    Ok(())
}

fn verify_block_weight(facts: &BlockFacts) -> Result<(), ConsensusError> {
    let weight = facts.weight();
    if weight > MAX_BLOCK_WEIGHT {
        return Err(ConsensusError::BlockWeight {
            weight,
            max: MAX_BLOCK_WEIGHT,
        });
    }
    Ok(())
}

pub fn verify_block_non_contextual(block: &Block) -> Result<(), ConsensusError> {
    let facts = BlockFacts::from_txids(&block.txs, block.txids());
    verify_block_merkle_and_size(block, &facts)?;
    verify_coinbase_placement(&block.txs)?;
    verify_block_transactions_and_legacy_sigops(&block.txs)
}

fn verify_block_transactions_and_legacy_sigops(txs: &[Tx]) -> Result<(), ConsensusError> {
    let mut sigop_cost = 0_u32;
    for tx in txs {
        crate::verify_tx::verify_transaction_structure(tx)?;
        sigop_cost =
            sigop_cost.saturating_add(crate::script::sigops::count_tx_legacy(tx).saturating_mul(4));
    }
    if sigop_cost > crate::MAX_BLOCK_SIGOPS_COST {
        return Err(ConsensusError::SigopsLimit {
            cost: sigop_cost,
            max: crate::MAX_BLOCK_SIGOPS_COST,
        });
    }
    Ok(())
}

pub fn verify_merkle_root_with_txids(block: &Block, txids: &[Txid]) -> Result<(), ConsensusError> {
    let Some((root, mutated)) = merkle_root_and_mutation_borrowed(txids) else {
        return Err(ConsensusError::MerkleRoot);
    };
    if block.header.merkle_root != root.into() {
        return Err(ConsensusError::MerkleRoot);
    }
    if mutated {
        return Err(ConsensusError::MerkleMutation);
    }
    Ok(())
}

#[doc(hidden)]
pub fn block_merkle_root_matches_txids(block: &Block, txids: &[Txid]) -> bool {
    match merkle_root_and_mutation_borrowed(txids) {
        Some((root, _)) => block.header.merkle_root == root.into(),
        None => false,
    }
}

fn hash_merkle_pair(left: Txid, right: Txid) -> Txid {
    Txid(hash_merkle_bytes(left.as_bytes(), right.as_bytes()))
}

fn hash_merkle_bytes(left: &[u8; 32], right: &[u8; 32]) -> Hash256 {
    let mut pair = [0u8; 64];
    pair[..32].copy_from_slice(left);
    pair[32..].copy_from_slice(right);
    double_sha256(&pair)
}

const fn kernel_uses_batch(kernel: Option<Kernel>, leaf_count: usize) -> bool {
    match kernel {
        Some(Kernel::ShaNi(_)) => leaf_count >= 2,
        Some(Kernel::Avx2(_)) => leaf_count >= AVX2_MERKLE_MIN_LEAVES,
        None => false,
    }
}

pub(crate) fn merkle_root_and_mutation_borrowed(txids: &[Txid]) -> Option<(Txid, bool)> {
    merkle_root_and_mutation_borrowed_with(txids, detect_kernel())
}

fn merkle_root_and_mutation_borrowed_with(
    txids: &[Txid],
    kernel: Option<Kernel>,
) -> Option<(Txid, bool)> {
    match txids.len() {
        0 => None,
        1 => Some((txids[0], false)),
        leaf_count if !kernel_uses_batch(kernel, leaf_count) => {
            merkle_root_spine(txids.iter().copied())
        }
        leaf_count => {
            let mut mutated = txids
                .as_chunks::<2>()
                .0
                .iter()
                .any(|pair| pair[0] == pair[1]);
            let mut level = Vec::with_capacity(leaf_count.div_ceil(2));
            fold_first_level(txids, |_, txid| *txid.as_bytes(), &mut level, kernel);
            let (root, upper_mutated) = reduce_bytes_and_mutation(&mut level, kernel);
            mutated |= upper_mutated;
            Some((Txid(Hash256::from_le_bytes(&root)), mutated))
        }
    }
}

fn merkle_root_and_mutation_identities(
    identities: &[TxIdentity],
    kernel: Option<Kernel>,
) -> Option<(Txid, bool)> {
    match identities.len() {
        0 => None,
        1 => Some((identities[0].txid(), false)),
        leaf_count if !kernel_uses_batch(kernel, leaf_count) => {
            merkle_root_spine(identities.iter().map(TxIdentity::txid))
        }
        leaf_count => {
            let mut mutated = identities
                .as_chunks::<2>()
                .0
                .iter()
                .any(|pair| pair[0].txid() == pair[1].txid());
            let mut level = Vec::with_capacity(leaf_count.div_ceil(2));
            fold_first_level(
                identities,
                |_, identity| *identity.txid().as_bytes(),
                &mut level,
                kernel,
            );
            let (root, upper_mutated) = reduce_bytes_and_mutation(&mut level, kernel);
            mutated |= upper_mutated;
            Some((Txid(Hash256::from_le_bytes(&root)), mutated))
        }
    }
}

fn merkle_root_spine(txids: impl Iterator<Item = Txid>) -> Option<(Txid, bool)> {
    let mut spine: [Option<Txid>; 64] = [None; 64];
    let mut mutated = false;
    for leaf in txids {
        let mut current = leaf;
        let mut height = 0;
        while let Some(left) = spine[height] {
            spine[height] = None;
            if left == current {
                mutated = true;
            }
            current = hash_merkle_pair(left, current);
            height += 1;
        }
        spine[height] = Some(current);
    }
    let mut carry: Option<(Txid, usize)> = None;
    for (height, slot) in spine.iter().enumerate() {
        let Some(node) = *slot else { continue };
        carry = Some(match carry {
            None => (node, height),
            Some((accumulated, accumulated_height)) => {
                let mut right = accumulated;
                let mut right_height = accumulated_height;
                while right_height < height {
                    right = hash_merkle_pair(right, right);
                    right_height += 1;
                }
                if node == right {
                    mutated = true;
                }
                (hash_merkle_pair(node, right), height + 1)
            }
        });
    }
    let (root, _) = carry?;
    Some((root, mutated))
}

#[cfg(test)]
fn merkle_root_and_mutation(hashes: &mut Vec<Txid>) -> Option<(Txid, bool)> {
    merkle_root_and_mutation_with(hashes, detect_kernel())
}

#[cfg(test)]
fn merkle_root_and_mutation_with(
    hashes: &mut Vec<Txid>,
    kernel: Option<Kernel>,
) -> Option<(Txid, bool)> {
    if hashes.is_empty() {
        return None;
    }
    if hashes.len() == 1 {
        return Some((hashes[0], false));
    }
    let mut mutated = false;
    while hashes.len() > 1 {
        mutated |= hashes
            .as_chunks::<2>()
            .0
            .iter()
            .any(|pair| pair[0] == pair[1]);
        fold_level_in_place(hashes, kernel, Txid::as_bytes, |bytes| {
            Txid(Hash256::from_le_bytes(&bytes))
        });
    }
    Some((hashes[0], mutated))
}

fn reduce_bytes_and_mutation(
    level: &mut Vec<[u8; 32]>,
    kernel: Option<Kernel>,
) -> ([u8; 32], bool) {
    let mut mutated = false;
    while level.len() > 1 {
        mutated |= level
            .as_chunks::<2>()
            .0
            .iter()
            .any(|pair| pair[0] == pair[1]);
        fold_bytes_in_place(level, kernel);
    }
    (level[0], mutated)
}

fn fold_first_level<T>(
    items: &[T],
    leaf_at: impl Fn(usize, &T) -> [u8; 32],
    out: &mut Vec<[u8; 32]>,
    kernel: Option<Kernel>,
) {
    let original_len = items.len();
    let new_len = original_len.div_ceil(2);
    let pair_count = original_len / 2;
    out.clear();
    out.reserve(new_len);
    let mut idx = 0;
    match kernel {
        Some(Kernel::ShaNi(shani)) => {
            while idx + sha256d64::SHANI_LANES <= pair_count {
                let base = 2 * idx;
                let left0 = leaf_at(base, &items[base]);
                let right0 = leaf_at(base + 1, &items[base + 1]);
                let left1 = leaf_at(base + 2, &items[base + 2]);
                let right1 = leaf_at(base + 3, &items[base + 3]);
                let (digest0, digest1) = shani.transform_2way(&left0, &right0, &left1, &right1);
                out.push(digest0);
                out.push(digest1);
                idx += sha256d64::SHANI_LANES;
            }
            for pos in idx..new_len {
                let left_idx = 2 * pos;
                let right_idx = (left_idx + 1).min(original_len - 1);
                let left = leaf_at(left_idx, &items[left_idx]);
                let right = leaf_at(right_idx, &items[right_idx]);
                out.push(shani.transform_1way(&left, &right));
            }
            return;
        }
        Some(Kernel::Avx2(avx2)) if original_len >= AVX2_MERKLE_MIN_LEAVES => {
            let mut output = [[0_u8; 32]; sha256d64::AVX2_LANES];
            while idx + sha256d64::AVX2_LANES <= pair_count {
                let pairs: [([u8; 32], [u8; 32]); sha256d64::AVX2_LANES] =
                    core::array::from_fn(|lane| {
                        let base = 2 * (idx + lane);
                        (
                            leaf_at(base, &items[base]),
                            leaf_at(base + 1, &items[base + 1]),
                        )
                    });
                let refs = core::array::from_fn(|lane| (&pairs[lane].0, &pairs[lane].1));
                avx2.transform_8way_pairs(refs, &mut output);
                out.extend_from_slice(&output);
                idx += sha256d64::AVX2_LANES;
            }
        }
        _ => {}
    }
    for pos in idx..new_len {
        let left_idx = 2 * pos;
        let right_idx = (left_idx + 1).min(original_len - 1);
        let left = leaf_at(left_idx, &items[left_idx]);
        let right = leaf_at(right_idx, &items[right_idx]);
        out.push(hash_merkle_bytes(&left, &right).to_le_bytes());
    }
}

fn fold_bytes_in_place(level: &mut Vec<[u8; 32]>, kernel: Option<Kernel>) {
    fold_level_in_place(level, kernel, |node| node, |bytes| bytes);
}

fn fold_level_in_place<T: Copy>(
    level: &mut Vec<T>,
    kernel: Option<Kernel>,
    as_bytes: impl Fn(&T) -> &[u8; 32],
    from_bytes: impl Fn([u8; 32]) -> T,
) {
    let original_len = level.len();
    let new_len = original_len.div_ceil(2);
    let pair_count = original_len / 2;
    let mut idx = 0;
    match kernel {
        Some(Kernel::ShaNi(shani)) => {
            while idx + sha256d64::SHANI_LANES <= pair_count {
                let base = 2 * idx;
                let (digest0, digest1) = shani.transform_2way(
                    as_bytes(&level[base]),
                    as_bytes(&level[base + 1]),
                    as_bytes(&level[base + 2]),
                    as_bytes(&level[base + 3]),
                );
                level[idx] = from_bytes(digest0);
                level[idx + 1] = from_bytes(digest1);
                idx += sha256d64::SHANI_LANES;
            }
            for pos in idx..new_len {
                let left = as_bytes(&level[2 * pos]);
                let right = as_bytes(&level[(2 * pos + 1).min(original_len - 1)]);
                level[pos] = from_bytes(shani.transform_1way(left, right));
            }
            level.truncate(new_len);
            return;
        }
        Some(Kernel::Avx2(avx2)) if original_len >= AVX2_MERKLE_MIN_LEAVES => {
            let mut output = [[0_u8; 32]; sha256d64::AVX2_LANES];
            while idx + sha256d64::AVX2_LANES <= pair_count {
                let pairs = core::array::from_fn(|lane| {
                    let base = 2 * (idx + lane);
                    (as_bytes(&level[base]), as_bytes(&level[base + 1]))
                });
                avx2.transform_8way_pairs(pairs, &mut output);
                for (lane, digest) in output.into_iter().enumerate() {
                    level[idx + lane] = from_bytes(digest);
                }
                idx += sha256d64::AVX2_LANES;
            }
        }
        _ => {}
    }
    for pos in idx..new_len {
        let left = as_bytes(&level[2 * pos]);
        let right = as_bytes(&level[(2 * pos + 1).min(original_len - 1)]);
        level[pos] = from_bytes(hash_merkle_bytes(left, right).to_le_bytes());
    }
    level.truncate(new_len);
}

pub(crate) fn witness_commitment_index(coinbase: &Tx) -> Option<usize> {
    coinbase.outputs.iter().rposition(|output| {
        output.script_pubkey.len() >= MINIMUM_WITNESS_COMMITMENT
            && output.script_pubkey[..6] == WITNESS_COMMITMENT_PREFIX
    })
}

fn witness_commitment(block: &Block) -> Option<&[u8]> {
    let coinbase = block.txs.first()?;
    let index = witness_commitment_index(coinbase)?;
    coinbase
        .outputs
        .get(index)?
        .script_pubkey
        .get(6..MINIMUM_WITNESS_COMMITMENT)
}

fn check_witness_malleation(
    block: &Block,
    context: BlockRuleContext,
    wtxids: &[Wtxid],
) -> Result<(), ConsensusError> {
    if context.segwit_active {
        if let Some(commitment) = witness_commitment(block) {
            let Some(input) = block.txs.first().and_then(|tx| tx.inputs.first()) else {
                return Err(ConsensusError::WitnessNonceSize);
            };
            if input.witness.len() != 1 || input.witness[0].len() != 32 {
                return Err(ConsensusError::WitnessNonceSize);
            }
            if !witness_commitment_hash_matches(block, wtxids, commitment, &input.witness[0]) {
                return Err(ConsensusError::WitnessCommitment);
            }
            return Ok(());
        }
    }
    if block.txs.iter().any(Tx::has_witness) {
        return Err(ConsensusError::UnexpectedWitness);
    }
    Ok(())
}

#[must_use]
pub fn block_witness_commitment_matches(block: &Block, wtxids: &[Wtxid]) -> bool {
    check_witness_malleation(
        block,
        BlockRuleContext {
            segwit_active: true,
        },
        wtxids,
    )
    .is_ok()
}

enum ImageWitnessBinding<'a> {
    Absent,
    Malformed,
    Present {
        commitment: &'a [u8],
        nonce: &'a [u8],
    },
}

fn image_witness_binding(image: &BlockImage) -> ImageWitnessBinding<'_> {
    let coinbase = image.tx(0);
    let mut commitment = None;
    for i in (0..coinbase.output_count()).rev() {
        let script = coinbase.output_script(i);
        if script.len() >= MINIMUM_WITNESS_COMMITMENT
            && script.get(..6) == Some(&WITNESS_COMMITMENT_PREFIX)
        {
            commitment = script.get(6..MINIMUM_WITNESS_COMMITMENT);
            break;
        }
    }
    let Some(commitment) = commitment else {
        return ImageWitnessBinding::Absent;
    };
    if coinbase.input_count() == 0 {
        return ImageWitnessBinding::Malformed;
    }
    if coinbase.witness_item_count(0) != 1 || coinbase.witness_item(0, 0).len() != 32 {
        return ImageWitnessBinding::Malformed;
    }
    ImageWitnessBinding::Present {
        commitment,
        nonce: coinbase.witness_item(0, 0),
    }
}

fn commitment_matches_root(commitment: &[u8], root: &[u8; 32], nonce: &[u8]) -> bool {
    let mut buffer = [0_u8; 64];
    buffer[..32].copy_from_slice(root);
    buffer[32..].copy_from_slice(nonce);
    &double_sha256(&buffer).to_le_bytes()[..] == commitment
}

#[must_use]
pub fn block_image_witness_commitment_matches(image: &BlockImage, wtxids: &[Wtxid]) -> bool {
    if image.tx_count() == 0 || wtxids.len() != image.tx_count() {
        return false;
    }
    let (commitment, nonce) = match image_witness_binding(image) {
        ImageWitnessBinding::Present { commitment, nonce } => (commitment, nonce),
        ImageWitnessBinding::Absent => return !image.has_witness(),
        ImageWitnessBinding::Malformed => return false,
    };
    let Some(root) = compute_witness_merkle_root(wtxids) else {
        return false;
    };
    commitment_matches_root(commitment, &root, nonce)
}

#[must_use]
pub fn block_image_witness_commitment_matches_root(image: &BlockImage, root: &Txid) -> bool {
    if image.tx_count() == 0 {
        return false;
    }
    let (commitment, nonce) = match image_witness_binding(image) {
        ImageWitnessBinding::Present { commitment, nonce } => (commitment, nonce),
        ImageWitnessBinding::Absent => return !image.has_witness(),
        ImageWitnessBinding::Malformed => return false,
    };
    commitment_matches_root(commitment, root.as_bytes(), nonce)
}

pub fn check_block_body_binding(
    block: &Block,
    context: BlockRuleContext,
) -> Result<(), ConsensusError> {
    let txids: Vec<Txid> = block.txs.iter().map(Tx::txid).collect();
    verify_merkle_root_with_txids(block, &txids)?;
    if is_sixty_four_byte_mutation(&block.txs) {
        return Err(ConsensusError::SixtyFourByteMutation);
    }

    let commitment = witness_commitment(block);
    if context.segwit_active {
        if let Some(commitment) = commitment {
            let Some(input) = block.txs.first().and_then(|tx| tx.inputs.first()) else {
                return Err(ConsensusError::WitnessNonceSize);
            };
            if input.witness.len() != 1 || input.witness[0].len() != 32 {
                return Err(ConsensusError::WitnessNonceSize);
            }
            let wtxids: Vec<Wtxid> = block.txs.iter().map(Tx::wtxid).collect();
            if !witness_commitment_hash_matches(block, &wtxids, commitment, &input.witness[0]) {
                return Err(ConsensusError::WitnessCommitment);
            }
            return Ok(());
        }
    }
    if block.txs.iter().any(Tx::has_witness) {
        return Err(ConsensusError::UnexpectedWitness);
    }
    Ok(())
}

/// Checks the header commitment to the non-witness transactions without checking witness data.
pub fn check_image_transaction_commitment(image: &BlockImage) -> Result<(), ConsensusError> {
    let (root, mutated) = merkle_root_and_mutation_identities(image.identities(), detect_kernel())
        .ok_or(ConsensusError::MerkleRoot)?;
    if image.header().merkle_root != Hash256::from(root) {
        return Err(ConsensusError::MerkleRoot);
    }
    if mutated {
        return Err(ConsensusError::MerkleMutation);
    }
    if is_image_sixty_four_byte_mutation(image) {
        return Err(ConsensusError::SixtyFourByteMutation);
    }
    Ok(())
}

/// The image entry of the same body-binding gate for the download window:
/// identities supply the transaction ids and the witness commitment reads
/// the coinbase through its view.
pub fn check_image_body_binding(
    image: &BlockImage,
    context: BlockRuleContext,
) -> Result<(), ConsensusError> {
    check_image_transaction_commitment(image)?;

    let commitment = image_witness_commitment(image);
    if context.segwit_active {
        if let Some(commitment) = commitment {
            let coinbase = image.tx(0);
            if coinbase.input_count() == 0 {
                return Err(ConsensusError::WitnessNonceSize);
            }
            if coinbase.witness_item_count(0) != 1 || coinbase.witness_item(0, 0).len() != 32 {
                return Err(ConsensusError::WitnessNonceSize);
            }
            let matches = witness_merkle_root_identities(image.identities(), detect_kernel())
                .is_some_and(|root| {
                    commitment_matches_root(commitment, &root, coinbase.witness_item(0, 0))
                });
            if !matches {
                return Err(ConsensusError::WitnessCommitment);
            }
            return Ok(());
        }
    }
    if image.has_witness() {
        return Err(ConsensusError::UnexpectedWitness);
    }
    Ok(())
}

fn witness_commitment_hash_matches(
    block: &Block,
    wtxids: &[Wtxid],
    commitment: &[u8],
    reserved: &[u8],
) -> bool {
    if wtxids.len() != block.txs.len() {
        return false;
    }
    let Some(root) = compute_witness_merkle_root(wtxids) else {
        return false;
    };
    commitment_matches_root(commitment, &root, reserved)
}

#[must_use]
pub(crate) fn compute_witness_merkle_root(wtxids: &[Wtxid]) -> Option<[u8; 32]> {
    compute_witness_merkle_root_with(wtxids, detect_kernel())
}

fn compute_witness_merkle_root_with(wtxids: &[Wtxid], kernel: Option<Kernel>) -> Option<[u8; 32]> {
    match wtxids.len() {
        0 => None,
        1 => Some([0_u8; 32]),
        leaf_count => {
            let mut level = Vec::with_capacity(leaf_count.div_ceil(2));
            fold_first_level(
                wtxids,
                |index, wtxid| {
                    if index == 0 {
                        [0_u8; 32]
                    } else {
                        *wtxid.as_bytes()
                    }
                },
                &mut level,
                kernel,
            );
            while level.len() > 1 {
                fold_bytes_in_place(&mut level, kernel);
            }
            Some(level[0])
        }
    }
}

fn witness_merkle_root_identities(
    identities: &[TxIdentity],
    kernel: Option<Kernel>,
) -> Option<[u8; 32]> {
    match identities.len() {
        0 => None,
        1 => Some([0_u8; 32]),
        leaf_count => {
            let mut level = Vec::with_capacity(leaf_count.div_ceil(2));
            fold_first_level(
                identities,
                |index, identity| {
                    if index == 0 {
                        [0_u8; 32]
                    } else {
                        *identity
                            .wtxid()
                            .map_or_else(|| identity.txid().0, |wtxid| wtxid.0)
                            .as_byte_array()
                    }
                },
                &mut level,
                kernel,
            );
            while level.len() > 1 {
                fold_bytes_in_place(&mut level, kernel);
            }
            Some(level[0])
        }
    }
}

#[must_use]
pub fn compute_merkle_root(leaves: &mut Vec<[u8; 32]>) -> Option<[u8; 32]> {
    compute_merkle_root_with(leaves, detect_kernel())
}

fn compute_merkle_root_with(
    leaves: &mut Vec<[u8; 32]>,
    kernel: Option<Kernel>,
) -> Option<[u8; 32]> {
    if leaves.is_empty() {
        return None;
    }
    let active_kernel = if kernel_uses_batch(kernel, leaves.len()) {
        kernel
    } else {
        None
    };
    while leaves.len() > 1 {
        fold_bytes_in_place(leaves, active_kernel);
    }
    Some(leaves[0])
}

#[cfg(test)]
mod tests {
    use crate::primitives::{
        Amount, Block, BlockHash, BlockImage, Hash256, Header, LockTime, Network, OutPoint, Script,
        Sequence, Tx, TxIn, TxOut, Txid, Witness, encode::double_sha256,
    };

    use super::{
        BlockRuleContext, RuleProfile, WITNESS_COMMITMENT_PREFIX, block_image_legacy_sigop_cost,
        block_merkle_root_matches_txids, check_block_body_binding, compute_merkle_root,
        compute_merkle_root_with, compute_witness_merkle_root_with, is_sixty_four_byte_mutation,
        merkle_root_and_mutation, merkle_root_and_mutation_borrowed,
        merkle_root_and_mutation_borrowed_with, merkle_root_and_mutation_identities,
        merkle_root_and_mutation_with, merkle_root_spine, verify_block_image_rules,
        verify_block_image_rules_proven, verify_block_non_contextual, verify_block_rules,
        verify_block_rules_precomputed, verify_flags, verify_merkle_root_with_txids,
        witness_merkle_root_identities,
    };
    use crate::ConsensusError;
    use crate::bip9::SoftforkState;
    use crate::block_view::BlockFacts;
    use crate::primitives::{Wtxid, layout::TxIdentity};
    use crate::script::{PreparedTransaction, ScriptErrCode, ScriptError, VerifyFlags};
    use crate::sha256d64::{Kernel, detect_avx2, detect_shani};

    type BindingCase = (Vec<[u8; 32]>, Vec<Vec<u8>>, Result<(), ConsensusError>);

    fn coinbase_tx() -> Tx {
        Tx {
            version: 1,
            inputs: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: Script::from_bytes(vec![1, 1]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            outputs: vec![TxOut {
                value: Amount::from_sat(50),
                script_pubkey: Script::new(),
            }],
            lock_time: LockTime::ZERO,
        }
    }

    fn spend_tx(seed: u8, witness: Vec<Vec<u8>>) -> Tx {
        let mut tx = coinbase_tx();
        tx.inputs[0].previous_output = OutPoint::new(Txid(Hash256::from_le_bytes(&[seed; 32])), 0);
        tx.inputs[0].script_sig = Script::new();
        tx.inputs[0].witness = Witness::from_stack(witness);
        tx.outputs[0].value = Amount::from_sat(1);
        tx
    }

    fn witness_spend_tx() -> Tx {
        spend_tx(2, vec![vec![1; 32]])
    }

    fn sized_spend_tx(seed: u8, script_len: usize, witness: Vec<Vec<u8>>) -> Tx {
        let mut tx = spend_tx(seed, witness);
        tx.outputs[0].script_pubkey = Script::from_bytes(vec![0x51; script_len]);
        tx
    }

    fn sixty_four_byte_tx(seed: u8, witness: Vec<Vec<u8>>) -> Tx {
        let tx = sized_spend_tx(seed, 4, witness);
        assert_eq!(tx.base_size(), 64, "fixture must be a Merkle node's size");
        tx
    }

    fn sixty_four_byte_coinbase() -> Tx {
        let mut tx = coinbase_tx();
        tx.inputs[0].script_sig = Script::from_bytes(vec![1; 4]);
        assert_eq!(tx.base_size(), 64, "fixture must be a Merkle node's size");
        tx
    }

    fn block_with_transactions(txs: Vec<Tx>) -> Block {
        let mut hashes: Vec<Txid> = txs.iter().map(Tx::txid).collect();
        let Some((root, _)) = merkle_root_and_mutation(&mut hashes) else {
            panic!("block should have merkle root");
        };
        Block {
            header: header_with(root.into()),
            txs,
        }
    }

    fn header_with(merkle_root: Hash256) -> Header {
        Header {
            version: 1,
            merkle_root,
            ..Header::default()
        }
    }

    fn check_block_rules(block: &Block, context: BlockRuleContext) -> Result<(), ConsensusError> {
        let txids: Vec<Txid> = block.txs.iter().map(Tx::txid).collect();
        let mut facts = BlockFacts::from_txids(&block.txs, txids);
        if facts.has_witness() {
            facts.or_insert_wtxids_from(&block.txs);
        }
        verify_block_rules_precomputed(block, context, &facts)
    }

    #[test]
    fn live_and_non_contextual_checks_reject_invalid_transactions_with_valid_merkle_roots() {
        type Case = (fn(&mut Vec<Tx>), ConsensusError);
        let cases: &[Case] = &[
            (
                |txs| txs[0].inputs[0].previous_output = txs[1].inputs[0].previous_output,
                ConsensusError::MissingCoinbase,
            ),
            (
                |txs| txs.push(coinbase_tx()),
                ConsensusError::ExtraCoinbase { tx_index: 2 },
            ),
            (
                |txs| txs[0].inputs[0].script_sig = Script::from_bytes(vec![0]),
                ConsensusError::CoinbaseScriptSigSize { len: 1 },
            ),
            (
                |txs| txs[0].inputs[0].script_sig = Script::from_bytes(vec![0; 101]),
                ConsensusError::CoinbaseScriptSigSize { len: 101 },
            ),
            (|txs| txs[1].inputs.clear(), ConsensusError::EmptyInputs),
            (|txs| txs[1].outputs.clear(), ConsensusError::EmptyOutputs),
            (|txs| txs[0].outputs.clear(), ConsensusError::EmptyOutputs),
            (
                |txs| txs[0].outputs[0].value = Amount::from_sat(u64::MAX),
                ConsensusError::OutputValueOverflow,
            ),
            (
                |txs| txs[1].outputs[0].value = Amount::from_sat(u64::MAX),
                ConsensusError::OutputValueOverflow,
            ),
            (
                |txs| {
                    let output = txs[1].outputs[0].clone();
                    txs[1].outputs[0].value = Amount::MAX_MONEY;
                    txs[1].outputs.push(output);
                },
                ConsensusError::OutputValueOverflow,
            ),
            (
                |txs| {
                    let input = txs[1].inputs[0].clone();
                    txs[1].inputs.push(input);
                },
                ConsensusError::DuplicateInput { input_index: 1 },
            ),
            (
                |txs| {
                    let input = txs[1].inputs[0].clone();
                    txs[1].inputs.push(input);
                    txs[1].inputs[0].previous_output = OutPoint::null();
                },
                ConsensusError::NullPrevout { input_index: 0 },
            ),
        ];
        assert_eq!(
            verify_block_non_contextual(&Block::default()),
            Err(ConsensusError::BlockBaseSize {
                size: 81,
                max: 1_000_000,
            })
        );
        for (mutate, error) in cases {
            let mut txs = vec![coinbase_tx(), spend_tx(1, vec![])];
            mutate(&mut txs);
            let block = block_with_transactions(txs);
            assert!(verify_merkle_root_with_txids(&block, &block.txids()).is_ok());
            assert_eq!(verify_block_non_contextual(&block), Err(error.clone()));
            assert_eq!(verify_block_rules(&block), Err(error.clone()));
        }
    }

    #[test]
    fn non_contextual_size_and_aggregate_legacy_sigops_have_core_boundaries() {
        let mut txs = vec![coinbase_tx(), spend_tx(1, vec![])];
        for tx in &mut txs {
            tx.outputs[0].script_pubkey =
                Script::from_bytes(vec![crate::script::opcode::OP_CHECKSIG; 10_000]);
        }
        assert!(verify_block_non_contextual(&block_with_transactions(txs.clone())).is_ok());
        assert!(verify_block_rules(&block_with_transactions(txs.clone())).is_ok());
        txs[1].outputs[0].script_pubkey =
            Script::from_bytes(vec![crate::script::opcode::OP_CHECKSIG; 10_001]);
        let over_limit = block_with_transactions(txs);
        for result in [
            verify_block_non_contextual(&over_limit),
            verify_block_rules(&over_limit),
        ] {
            assert_eq!(
                result,
                Err(ConsensusError::SigopsLimit {
                    cost: 80_004,
                    max: 80_000
                })
            );
        }

        let mut tx = coinbase_tx();
        tx.outputs[0].script_pubkey = Script::from_bytes(vec![0; 1_000_000]);
        let excess = block_with_transactions(vec![tx.clone()]).stripped_size() - 1_000_000;
        tx.outputs[0].script_pubkey = Script::from_bytes(vec![0; 1_000_000 - excess]);
        let at_limit = block_with_transactions(vec![tx.clone()]);
        assert_eq!(at_limit.stripped_size(), 1_000_000);
        assert!(verify_block_non_contextual(&at_limit).is_ok());
        tx.outputs[0].script_pubkey = Script::from_bytes(vec![0; 1_000_001 - excess]);
        assert_eq!(
            verify_block_non_contextual(&block_with_transactions(vec![tx])),
            Err(ConsensusError::BlockBaseSize {
                size: 1_000_001,
                max: 1_000_000
            })
        );
    }

    #[test]
    fn verify_block_rules_rejects_coinbase_empty_outputs() {
        let mut coinbase = coinbase_tx();
        coinbase.outputs.clear();
        let block = block_with_transactions(vec![coinbase]);
        assert_eq!(
            verify_block_rules(&block),
            Err(ConsensusError::EmptyOutputs),
            "coinbase with empty outputs must be rejected by verify_block_rules"
        );
    }

    #[test]
    fn verify_block_rules_enforces_legacy_sigop_budget_boundaries() {
        let mut coinbase = coinbase_tx();
        coinbase.outputs[0].script_pubkey =
            Script::from_bytes(vec![crate::script::opcode::OP_CHECKSIG; 19_999]);
        assert_eq!(
            verify_block_rules(&block_with_transactions(vec![coinbase.clone()])),
            Ok(()),
            "79,996 legacy sigop cost is within budget"
        );

        coinbase.outputs[0].script_pubkey =
            Script::from_bytes(vec![crate::script::opcode::OP_CHECKSIG; 20_000]);
        assert_eq!(
            verify_block_rules(&block_with_transactions(vec![coinbase.clone()])),
            Ok(()),
            "80,000 legacy sigop cost is at exact budget"
        );

        coinbase.outputs[0].script_pubkey =
            Script::from_bytes(vec![crate::script::opcode::OP_CHECKSIG; 20_001]);
        assert_eq!(
            verify_block_rules(&block_with_transactions(vec![coinbase])),
            Err(ConsensusError::SigopsLimit {
                cost: 80_004,
                max: 80_000,
            }),
            "80,004 legacy sigop cost exceeds budget"
        );
    }

    #[test]
    fn non_contextual_checks_do_not_apply_witness_or_chain_context() {
        let mut coinbase = coinbase_tx();
        coinbase.outputs[0].script_pubkey = Script::from_bytes(vec![0; 300_000]);
        coinbase.inputs[0].witness = Witness::from_stack(vec![vec![0; 3_000_000]]);
        let mut spend = spend_tx(1, vec![]);
        spend.lock_time = LockTime::from_consensus(499_999_999);
        spend.inputs[0].sequence = Sequence::from_consensus(0);
        let block = block_with_transactions(vec![coinbase, spend]);
        assert!(block.weight() > super::MAX_BLOCK_WEIGHT);
        assert!(verify_block_non_contextual(&block).is_ok());
        assert!(verify_block_rules(&block).is_err());
    }

    fn commitment_output(commitment: [u8; 32]) -> TxOut {
        let mut script = WITNESS_COMMITMENT_PREFIX.to_vec();
        script.extend_from_slice(&commitment);
        TxOut {
            value: Amount::from_sat(0),
            script_pubkey: Script::from_bytes(script),
        }
    }

    fn compute_witness_commitment(txs: &[Tx], reserved: &[u8]) -> [u8; 32] {
        let mut leaves: Vec<[u8; 32]> = txs
            .iter()
            .enumerate()
            .map(|(index, tx)| {
                if index == 0 {
                    [0u8; 32]
                } else {
                    *tx.wtxid().as_bytes()
                }
            })
            .collect();
        let root = compute_merkle_root(&mut leaves).unwrap_or([0u8; 32]);
        let mut buffer = [0u8; 64];
        buffer[..32].copy_from_slice(&root);
        buffer[32..].copy_from_slice(reserved);
        double_sha256(&buffer).to_le_bytes()
    }

    fn txid(seed: u8) -> Txid {
        Txid(Hash256::from_le_bytes(&[seed; 32]))
    }

    fn txids(count: usize) -> Vec<Txid> {
        (0..count)
            .map(|seed| match u8::try_from(seed) {
                Ok(seed) => txid(seed),
                Err(error) => panic!("test leaf count must fit u8: {error}"),
            })
            .collect()
    }

    fn distinct_txids(count: usize) -> Vec<Txid> {
        (0..count)
            .map(|index| {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&index.to_le_bytes());
                Txid(Hash256::from_le_bytes(&bytes))
            })
            .collect()
    }

    fn oracle_root(leaves: &[Txid]) -> Option<[u8; 32]> {
        use bitcoin::hashes::Hash as _;
        bitcoin::merkle_tree::calculate_root(
            leaves
                .iter()
                .map(|leaf| bitcoin::Txid::from_byte_array(*leaf.as_bytes())),
        )
        .map(bitcoin::hashes::Hash::to_byte_array)
    }

    fn core_block_hash(hex: &str) -> Hash256 {
        match hex.parse::<BlockHash>() {
            Ok(hash) => Hash256::from(hash),
            Err(error) => panic!("invalid Core block hash {hex}: {error}"),
        }
    }

    const CORE_BIP16_EXCEPTION_MAINNET: &str =
        "00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22";
    const CORE_TAPROOT_EXCEPTION_MAINNET: &str =
        "0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad";
    const CORE_BIP16_EXCEPTION_TESTNET3: &str =
        "00000000dd30457c001f4095d208cc1296b0eed002427aa599874af7a432b105";

    fn core_flags(names: &[&str]) -> VerifyFlags {
        names.iter().fold(VerifyFlags::NONE, |flags, name| {
            flags.union(match *name {
                "CHECKLOCKTIMEVERIFY" => VerifyFlags::CHECKLOCKTIMEVERIFY,
                "CHECKSEQUENCEVERIFY" => VerifyFlags::CHECKSEQUENCEVERIFY,
                "DERSIG" => VerifyFlags::DERSIG,
                "NULLDUMMY" => VerifyFlags::NULLDUMMY,
                "P2SH" => VerifyFlags::P2SH,
                "TAPROOT" => VerifyFlags::TAPROOT,
                "WITNESS" => VerifyFlags::WITNESS,
                other => panic!("unknown Core script flag {other}"),
            })
        })
    }

    const CORE_ALL_FLAGS: [&str; 7] = [
        "CHECKLOCKTIMEVERIFY",
        "CHECKSEQUENCEVERIFY",
        "DERSIG",
        "NULLDUMMY",
        "P2SH",
        "TAPROOT",
        "WITNESS",
    ];

    // FLG-01
    #[test]
    fn verify_flags_equal_core_block_script_flags() {
        let ordinary = Hash256::from_le_bytes(&[0x11; 32]);
        let none = SoftforkState {
            csv_active: false,
            segwit_active: false,
        };
        let csv_only = SoftforkState {
            csv_active: true,
            segwit_active: false,
        };
        let both = SoftforkState {
            csv_active: true,
            segwit_active: true,
        };
        let cases: [(Network, u32, Hash256, SoftforkState, &[&str]); 16] = [
            (
                Network::Mainnet,
                0,
                ordinary,
                none,
                &["P2SH", "TAPROOT", "WITNESS"],
            ),
            (
                Network::Mainnet,
                170_060,
                core_block_hash(CORE_BIP16_EXCEPTION_MAINNET),
                none,
                &[],
            ),
            (
                Network::Mainnet,
                400_000,
                ordinary,
                none,
                &[
                    "CHECKLOCKTIMEVERIFY",
                    "DERSIG",
                    "P2SH",
                    "TAPROOT",
                    "WITNESS",
                ],
            ),
            (
                Network::Mainnet,
                692_261,
                core_block_hash(CORE_TAPROOT_EXCEPTION_MAINNET),
                both,
                &[
                    "CHECKLOCKTIMEVERIFY",
                    "CHECKSEQUENCEVERIFY",
                    "DERSIG",
                    "NULLDUMMY",
                    "P2SH",
                    "WITNESS",
                ],
            ),
            (Network::Mainnet, 692_261, ordinary, both, &CORE_ALL_FLAGS),
            (
                Network::Testnet3,
                394,
                core_block_hash(CORE_BIP16_EXCEPTION_TESTNET3),
                none,
                &[],
            ),
            (
                Network::Testnet3,
                330_775,
                ordinary,
                none,
                &["P2SH", "TAPROOT", "WITNESS"],
            ),
            (
                Network::Testnet3,
                330_776,
                ordinary,
                none,
                &["DERSIG", "P2SH", "TAPROOT", "WITNESS"],
            ),
            (
                Network::Testnet3,
                581_884,
                ordinary,
                none,
                &["DERSIG", "P2SH", "TAPROOT", "WITNESS"],
            ),
            (
                Network::Testnet3,
                581_885,
                ordinary,
                none,
                &[
                    "CHECKLOCKTIMEVERIFY",
                    "DERSIG",
                    "P2SH",
                    "TAPROOT",
                    "WITNESS",
                ],
            ),
            (
                Network::Testnet3,
                692_261,
                core_block_hash(CORE_TAPROOT_EXCEPTION_MAINNET),
                both,
                &CORE_ALL_FLAGS,
            ),
            (
                Network::Testnet4,
                170_060,
                core_block_hash(CORE_BIP16_EXCEPTION_MAINNET),
                both,
                &CORE_ALL_FLAGS,
            ),
            (
                Network::Signet,
                0,
                ordinary,
                none,
                &["P2SH", "TAPROOT", "WITNESS"],
            ),
            (
                Network::Signet,
                1,
                ordinary,
                none,
                &[
                    "CHECKLOCKTIMEVERIFY",
                    "DERSIG",
                    "P2SH",
                    "TAPROOT",
                    "WITNESS",
                ],
            ),
            (
                Network::Regtest,
                50,
                ordinary,
                csv_only,
                &[
                    "CHECKLOCKTIMEVERIFY",
                    "CHECKSEQUENCEVERIFY",
                    "DERSIG",
                    "P2SH",
                    "TAPROOT",
                    "WITNESS",
                ],
            ),
            (Network::Regtest, 1, ordinary, both, &CORE_ALL_FLAGS),
        ];
        for (network, height, hash, softforks, expected) in cases {
            assert_eq!(
                verify_flags(network, RuleProfile::BITCOIN, height, hash, softforks),
                core_flags(expected),
                "{network:?} at {height}"
            );
        }
    }

    fn spend_of(script_pubkey: Vec<u8>, witness: Vec<Vec<u8>>) -> (Tx, [(OutPoint, TxOut); 1]) {
        let tx = spend_tx(7, witness);
        let prevout = TxOut {
            value: Amount::from_sat(100_000_000),
            script_pubkey: Script::from_bytes(script_pubkey),
        };
        let rows = [(tx.inputs[0].previous_output, prevout)];
        (tx, rows)
    }

    // FLG-01
    #[test]
    fn pre_activation_blocks_reject_the_witness_spends_core_rejects() {
        let mut p2wsh = vec![0x00, 0x20];
        p2wsh.extend_from_slice(&[0x4a; 32]);
        let mut p2tr = vec![0x51, 0x20];
        p2tr.extend_from_slice(&[
            0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87,
            0x0b, 0x07, 0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b,
            0x16, 0xf8, 0x17, 0x98,
        ]);
        let ordinary = Hash256::from_le_bytes(&[0x11; 32]);
        let pre_segwit = verify_flags(
            Network::Mainnet,
            RuleProfile::BITCOIN,
            400_000,
            ordinary,
            SoftforkState {
                csv_active: false,
                segwit_active: false,
            },
        );
        let pre_taproot = verify_flags(
            Network::Testnet3,
            RuleProfile::BITCOIN,
            1_000_000,
            ordinary,
            SoftforkState {
                csv_active: true,
                segwit_active: true,
            },
        );
        for (name, script_pubkey, witness, flags, code) in [
            (
                "p2wsh without witness",
                p2wsh,
                Vec::new(),
                pre_segwit,
                ScriptErrCode::WitnessProgramWitnessEmpty,
            ),
            (
                "p2tr bad key-path signature",
                p2tr,
                vec![vec![0x01; 64]],
                pre_taproot,
                ScriptErrCode::SchnorrSig,
            ),
        ] {
            let (tx, rows) = spend_of(script_pubkey, witness);
            let prepared = match PreparedTransaction::new(&tx, &rows) {
                Ok(prepared) => prepared,
                Err(error) => panic!("{name}: prevouts must bind: {error:?}"),
            };
            assert_eq!(
                prepared.verify_input(0, flags, None),
                Err(ScriptError::Invalid { code }),
                "{name}"
            );
        }
    }

    #[test]
    fn the_bip360_p2mr_profile_exists_only_on_regtest() {
        for network in [
            Network::Mainnet,
            Network::Testnet3,
            Network::Testnet4,
            Network::Signet,
        ] {
            assert_eq!(
                RuleProfile::bip360_p2mr(network),
                Err(super::ExperimentProfileError::Network {
                    network: network.identity_name(),
                }),
                "{network:?} must refuse the experiment"
            );
        }
    }

    // SCR-07
    #[cfg(not(feature = "p2mr-pqsig"))]
    #[test]
    fn a_build_without_the_verifiers_refuses_the_bip360_p2mr_profile() {
        assert_eq!(
            RuleProfile::bip360_p2mr(Network::Regtest),
            Err(super::ExperimentProfileError::VerifiersNotBuilt)
        );
    }

    // FLG-01, SCR-07
    #[cfg(feature = "p2mr-pqsig")]
    #[test]
    fn only_the_bip360_p2mr_profile_adds_p2mr_and_its_signatures_from_genesis() {
        let Ok(experiment) = RuleProfile::bip360_p2mr(Network::Regtest) else {
            panic!("regtest must accept the experiment");
        };
        let state = SoftforkState {
            csv_active: true,
            segwit_active: true,
        };
        let hash = Hash256::from_le_bytes(&[0x22; 32]);
        for height in [0, 1, 431, 1_000_000] {
            let bitcoin = verify_flags(Network::Regtest, RuleProfile::BITCOIN, height, hash, state);
            let enforced = verify_flags(Network::Regtest, experiment, height, hash, state);
            assert!(!bitcoin.contains(VerifyFlags::P2MR), "height {height}");
            assert!(
                !bitcoin.contains(VerifyFlags::P2MR_PQSIG),
                "height {height}"
            );
            assert_eq!(
                enforced,
                bitcoin.union(VerifyFlags::P2MR.union(VerifyFlags::P2MR_PQSIG)),
                "height {height}"
            );
        }
        for network in [
            Network::Mainnet,
            Network::Testnet3,
            Network::Testnet4,
            Network::Signet,
        ] {
            assert_eq!(
                verify_flags(network, experiment, 1, hash, state),
                verify_flags(network, RuleProfile::BITCOIN, 1, hash, state),
                "{network:?} must not inherit regtest flags"
            );
        }
    }

    #[test]
    fn structural_block_rules_hold_under_both_activation_states() {
        let duplicated = spend_tx(3, Vec::new());
        let cases: [(Vec<Tx>, Result<(), ConsensusError>); 6] = [
            (vec![coinbase_tx()], Ok(())),
            (
                vec![coinbase_tx(), coinbase_tx()],
                Err(ConsensusError::MerkleMutation),
            ),
            (
                vec![spend_tx(1, Vec::new())],
                Err(ConsensusError::MissingCoinbase),
            ),
            (
                vec![duplicated.clone(), duplicated.clone()],
                Err(ConsensusError::MerkleMutation),
            ),
            (
                vec![
                    coinbase_tx(),
                    spend_tx(2, Vec::new()),
                    duplicated.clone(),
                    duplicated.clone(),
                ],
                Err(ConsensusError::MerkleMutation),
            ),
            (
                vec![
                    coinbase_tx(),
                    duplicated.clone(),
                    spend_tx(5, Vec::new()),
                    duplicated,
                ],
                Ok(()),
            ),
        ];

        for (txs, expected) in cases {
            let block = block_with_transactions(txs);
            for segwit_active in [false, true] {
                assert_eq!(
                    check_block_rules(&block, BlockRuleContext { segwit_active }),
                    expected,
                    "segwit_active {segwit_active}"
                );
            }
            assert_eq!(
                verify_block_rules(&block),
                expected,
                "the public entry derives the same facts"
            );
        }
        let mut wrong = block_with_transactions(vec![coinbase_tx()]);
        wrong.header.merkle_root = Hash256::default();
        assert_eq!(
            check_block_rules(
                &wrong,
                BlockRuleContext {
                    segwit_active: true
                }
            ),
            Err(ConsensusError::MerkleRoot)
        );
    }

    #[test]
    fn witness_without_commitment_and_oversized_blocks_are_rejected() {
        let witness_block = block_with_transactions(vec![coinbase_tx(), witness_spend_tx()]);
        let mut heavy = coinbase_tx();
        heavy.inputs[0].script_sig = Script::from_bytes(vec![1; 1_000_001]);
        let heavy_block = block_with_transactions(vec![heavy]);

        for segwit_active in [false, true] {
            let context = BlockRuleContext { segwit_active };
            assert_eq!(
                check_block_rules(&witness_block, context),
                Err(ConsensusError::UnexpectedWitness),
                "segwit_active {segwit_active}"
            );
            assert!(
                matches!(
                    check_block_rules(&heavy_block, context),
                    Err(ConsensusError::BlockBaseSize { .. })
                ),
                "a block over the 1,000,000-byte stripped limit is bad-blk-length, \
             segwit_active {segwit_active}"
            );
        }
    }

    #[test]
    fn wrong_merkle_root_precedes_the_second_coinbase() {
        let mut block = block_with_transactions(vec![coinbase_tx()]);
        block.txs.push(sixty_four_byte_coinbase());
        let mut hashes: Vec<Txid> = block.txs.iter().map(Tx::txid).collect();
        let Some((root, mutated)) = merkle_root_and_mutation(&mut hashes) else {
            panic!("two distinct coinbases have a merkle root");
        };
        let two_coinbase_root: Hash256 = root.into();
        assert!(!mutated, "distinct coinbases are not a merkle mutation");
        assert_ne!(
            two_coinbase_root, block.header.merkle_root,
            "the fixture header must keep the single-coinbase root"
        );
        for segwit_active in [false, true] {
            assert_eq!(
                check_block_rules(&block, BlockRuleContext { segwit_active }),
                Err(ConsensusError::MerkleRoot),
                "Core CheckBlock reports the wrong merkle root before the coinbase count, \
             segwit_active {segwit_active}"
            );
        }
    }

    #[test]
    fn duplicate_inputs_precede_the_block_weight_limit() {
        let reserved = vec![0u8; 32];
        let mut spend = spend_tx(1, vec![vec![7_u8; 4_000_000]]);
        let first = spend.inputs[0].clone();
        spend.inputs.push(first);
        let mut coinbase = coinbase_tx();
        coinbase.inputs[0].witness = Witness::from_stack(vec![reserved.clone()]);
        let mut txs = vec![coinbase, spend];
        let commitment = compute_witness_commitment(&txs, &reserved);
        txs[0].outputs.push(commitment_output(commitment));
        let block = block_with_transactions(txs);
        assert!(
            block.weight() > super::MAX_BLOCK_WEIGHT,
            "the fixture must also break the block weight limit so only the order can decide"
        );
        for segwit_active in [false, true] {
            assert_eq!(
                check_block_rules(&block, BlockRuleContext { segwit_active }),
                Err(ConsensusError::DuplicateInput { input_index: 1 }),
                "Core CheckTransaction runs duplicated inputs before Core CheckWitnessMalleation \
             and the weight limit, segwit_active {segwit_active}"
            );
        }
    }

    #[test]
    #[expect(clippy::expect_used)]
    fn the_stripped_size_limit_precedes_the_block_weight_limit() {
        let mut tx = coinbase_tx();
        tx.outputs[0].script_pubkey = Script::from_bytes(vec![0; 1_000_001]);
        let block = block_with_transactions(vec![tx]);
        assert!(
            block.weight() > super::MAX_BLOCK_WEIGHT,
            "the fixture must also break the block weight limit so only the order can decide"
        );
        let size = u64::try_from(block.stripped_size()).expect("fixture stripped size fits u64");
        for segwit_active in [false, true] {
            assert_eq!(
                check_block_rules(&block, BlockRuleContext { segwit_active }),
                Err(ConsensusError::BlockBaseSize {
                    size,
                    max: 1_000_000,
                }),
                "Core CheckBlock reports the stripped size limit before the weight limit, \
             segwit_active {segwit_active}"
            );
        }
    }

    #[test]
    fn mutation_fixture_sizes_count_only_stripped_bytes() {
        assert_eq!(spend_tx(1, Vec::new()).base_size(), 60);
        assert_eq!(sized_spend_tx(1, 3, Vec::new()).base_size(), 63);
        assert_eq!(sized_spend_tx(1, 4, Vec::new()).base_size(), 64);
        assert_eq!(sized_spend_tx(1, 5, Vec::new()).base_size(), 65);
        let witnessed = sized_spend_tx(1, 4, vec![vec![1; 32]]);
        assert_eq!(witnessed.base_size(), 64);
        assert!(
            witnessed.total_size() > 64,
            "witness bytes must not count toward the 64-byte test"
        );
    }

    #[test]
    fn mutation_predicate_needs_a_missing_coinbase_and_an_exact_64_byte_tx() {
        let node = || sixty_four_byte_tx(1, Vec::new());
        let sixty = || spend_tx(2, Vec::new());
        let cases: [(Vec<Tx>, bool); 11] = [
            (Vec::new(), false),
            (vec![node()], true),
            (vec![sixty_four_byte_tx(1, vec![vec![1; 32]])], true),
            (vec![sixty(), node()], true),
            (vec![node(), sixty()], true),
            (vec![sixty()], false),
            (vec![sized_spend_tx(3, 3, Vec::new())], false),
            (vec![sized_spend_tx(3, 5, Vec::new())], false),
            (vec![coinbase_tx(), node()], false),
            (vec![sixty_four_byte_coinbase()], false),
            (vec![sixty_four_byte_coinbase(), node()], false),
        ];
        for (txs, expected) in cases {
            assert_eq!(
                is_sixty_four_byte_mutation(&txs),
                expected,
                "{} transactions, sizes {:?}",
                txs.len(),
                txs.iter().map(Tx::base_size).collect::<Vec<_>>()
            );
        }
    }

    fn assert_sixty_four_byte_mutation(txs: Vec<Tx>, label: &str) {
        let block = block_with_transactions(txs);
        for segwit_active in [false, true] {
            assert_eq!(
                check_block_rules(&block, BlockRuleContext { segwit_active }),
                Err(ConsensusError::SixtyFourByteMutation),
                "rules, {label}, segwit_active {segwit_active}"
            );
            assert_eq!(
                check_block_body_binding(&block, BlockRuleContext { segwit_active }),
                Err(ConsensusError::SixtyFourByteMutation),
                "binding, {label}, segwit_active {segwit_active}"
            );
        }
        assert_eq!(
            verify_block_rules(&block),
            Err(ConsensusError::SixtyFourByteMutation),
            "the public entry derives the same facts, {label}"
        );
    }

    #[test]
    fn sixty_four_byte_body_without_coinbase_is_a_mutation_at_both_entry_points() {
        let witnessed = || vec![vec![1; 32]];
        assert_sixty_four_byte_mutation(vec![sixty_four_byte_tx(1, Vec::new())], "alone");
        assert_sixty_four_byte_mutation(
            vec![sixty_four_byte_tx(1, witnessed())],
            "alone with witness",
        );
        assert_sixty_four_byte_mutation(
            vec![spend_tx(2, Vec::new()), sixty_four_byte_tx(3, Vec::new())],
            "after a 60-byte transaction",
        );
        assert_sixty_four_byte_mutation(
            vec![spend_tx(2, Vec::new()), sixty_four_byte_tx(3, witnessed())],
            "after a 60-byte transaction with witness",
        );
    }

    #[test]
    fn binding_reports_a_wrong_root_before_the_sixty_four_byte_mutation() {
        let mut block = block_with_transactions(vec![sixty_four_byte_tx(1, Vec::new())]);
        block.header.merkle_root = Hash256::from_le_bytes(&[0xff; 32]);
        for segwit_active in [false, true] {
            assert_eq!(
                check_block_body_binding(&block, BlockRuleContext { segwit_active }),
                Err(ConsensusError::MerkleRoot),
                "segwit_active {segwit_active}"
            );
        }
    }

    #[test]
    fn sixty_byte_body_without_coinbase_stays_missing_coinbase_and_binds() {
        let tx = spend_tx(1, Vec::new());
        assert_eq!(tx.base_size(), 60);
        let block = block_with_transactions(vec![tx]);
        for segwit_active in [false, true] {
            assert_eq!(
                check_block_rules(&block, BlockRuleContext { segwit_active }),
                Err(ConsensusError::MissingCoinbase),
                "segwit_active {segwit_active}"
            );
            assert_eq!(
                check_block_body_binding(&block, BlockRuleContext { segwit_active }),
                Ok(()),
                "a coinbase-less body of another size is bound to its header"
            );
        }
        assert_eq!(
            verify_block_rules(&block),
            Err(ConsensusError::MissingCoinbase)
        );
    }

    #[test]
    fn a_body_with_a_coinbase_is_never_a_sixty_four_byte_mutation() {
        for txs in [
            vec![coinbase_tx(), sixty_four_byte_tx(1, Vec::new())],
            vec![sixty_four_byte_coinbase()],
        ] {
            let block = block_with_transactions(txs);
            for segwit_active in [false, true] {
                assert_eq!(
                    check_block_rules(&block, BlockRuleContext { segwit_active }),
                    Ok(()),
                    "segwit_active {segwit_active}"
                );
                assert_eq!(
                    check_block_body_binding(&block, BlockRuleContext { segwit_active }),
                    Ok(()),
                    "segwit_active {segwit_active}"
                );
            }
        }
    }

    #[test]
    fn bip141_commitment_selection_and_reserved_nonce_shape() {
        let reserved = vec![0u8; 32];
        let spend = witness_spend_tx();
        let valid = compute_witness_commitment(&[coinbase_tx(), spend.clone()], &reserved);
        let bogus = [0xff; 32];
        let nonce = vec![reserved];

        let cases: [BindingCase; 7] = [
            (vec![valid], nonce.clone(), Ok(())),
            (vec![bogus, valid], nonce.clone(), Ok(())),
            (
                vec![valid, bogus],
                nonce,
                Err(ConsensusError::WitnessCommitment),
            ),
            (
                vec![valid],
                Vec::new(),
                Err(ConsensusError::WitnessNonceSize),
            ),
            (
                vec![valid],
                vec![vec![0u8; 31]],
                Err(ConsensusError::WitnessNonceSize),
            ),
            (
                vec![valid],
                vec![vec![0u8; 33]],
                Err(ConsensusError::WitnessNonceSize),
            ),
            (
                vec![valid],
                vec![vec![0u8; 32], vec![0u8; 32]],
                Err(ConsensusError::WitnessNonceSize),
            ),
        ];

        for (commitments, witness, expected) in cases {
            let mut coinbase = coinbase_tx();
            coinbase.inputs[0].witness = Witness::from_stack(witness);
            coinbase
                .outputs
                .extend(commitments.iter().copied().map(commitment_output));
            let block = block_with_transactions(vec![coinbase, spend.clone()]);
            assert_eq!(
                check_block_rules(
                    &block,
                    BlockRuleContext {
                        segwit_active: true
                    }
                ),
                expected
            );
        }
    }

    #[test]
    fn every_merkle_reducer_agrees_with_the_oracle_and_on_mutation() {
        let kernels = [
            ("scalar", None),
            ("avx2", detect_avx2().map(Kernel::Avx2)),
            ("shani", detect_shani().map(Kernel::ShaNi)),
        ];
        let sizes = (0..=130usize).chain([255, 256, 257, 264, 1000]);
        for leaf_count in sizes {
            for tail in 0..=2usize {
                let mut leaves = distinct_txids(leaf_count);
                if leaf_count >= 2 {
                    for _ in 0..tail {
                        leaves.push(leaves[1]);
                    }
                }
                let label = format!("leaf count {leaf_count} tail {tail}");
                let spine = merkle_root_spine(leaves.iter().copied());
                let expected_root = oracle_root(&leaves);
                assert_eq!(
                    spine.map(|(root, _)| *root.as_bytes()),
                    expected_root,
                    "{label} against rust-bitcoin"
                );
                assert_eq!(
                    merkle_root_and_mutation_borrowed(&leaves),
                    spine,
                    "{label} production dispatch"
                );
                let mut default_bytes: Vec<[u8; 32]> =
                    leaves.iter().map(|leaf| *leaf.as_bytes()).collect();
                assert_eq!(
                    compute_merkle_root(&mut default_bytes),
                    expected_root,
                    "{label} default byte fold"
                );

                let wtxids: Vec<Wtxid> = leaves.iter().map(|leaf| Wtxid(leaf.0)).collect();
                let identities: Vec<TxIdentity> = leaves
                    .iter()
                    .enumerate()
                    .map(|(idx, leaf)| {
                        let wtxid = (idx % 2 == 1).then_some(Wtxid(leaf.0));
                        TxIdentity::new(*leaf, wtxid, 64, 64)
                    })
                    .collect();
                let mut witness_leaves = leaves.clone();
                if let Some(first) = witness_leaves.first_mut() {
                    *first = Txid(Hash256::from_le_bytes(&[0_u8; 32]));
                }
                let expected_witness_root = oracle_root(&witness_leaves);

                for (name, kernel) in kernels {
                    if name != "scalar" && kernel.is_none() {
                        continue;
                    }
                    let mut in_place = leaves.clone();
                    assert_eq!(
                        merkle_root_and_mutation_with(&mut in_place, kernel),
                        spine,
                        "{label} in-place {name}"
                    );
                    assert_eq!(
                        merkle_root_and_mutation_borrowed_with(&leaves, kernel),
                        spine,
                        "{label} borrowed {name}"
                    );
                    assert_eq!(
                        merkle_root_and_mutation_identities(&identities, kernel),
                        spine,
                        "{label} identities {name}"
                    );
                    let mut bytes: Vec<[u8; 32]> =
                        leaves.iter().map(|leaf| *leaf.as_bytes()).collect();
                    assert_eq!(
                        compute_merkle_root_with(&mut bytes, kernel),
                        expected_root,
                        "{label} byte fold {name}"
                    );
                    assert_eq!(
                        compute_witness_merkle_root_with(&wtxids, kernel),
                        expected_witness_root,
                        "{label} witness fold {name}"
                    );
                    assert_eq!(
                        witness_merkle_root_identities(&identities, kernel),
                        expected_witness_root,
                        "{label} witness identities {name}"
                    );
                }
            }
        }
    }

    #[test]
    fn mutation_flags_distinguish_padding_from_real_duplicate_pairs() {
        let (a, b) = (txid(1), txid(2));
        let one_to_six: Vec<Txid> = (1u8..=6).map(txid).collect();
        let cases: [(Vec<Txid>, bool); 8] = [
            (vec![a, b, a], false),
            (vec![a, b, b, a], false),
            (vec![a, b, b], false),
            (vec![a, b, b, b], true),
            (one_to_six.clone(), false),
            ((1u8..=6).chain([5, 6]).map(txid).collect(), true),
            (vec![txid(0x2b); 3], true),
            (vec![txid(0x2b); 7], true),
        ];

        for (leaves, expected_mutated) in cases {
            let mut in_place = leaves.clone();
            let Some((root, mutated)) = merkle_root_and_mutation(&mut in_place) else {
                panic!("test Merkle tree must be nonempty");
            };
            assert_eq!(mutated, expected_mutated, "{leaves:?}");
            assert_eq!(
                merkle_root_spine(leaves.iter().copied()),
                Some((root, mutated))
            );
            assert_eq!(
                merkle_root_and_mutation_borrowed(&leaves),
                Some((root, mutated))
            );
            assert_eq!(Some(*root.as_bytes()), oracle_root(&leaves));
        }
        assert_eq!(
            oracle_root(&one_to_six),
            oracle_root(&(1u8..=6).chain([5, 6]).map(txid).collect::<Vec<_>>())
        );
    }

    #[test]
    fn header_merkle_verification_orders_root_before_mutation() {
        let empty = Block {
            header: header_with(Hash256::default()),
            txs: Vec::new(),
        };
        assert_eq!(
            verify_merkle_root_with_txids(&empty, &[]),
            Err(ConsensusError::MerkleRoot)
        );

        let wrong = Block {
            header: header_with(Hash256::from_le_bytes(&[0xff; 32])),
            txs: Vec::new(),
        };
        for leaf_count in 1..=9usize {
            let leaves = txids(leaf_count);
            let Some((root, mutated)) = merkle_root_and_mutation_borrowed(&leaves) else {
                panic!("merkle root over a non-empty leaf set");
            };
            let matching = Block {
                header: header_with(root.into()),
                txs: Vec::new(),
            };
            assert_eq!(
                verify_merkle_root_with_txids(&matching, &leaves),
                if mutated {
                    Err(ConsensusError::MerkleMutation)
                } else {
                    Ok(())
                },
                "leaf count {leaf_count}"
            );
            assert_eq!(
                verify_merkle_root_with_txids(&wrong, &leaves),
                Err(ConsensusError::MerkleRoot),
                "leaf count {leaf_count}"
            );
        }

        let duplicated = vec![txid(1), txid(1)];
        let Some((root, mutated)) = merkle_root_and_mutation_borrowed(&duplicated) else {
            panic!("merkle root over duplicated leaves");
        };
        assert!(mutated);
        let mutated_block = Block {
            header: header_with(root.into()),
            txs: Vec::new(),
        };
        assert_eq!(
            verify_merkle_root_with_txids(&mutated_block, &duplicated),
            Err(ConsensusError::MerkleMutation)
        );
        assert_eq!(
            verify_merkle_root_with_txids(&wrong, &duplicated),
            Err(ConsensusError::MerkleRoot),
            "wrong root must be reported before the duplicate mutation"
        );
        assert!(block_merkle_root_matches_txids(&mutated_block, &duplicated));
        assert!(!block_merkle_root_matches_txids(&wrong, &duplicated));
        assert!(!block_merkle_root_matches_txids(&empty, &[]));
    }

    #[test]
    fn is_coinbase_detects_null_prevout() {
        assert!(coinbase_tx().is_coinbase());
        assert!(!witness_spend_tx().is_coinbase());
        assert!(!spend_tx(1, Vec::new()).is_coinbase());
    }

    #[test]
    fn proven_image_rules_agree_with_full_rules_on_sigop_boundaries() {
        let context = BlockRuleContext {
            segwit_active: true,
        };
        for script_len in [19_999, 20_000, 20_001] {
            let mut coinbase = coinbase_tx();
            coinbase.outputs[0].script_pubkey =
                Script::from_bytes(vec![crate::script::opcode::OP_CHECKSIG; script_len]);
            let block = block_with_transactions(vec![coinbase]);
            let image = BlockImage::from_local(block);
            let facts = BlockFacts::from_image(&image);
            let legacy_sigop_cost = block_image_legacy_sigop_cost(&image);
            let full = verify_block_image_rules(&image, context, &facts);
            let proven =
                verify_block_image_rules_proven(&image, context, &facts, legacy_sigop_cost);
            assert_eq!(
                full, proven,
                "proven and full image rules must agree for {script_len} OP_CHECKSIG bytes"
            );
            if script_len == 20_001 {
                assert_eq!(
                    proven,
                    Err(ConsensusError::SigopsLimit {
                        cost: 80_004,
                        max: 80_000,
                    }),
                    "80,004 legacy sigop cost exceeds budget"
                );
            } else {
                assert_eq!(proven, Ok(()));
            }
        }
    }

    #[test]
    fn cached_witness_root_decides_the_image_commitment_like_a_recomputed_root() {
        let context = BlockRuleContext {
            segwit_active: true,
        };
        let reserved = vec![0u8; 32];
        let valid = compute_witness_commitment(&[coinbase_tx(), witness_spend_tx()], &reserved);
        let bogus = [0xff_u8; 32];
        let build = |commitment: [u8; 32]| -> BlockImage {
            let mut coinbase = coinbase_tx();
            coinbase.inputs[0].witness = Witness::from_stack(vec![reserved.clone()]);
            coinbase.outputs.push(commitment_output(commitment));
            BlockImage::from_local(block_with_transactions(vec![coinbase, witness_spend_tx()]))
        };

        for (commitment, expected) in [
            (valid, Ok(())),
            (bogus, Err(ConsensusError::WitnessCommitment)),
        ] {
            let image = build(commitment);
            let cached = BlockFacts::from_image(&image).with_witness_merkle_root();
            let recomputed = BlockFacts::from_image(&image);
            assert!(cached.witness_merkle_root().is_some());
            assert!(recomputed.witness_merkle_root().is_none());
            let legacy = block_image_legacy_sigop_cost(&image);
            assert_eq!(
                verify_block_image_rules_proven(&image, context, &cached, legacy),
                expected
            );
            assert_eq!(
                verify_block_image_rules_proven(&image, context, &recomputed, legacy),
                expected
            );
        }
    }
}
