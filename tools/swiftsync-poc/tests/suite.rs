#![expect(clippy::expect_used, reason = "test assertions")]

use std::fmt::Write as _;

use bitcoin::{Amount, ScriptBuf, TxOut};

use bitcoin_rs_consensus::primitives::layout::ParsedBlock;
use bitcoin_rs_consensus::primitives::{self as consensus, Network, OutPoint, Txid};
use bitcoin_rs_consensus::{BlockFacts, ConsensusError, compute_merkle_root};
use swiftsync_poc::aggregate::{Aggregate, Salt};
use swiftsync_poc::archive::Archive;
use swiftsync_poc::artifact::{
    self, Artifacts, BlockUndo, Chunk, ChunkWriter, HintCoin, Manifest, Mode,
};
use swiftsync_poc::chain::{
    self, Chain, ChainBuilder, ChainSpec, Spend, coinbase_script, replay_final_set,
};
use swiftsync_poc::fold::{Fold, SyncOptions, sync};
use swiftsync_poc::hinted::{self, Order};
use swiftsync_poc::hints::{HintSet, compare};
use swiftsync_poc::produce;
use swiftsync_poc::{Error, reconstruct};

const REGTEST_GENESIS: &str = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206";
const PINNED_TIP: &str = "20e1a1db4449918afc8351066331d752e9d75fdfb90b48c82c6b17cb1011dde9";
const PINNED_MUHASH: &str = "67865891c51a3b035d5d5867fb018b8ebd98ea1f8aa91521e09a664f47ebde11";
const PINNED_TRANSACTIONS: u64 = 5622;
const PINNED_FINAL_COINS: usize = 1979;
const PINNED_CREATED: u64 = 7408;
const PINNED_SPENT: u64 = 5429;

fn short_spec(blocks: u32) -> ChainSpec {
    ChainSpec {
        seed: 0x5eed_0fb1_7c01_d5a3,
        blocks,
    }
}

fn build(blocks: u32) -> Chain {
    let chain = chain::build(short_spec(blocks)).expect("fixture chain builds");
    chain.validate().expect("fixture chain validates");
    chain
}

fn hints_for(chain: &Chain) -> HintSet {
    HintSet::from_chain(chain)
}

fn fold_all(chain: &Chain, hints: &HintSet) -> Result<swiftsync_poc::fold::SyncReport, Error> {
    sync(chain, hints, &SyncOptions::default())
}

#[test]
fn pinned_chain_is_the_regtest_genesis_plus_two_thousand_seeded_blocks() {
    let chain = chain::build(ChainSpec::pinned()).expect("pinned chain builds");
    chain.validate().expect("pinned chain validates");
    assert_eq!(
        chain.blocks[0].hash().to_string(),
        REGTEST_GENESIS,
        "block zero must be the reference regtest genesis, not a synthesized header"
    );
    assert_eq!(chain.height(), 2000, "genesis plus 2,000 seeded blocks");
    assert_eq!(
        chain.transaction_count(),
        PINNED_TRANSACTIONS,
        "recorded transaction count of the seeded fixture"
    );
    assert_eq!(
        chain.tip().to_string(),
        PINNED_TIP,
        "the fixed seed must reproduce the recorded tip"
    );
    assert_eq!(
        chain.final_set.len(),
        PINNED_FINAL_COINS,
        "recorded count of coins left unspent at the tip"
    );
    let oracle = reconstruct(&chain, None).expect("reconstruction runs");
    assert_eq!(
        oracle.muhash.to_string_be(),
        PINNED_MUHASH,
        "bitcoin-rs gettxoutsetinfo muhash of the fixture final set"
    );
}

#[test]
fn chain_file_round_trip_preserves_blocks_undo_and_final_set() {
    let chain = build(300);
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("chain.txt");
    chain.write(&path).expect("chain file writes");
    let loaded = Chain::read(&path).expect("chain file reads");
    assert_eq!(loaded.blocks.len(), chain.blocks.len(), "block count");
    assert_eq!(
        loaded.tip(),
        chain.tip(),
        "tip after a chain file round trip"
    );
    for (written, read) in chain.blocks.iter().zip(&loaded.blocks) {
        assert_eq!(
            read.undo, written.undo,
            "undo data at height {} survives the text codec",
            written.height
        );
        assert_eq!(
            read.block, written.block,
            "block bytes at height {} survive the text codec",
            written.height
        );
    }
    assert_eq!(
        loaded.final_set, chain.final_set,
        "final set recomputed from the codec equals the builder's live set"
    );
    assert_eq!(
        replay_final_set(&loaded.blocks).expect("replay"),
        chain.final_set,
        "independent replay of the decoded blocks equals the builder's live set"
    );
}

#[test]
fn a_declared_block_count_above_the_file_is_refused_without_reserving_it() {
    let text = "swiftsync-chain 1\nseed 00\nblocks 18446744073709551615\n";
    let error = Chain::parse(text).expect_err("a count without blocks must be refused");
    assert!(
        matches!(error, Error::ChainFormat { line: 3, .. }),
        "oracle is the chain file grammar: the declared count must equal the carried \
         blocks; got {error}"
    );
}

#[test]
fn fold_of_created_minus_spent_equals_the_reconstruction_muhash() {
    let chain = chain::build(ChainSpec::pinned()).expect("pinned chain builds");
    let hints = hints_for(&chain);
    let report = fold_all(&chain, &hints).expect("honest chain and hints zero the aggregate");
    let reconstruction = reconstruct(&chain, None).expect("reconstruction runs");
    assert_eq!(
        report.created, PINNED_CREATED,
        "recorded created-output count of the fixture"
    );
    assert_eq!(
        report.spent, PINNED_SPENT,
        "recorded spent-output count of the fixture"
    );
    assert_eq!(
        usize::try_from(report.hint_coins).expect("hint count fits in usize"),
        PINNED_FINAL_COINS,
        "hint size equals the final coin count"
    );
    assert_eq!(
        report.folded_muhash, reconstruction.muhash,
        "the folded created-minus-spent MuHash must equal the gettxoutsetinfo scan"
    );
    assert_eq!(
        reconstruction.coins_written, report.created,
        "the reconstruction writes one coin per created output"
    );
    assert_eq!(
        reconstruction.undo_entries, report.spent,
        "the reconstruction resolves one prevout per spent output"
    );
    assert_eq!(
        reconstruction.prevout_reads, report.spent,
        "prevout reads equal resolved spends on a chain without same-block spends"
    );
}

#[test]
fn hinted_set_equals_the_reconstructed_final_set() {
    let chain = build(300);
    let hints = hints_for(&chain);
    let loaded = HintSet::decode(&hints.encode()).expect("hints codec round trips");
    assert_eq!(loaded, hints, "hints text codec is lossless");
    let diff = compare(&loaded, &chain.final_set);
    assert!(
        diff.is_empty(),
        "hint set built from the final set must differ in no coin: {diff:?}"
    );
    let reconstruction = reconstruct(&chain, None).expect("reconstruction runs");
    assert_eq!(
        u64::try_from(hints.coins.len()).expect("coin count fits in u64"),
        reconstruction.coins,
        "hint size equals the production UTXO-set size"
    );
}

#[test]
fn wrong_hint_value_breaks_the_identity() {
    let chain = build(300);
    let mut hints = hints_for(&chain);
    let outpoint = *hints.coins.keys().next().expect("hints are not empty");
    let coin = hints.coins.get_mut(&outpoint).expect("present");
    coin.txout.value += bitcoin::Amount::from_sat(1);
    let error = fold_all(&chain, &hints).expect_err("a shifted value must not zero");
    assert!(
        matches!(error, Error::AggregateNotZero { .. }),
        "the aggregate is the only signal a node has; got {error}"
    );
    assert_eq!(
        compare(&hints, &chain.final_set).mismatched,
        1,
        "the reconstruction control sees exactly one mismatched coin"
    );
}

#[test]
fn missing_hint_breaks_the_identity() {
    let chain = build(300);
    let mut hints = hints_for(&chain);
    let outpoint = *hints.coins.keys().next().expect("hints are not empty");
    hints.coins.remove(&outpoint);
    let error = fold_all(&chain, &hints).expect_err("an incomplete hint must not zero");
    assert!(
        matches!(error, Error::AggregateNotZero { .. }),
        "an omitted coin leaves its created element uncancelled; got {error}"
    );
    assert_eq!(
        compare(&hints, &chain.final_set).missing,
        1,
        "the reconstruction control sees exactly one missing coin"
    );
}

#[test]
fn extra_hint_breaks_the_identity() {
    let chain = build(300);
    let mut hints = hints_for(&chain);
    let spent = chain
        .blocks
        .iter()
        .find(|block| !block.undo.is_empty())
        .and_then(|block| block.undo.first())
        .expect("the fixture spends at least one coin");
    hints.coins.insert(spent.outpoint, spent.coin.clone());
    let error = fold_all(&chain, &hints).expect_err("an extra hint must not zero");
    assert!(
        matches!(error, Error::AggregateNotZero { .. }),
        "an invented coin over-cancels the aggregate; got {error}"
    );
    assert_eq!(
        compare(&hints, &chain.final_set).extra,
        1,
        "the reconstruction control sees exactly one extra coin"
    );
}

#[test]
fn mismatched_undo_data_breaks_the_identity() {
    let mut chain = build(300);
    let mut blocked = false;
    for block in &mut chain.blocks {
        let Some(entry) = block.undo.first_mut() else {
            continue;
        };
        entry.coin.txout.value += bitcoin::Amount::from_sat(1);
        blocked = true;
        break;
    }
    assert!(blocked, "the fixture spends at least one coin");
    let hints = hints_for(&chain);
    let error = fold_all(&chain, &hints).expect_err("a wrong undo payload must not zero");
    assert!(
        matches!(error, Error::AggregateNotZero { .. }),
        "the aggregate removes a different element than the block created; got {error}"
    );
    let validation = chain
        .validate()
        .expect_err("the structural undo check refuses it");
    assert!(
        matches!(validation, Error::UndoMismatch { .. }),
        "undo parity is the validator's check, not the aggregate's; got {validation}"
    );
}

#[test]
fn duplicate_outpoint_at_two_heights_breaks_the_identity() {
    let duplicate_script = b"\x04duplicate-outpoint\x00";
    let mut builder = ChainBuilder::new(0xb1_3000_0000_0001);
    builder
        .append_with_coinbase(duplicate_script, Vec::new())
        .expect("height 1");
    for _ in 0..100 {
        let next = builder.height().saturating_add(1);
        let script = coinbase_script(next, 7);
        builder
            .append_with_coinbase(&script, Vec::new())
            .expect("coinbase-only block");
    }
    builder
        .append_with_coinbase(duplicate_script, Vec::new())
        .expect("height 102");
    let chain = builder.finish();
    let validation = chain
        .validate()
        .expect_err("BIP30 refuses a txid that still has unspent outputs");
    assert!(
        matches!(
            validation,
            Error::InvalidBlock {
                check: "duplicate txid",
                ..
            }
        ),
        "the consensus rule is the primary guard; got {validation}"
    );
    let hints = hints_for(&chain);
    let error = fold_all(&chain, &hints).expect_err("the aggregate must not zero");
    assert!(
        matches!(error, Error::AggregateNotZero { .. }),
        "both creations differ in the preimage, so the overwritten coin stays in the numerator; got {error}"
    );
}

#[test]
fn invalid_proof_of_work_is_rejected_by_validation_and_missed_by_the_aggregate() {
    let mut chain = build(300);
    let last = chain.blocks.last_mut().expect("chain has blocks");
    let target = bitcoin::Target::from_compact(last.block.header.bits);
    let mut attempts = 0_u32;
    while last.block.header.validate_pow(target).is_ok() {
        last.block.header.nonce = last.block.header.nonce.wrapping_add(1);
        attempts = attempts.saturating_add(1);
        assert!(attempts < 64, "the regtest target is too easy to miss");
    }
    let validation = chain
        .validate()
        .expect_err("a regenerated nonce must not satisfy proof of work");
    assert!(
        matches!(
            validation,
            Error::InvalidBlock {
                check: "proof of work",
                ..
            }
        ),
        "the structural check owns proof of work; got {validation}"
    );
    let hints = hints_for(&chain);
    fold_all(&chain, &hints).expect(
        "the aggregate still zeros: only the structural validator can reject a forged header",
    );
}

#[test]
fn interrupted_fold_resumes_from_the_checkpoint_without_recounting() {
    let chain = build(300);
    let hints = hints_for(&chain);
    let total_body_bytes: u64 = chain
        .blocks
        .iter()
        .map(|block| u64::from(block.wire_len))
        .sum();
    let dir = tempfile::tempdir().expect("tempdir");
    let checkpoint = dir.path().join("checkpoint");
    let crashing = SyncOptions {
        checkpoint: Some(&checkpoint),
        checkpoint_every: 100,
        simulate_crash_after: Some(150),
    };
    let crash =
        sync(&chain, &hints, &crashing).expect_err("the simulated crash interrupts the fold");
    assert!(
        matches!(crash, Error::SimulatedCrash { folded: 150 }),
        "the crash lands after 150 folded blocks; got {crash}"
    );
    assert!(
        checkpoint.exists(),
        "the last interval checkpoint survives the crash"
    );
    let resumed = sync(
        &chain,
        &hints,
        &SyncOptions {
            checkpoint: Some(&checkpoint),
            checkpoint_every: 100,
            simulate_crash_after: None,
        },
    )
    .expect("the resumed run completes");
    assert_eq!(
        resumed.resumed_from, 100,
        "resume starts at the last checkpoint"
    );
    assert_eq!(
        resumed.folded, 301,
        "the resumed run folds every block once"
    );
    assert!(
        resumed.body_bytes < total_body_bytes,
        "resume must not re-pay the folded prefix: {} of {total_body_bytes} body bytes",
        resumed.body_bytes
    );
    assert_eq!(
        resumed.folded_muhash,
        fold_all(&chain, &hints).expect("single pass").folded_muhash,
        "a resumed fold must equal a single-pass fold"
    );
    assert!(
        !checkpoint.exists(),
        "a completed run removes its progress checkpoint"
    );
}

#[test]
fn reorg_inside_the_range_needs_a_rewind_and_then_zeros() {
    let branch_a = build(400);
    let mut fork = ChainBuilder::from_prefix(&branch_a, 200, 0xf02c_0000_0001)
        .expect("fork builder starts from a validated prefix");
    for _ in 0..200 {
        fork.append_random().expect("fork block");
    }
    let branch_b = fork.finish();
    branch_b.validate().expect("the fork validates on its own");

    let mut fold = Fold::new();
    for carried in branch_a.blocks.iter().take(251) {
        fold.fold_block(carried).expect("fold branch A prefix");
    }
    let error = fold
        .fold_block(&branch_b.blocks[251])
        .expect_err("a foreign parent is not silently folded");
    assert!(
        matches!(error, Error::ReorgDetected { height: 251, .. }),
        "the fold refuses a branch it did not follow; got {error}"
    );
    fold.rewind_to(201, &branch_a)
        .expect("rewind to the fork point");
    for carried in branch_b.blocks.iter().skip(201) {
        fold.fold_block(carried).expect("fold branch B");
    }
    let hints_b = hints_for(&branch_b);
    let report = fold
        .finish(&hints_b)
        .expect("the aggregate zeros after a correct rewind");
    assert_eq!(report.folded, 401, "the fold covers the whole new branch");
    let control = fold_all(&branch_b, &hints_b).expect("single-pass control");
    assert_eq!(
        report.folded_muhash, control.folded_muhash,
        "rewind plus re-fold must equal a single pass over the surviving branch"
    );
}

#[test]
fn a_merkle_root_mismatch_is_rejected_by_validation() {
    let mut chain = build(300);
    let block = &mut chain.blocks[100];
    block.block.txdata[0].output[0].value = Amount::from_sat(1);
    let error = chain
        .validate()
        .expect_err("a changed coinbase output leaves the header root stale");
    assert!(
        matches!(
            error,
            Error::InvalidBlock {
                check: "merkle root",
                ..
            }
        ),
        "the structural check owns the root; got {error}"
    );
}

#[test]
fn hints_with_a_repeated_outpoint_are_refused() {
    let chain = build(300);
    let text = hints_for(&chain).encode();
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let duplicate = lines[3].clone();
    lines.push(duplicate);
    let error = HintSet::decode(&lines.join("\n")).expect_err("a repeated outpoint is refused");
    assert!(
        matches!(error, Error::HintDuplicate { .. }),
        "the codec refuses a hint that would double-count a coin; got {error}"
    );
}

#[test]
fn hints_for_another_height_are_refused() {
    let chain = build(300);
    let mut hints = hints_for(&chain);
    hints.height = 400;
    let error = fold_all(&chain, &hints).expect_err("a hint for another tip is refused");
    assert!(
        matches!(error, Error::HintHeight { .. }),
        "a hint that names a different target cannot be checked; got {error}"
    );
}

#[test]
fn an_immature_coinbase_spend_is_rejected() {
    let mut builder = ChainBuilder::new(0x0000_c0ff_ee00_0001);
    builder
        .append_with_coinbase(b"\x04one\x00", Vec::new())
        .expect("height 1");
    let coinbase_coin = *builder
        .live()
        .keys()
        .next()
        .expect("the height 1 coinbase is the only coin");
    let spend = Spend::new(
        vec![coinbase_coin],
        vec![TxOut {
            value: Amount::from_sat(1),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    );
    builder
        .append_with_coinbase(b"\x04two\x00", vec![spend])
        .expect("the builder never checks maturity");
    let chain = builder.finish();
    let error = chain
        .validate()
        .expect_err("spending a coinbase with zero confirmations is invalid");
    assert!(
        matches!(
            error,
            Error::InvalidBlock {
                check: "coinbase maturity",
                height: 2,
            }
        ),
        "maturity is the validator's rule; got {error}"
    );
}

#[test]
fn a_transaction_spending_one_outpoint_twice_is_rejected() {
    let mut builder = ChainBuilder::new(0x0000_d0b1_0000_0001);
    builder
        .append_with_coinbase(b"\x04one\x00", Vec::new())
        .expect("height 1");
    for _ in 2..=101 {
        let next = builder.height().saturating_add(1);
        let script = coinbase_script(next, 3);
        builder
            .append_with_coinbase(&script, Vec::new())
            .expect("coinbase-only block");
    }
    let mature_coin = *builder
        .live()
        .iter()
        .find(|(_, coin)| coin.height == 1)
        .map(|(outpoint, _)| outpoint)
        .expect("the height 1 coinbase matured unspent");
    let spend = Spend::new(
        vec![mature_coin, mature_coin],
        vec![TxOut {
            value: Amount::from_sat(50_0000_0000),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }],
    );
    builder
        .append_with_coinbase(b"\x04two\x00", vec![spend])
        .expect("the builder never deduplicates inputs");
    let chain = builder.finish();
    let error = chain
        .validate()
        .expect_err("one outpoint cannot fund two inputs of the same transaction");
    assert!(
        matches!(
            error,
            Error::InvalidBlock {
                check: "duplicate input",
                height: 102,
            }
        ),
        "duplicate inputs are the validator's rule; got {error}"
    );
}

fn hint_coin(height: u32, coinbase: bool, value: u64) -> HintCoin {
    HintCoin {
        height,
        coinbase,
        txout: consensus::TxOut {
            value: consensus::Amount::from_sat(value),
            script_pubkey: consensus::Script::from_bytes(vec![0x51]),
        },
    }
}

fn outpoint(byte: u8, vout: u32) -> OutPoint {
    OutPoint::new(
        Txid::from(consensus::Hash256::from_le_bytes(&[byte; 32])),
        vout,
    )
}

#[test]
fn hint_aggregate_is_zero_only_when_the_spent_multiset_equals_the_created_multiset() {
    let salt = Salt::new([7; 32]);
    let first = salt.element(&outpoint(1, 0), &hint_coin(5, true, 50));
    let second = salt.element(&outpoint(2, 1), &hint_coin(6, false, 20));
    let third = salt.element(&outpoint(3, 0), &hint_coin(7, false, 30));
    let mut balanced = Aggregate::ZERO;
    for created in [&first, &second, &third] {
        balanced.add(created);
    }
    for spent in [&third, &first, &second] {
        balanced.subtract(spent);
    }
    assert!(balanced.is_zero(), "the same multiset in any order cancels");

    let mut double_spend = Aggregate::ZERO;
    for created in [&first, &second, &third] {
        double_spend.add(created);
    }
    for spent in [&first, &first, &second] {
        double_spend.subtract(spent);
    }
    assert!(
        !double_spend.is_zero(),
        "spending one coin twice must not cancel"
    );

    let mut script = hint_coin(5, true, 50);
    script.txout.script_pubkey = consensus::Script::from_bytes(vec![0x00]);
    for (changed, what) in [
        (hint_coin(6, true, 50), "creation height"),
        (hint_coin(5, false, 50), "coinbase flag"),
        (hint_coin(5, true, 51), "value"),
        (script, "carried script"),
    ] {
        let mut edited = Aggregate::ZERO;
        edited.add(&first);
        edited.subtract(&salt.element(&outpoint(1, 0), &changed));
        assert!(!edited.is_zero(), "the {what} is part of the element");
    }
}

#[test]
fn assumevalid_coins_carry_exactly_the_prevout_scripts_core_counts_sigops_from() {
    let p2sh = [vec![0xa9, 0x14], vec![1; 20], vec![0x87]].concat();
    let p2wpkh = [vec![0x00, 0x14], vec![2; 20]].concat();
    let p2wsh = [vec![0x00, 0x20], vec![3; 32]].concat();
    let p2tr = [vec![0x51, 0x20], vec![4; 32]].concat();
    let p2pkh = [vec![0x76, 0xa9, 0x14], vec![5; 20], vec![0x88, 0xac]].concat();
    let bare_multisig = [vec![0x51, 0x21], vec![6; 33], vec![0x51, 0xae]].concat();
    for (script, kept) in [
        (p2sh, true),
        (p2wpkh, true),
        (p2wsh, true),
        (p2tr, true),
        (p2pkh, false),
        (bare_multisig, false),
        (vec![0x51], false),
    ] {
        let txout = consensus::TxOut {
            value: consensus::Amount::from_sat(7),
            script_pubkey: consensus::Script::from_bytes(script.clone()),
        };
        assert_eq!(
            Mode::Full.carried(&txout),
            txout,
            "full mode keeps every script"
        );
        let carried = Mode::AssumeValid.carried(&txout);
        assert_eq!(carried.value, txout.value);
        assert_eq!(
            carried.script_pubkey.as_bytes(),
            if kept { script.as_slice() } else { &[] },
            "tx_verify.cpp:150-159 reads a prevout script only to find P2SH or a witness program: {script:02x?}"
        );
    }
}

#[test]
fn median_time_past_matches_core_get_median_time_past() {
    let times = [10, 50, 20, 40, 30, 70, 60, 90, 80, 110, 100, 5, 200];
    let mtp = produce::median_time_pasts(&times);
    assert_eq!(mtp[0], 10, "one block: its own time");
    assert_eq!(
        mtp[1], 50,
        "two blocks: Core takes the upper median, index len/2"
    );
    assert_eq!(mtp[2], 20);
    assert_eq!(mtp[10], 60, "eleven blocks 10..=110 sorted, sixth is 60");
    assert_eq!(mtp[11], 60, "window 50..5 drops the first time");
    assert_eq!(mtp[12], 70, "window 20..200");
}

fn reference_block(height: u32) -> consensus::Block {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(format!("../../testdata/consensus/blocks/{height}.bin"));
    let bytes = std::fs::read(path).expect("reference block reads");
    consensus::deserialize::<consensus::Block>(&bytes).expect("reference block decodes")
}

fn block_rules(height: u32, block: &consensus::Block) -> Result<(), Error> {
    let bytes = consensus::consensus_bytes(block);
    let parsed = ParsedBlock::parse_exact(&bytes).expect("block layout");
    let facts = BlockFacts::from_parsed(&parsed);
    hinted::check_version(Network::Mainnet, height, block.header.version)?;
    hinted::check_block_rules(Network::Mainnet, height, block, &facts)
}

fn remerkle(block: &mut consensus::Block) {
    let mut leaves: Vec<[u8; 32]> = block.txids().iter().map(|txid| *txid.as_bytes()).collect();
    let root = compute_merkle_root(&mut leaves).expect("block has transactions");
    block.header.merkle_root = consensus::Hash256::from_le_bytes(&root);
}

#[test]
fn mainnet_blocks_above_bip34_pass_the_block_rules_core_accepted() {
    for height in [
        173_818, 363_731, 481_823, 481_824, 624_455, 709_632, 800_000, 880_000,
    ] {
        let block = reference_block(height);
        block_rules(height, &block).unwrap_or_else(|error| {
            panic!("main-chain block {height} is valid in Core 31.1: {error}")
        });
    }
}

#[test]
fn bip34_reads_the_core_height_push_and_rejects_a_wrong_height() {
    let mut block = reference_block(481_824);
    let script_sig = block.txs[0].inputs[0].script_sig.as_bytes().to_vec();
    assert_eq!(
        script_sig[..4],
        [0x03, 0x20, 0x5a, 0x07],
        "Core CScript() << 481824: a 3-byte little-endian CScriptNum push"
    );
    let mut wrong = script_sig;
    wrong[1] = 0x21;
    block.txs[0].inputs[0].script_sig = consensus::Script::from_bytes(wrong);
    remerkle(&mut block);
    assert!(
        matches!(
            block_rules(481_824, &block),
            Err(Error::Consensus {
                height: 481_824,
                source: ConsensusError::Bip { bip: "BIP34", .. }
            })
        ),
        "Core bad-cb-height"
    );
    let before = reference_block(173_818);
    let mut unchecked = before;
    unchecked.txs[0].inputs[0].script_sig = consensus::Script::from_bytes(vec![0x04, 1, 2, 3, 4]);
    remerkle(&mut unchecked);
    assert!(
        block_rules(173_818, &unchecked).is_ok(),
        "below BIP34Height 227931 Core does not read the coinbase height"
    );
}

#[test]
fn block_versions_below_the_buried_deployment_floor_are_rejected() {
    for (height, version, required) in [(363_731, 2, 3), (481_824, 3, 4), (227_931, 1, 2)] {
        assert!(
            matches!(
                hinted::check_version(Network::Mainnet, height, version),
                Err(Error::BadVersion { required: found, .. }) if found == required
            ),
            "Core bad-version(0x{version:08x}) at {height}"
        );
    }
    assert!(hinted::check_version(Network::Mainnet, 227_930, 1).is_ok());
    assert!(hinted::check_version(Network::Mainnet, 388_380, 3).is_ok());
}

#[test]
fn a_witness_edit_without_a_new_commitment_is_rejected() {
    let mut block = reference_block(481_824);
    let (index, _) = block
        .txs
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, tx)| tx.has_witness())
        .expect("the first segwit block has a witness spend");
    let input = block.txs[index]
        .inputs
        .iter_mut()
        .find(|input| !input.witness.is_empty())
        .expect("witness input");
    let mut items: Vec<Vec<u8>> = input.witness.iter().map(<[u8]>::to_vec).collect();
    items[0][4] ^= 1;
    input.witness = consensus::Witness::from_stack(items);
    assert_eq!(
        block.txids(),
        reference_block(481_824).txids(),
        "a witness edit leaves every txid and the merkle root alone"
    );
    assert!(
        matches!(block_rules(481_824, &block), Err(Error::Consensus { .. })),
        "Core bad-witness-merkle-match"
    );
}

fn mainnet_prefix_archive(directory: &std::path::Path) -> Archive {
    let mut bytes = Vec::new();
    for height in [0, 1] {
        let block = consensus::consensus_bytes(&reference_block(height));
        bytes.extend_from_slice(&Network::Mainnet.magic());
        bytes.extend_from_slice(
            &u32::try_from(block.len())
                .expect("block length fits")
                .to_le_bytes(),
        );
        bytes.extend_from_slice(&block);
    }
    let path = directory.join("prefix.archive.bin");
    std::fs::write(&path, bytes).expect("archive writes");
    Archive::read(&path, Network::Mainnet).expect("archive frames parse")
}

#[test]
fn mainnet_blocks_zero_and_one_validate_out_of_order_with_produced_hints() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let archive = mainnet_prefix_archive(directory.path());
    let out = directory.path().join("artifacts");
    let produced = produce::produce(&archive, Network::Mainnet, Mode::Full, 1, &out)
        .expect("artifacts produce");
    let artifacts = Artifacts::load(&out, &[produced.manifest]).expect("pinned artifacts load");
    let report = hinted::validate(
        &archive,
        &artifacts,
        Salt::new([9; 32]),
        Network::Mainnet,
        Order::Stride,
    )
    .expect("the prefix validates");
    assert_eq!(report.blocks, 2);
    assert_eq!(
        report.stats.utxo_count, 1,
        "Core never adds the genesis output, so only the block 1 coinbase is unspent"
    );
    assert_eq!(
        report.stats.total_amount, 5_000_000_000,
        "the height 1 subsidy"
    );
}

#[test]
fn an_unpinned_manifest_is_refused() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let archive = mainnet_prefix_archive(directory.path());
    let out = directory.path().join("artifacts");
    produce::produce(&archive, Network::Mainnet, Mode::Full, 1, &out).expect("artifacts produce");
    assert!(matches!(
        Artifacts::load(&out, &[[0; 32]]),
        Err(Error::ManifestNotPinned { .. })
    ));
}

#[test]
fn an_overwrite_record_outside_a_bip30_exception_is_rejected() {
    let directory = tempfile::tempdir().expect("temporary directory");
    let archive = mainnet_prefix_archive(directory.path());
    let out = directory.path().join("artifacts");
    produce::produce(&archive, Network::Mainnet, Mode::Full, 2, &out).expect("artifacts produce");
    let txid = reference_block(1).txids()[0];
    let path = out.join(artifact::chunk_file(0));
    rewrite_chunk(&path, |height, undo| {
        if height == 1 {
            undo.overwritten = vec![(OutPoint::new(txid, 0), hint_coin(0, true, 5_000_000_000))];
        }
    });
    let manifest = reseal(&out);
    let artifacts = Artifacts::load(&out, &[manifest]).expect("resealed artifacts load");
    assert!(matches!(
        hinted::validate(
            &archive,
            &artifacts,
            Salt::new([9; 32]),
            Network::Mainnet,
            Order::Forward
        ),
        Err(Error::Overwrite { height: 1 })
    ));
}

fn rewrite_chunk(path: &std::path::Path, mut edit: impl FnMut(u32, &mut BlockUndo)) {
    let bytes = std::fs::read(path).expect("chunk reads");
    let chunk = Chunk::parse(bytes, path).expect("chunk parses");
    let mut writer = ChunkWriter::new(chunk.mode(), chunk.first_height());
    for local in 0..chunk.blocks() {
        let (start, count) = chunk.outputs(local).expect("block outputs");
        let mut undo = chunk.block_undo(local).expect("block undo");
        let height = chunk.first_height() + u32::try_from(local).expect("local fits");
        edit(height, &mut undo);
        writer.push(count, &undo);
        for index in start..start + u64::from(count) {
            if chunk.is_unspent(index) {
                writer.set_unspent(index);
            }
        }
    }
    std::fs::write(
        path,
        writer.encode().expect("chunk encodes"),
    )
    .expect("chunk writes");
}

#[test]
fn chunk_encoding_refuses_an_unspent_index_beyond_its_outputs() {
    let mut writer = ChunkWriter::new(Mode::Full, 0);
    writer.push(2, &BlockUndo::default());
    writer.set_unspent(99);
    assert!(
        matches!(
            writer.encode(),
            Err(Error::UnspentBeyondChunk {
                index: 99,
                outputs: 2,
                ..
            })
        ),
        "a bad hint is an error, not a valid chunk"
    );
}

#[test]
fn chunk_script_lengths_round_trip_at_the_one_byte_boundary_and_refuse_a_long_form_below_it() {
    let coin = |len: usize| HintCoin {
        height: 7,
        coinbase: false,
        txout: consensus::TxOut {
            value: consensus::Amount::from_sat(1),
            script_pubkey: consensus::Script::from_bytes(vec![0x51; len]),
        },
    };
    let undo = BlockUndo {
        spent: [0, 1, 254, 255, 256, 10_000]
            .into_iter()
            .map(coin)
            .collect(),
        overwritten: Vec::new(),
    };
    let mut writer = ChunkWriter::new(Mode::Full, 0);
    writer.push(0, &undo);
    let path = std::path::Path::new("round-trip.bin");
    let chunk = Chunk::parse(writer.encode().expect("chunk encodes"), path).expect("chunk parses");
    assert_eq!(chunk.block_undo(0).expect("undo"), undo);

    let mut record = Vec::new();
    record.extend_from_slice(&1_u32.to_le_bytes());
    record.extend_from_slice(&coin(1).code().to_le_bytes());
    record.extend_from_slice(&1_u64.to_le_bytes());
    record.push(0xff);
    record.extend_from_slice(&1_u32.to_le_bytes());
    record.push(0x51);
    record.extend_from_slice(&0_u32.to_le_bytes());
    let mut empty = ChunkWriter::new(Mode::Full, 0);
    empty.push(0, &BlockUndo::default());
    let mut bytes = empty.encode().expect("chunk encodes");
    bytes.truncate(bytes.len() - 12);
    bytes.extend_from_slice(&u32::try_from(record.len()).expect("len").to_le_bytes());
    bytes.extend_from_slice(&record);
    let chunk = Chunk::parse(bytes, path).expect("frame parses");
    assert!(
        matches!(chunk.block_undo(0), Err(Error::FileFormat { .. })),
        "a long-form length below 255 is not the canonical encoding"
    );
}

fn flip_hint(path: &std::path::Path, index: u64) {
    let bytes = std::fs::read(path).expect("chunk reads");
    let chunk = Chunk::parse(bytes, path).expect("chunk parses");
    let mut writer = ChunkWriter::new(chunk.mode(), chunk.first_height());
    for local in 0..chunk.blocks() {
        let (start, count) = chunk.outputs(local).expect("block outputs");
        writer.push(count, &chunk.block_undo(local).expect("block undo"));
        for output in start..start + u64::from(count) {
            if chunk.is_unspent(output) != (output == index) {
                writer.set_unspent(output);
            }
        }
    }
    std::fs::write(
        path,
        writer.encode().expect("chunk encodes"),
    )
    .expect("chunk writes");
}

fn reseal(dir: &std::path::Path) -> artifact::Digest {
    let path = dir.join(artifact::MANIFEST_FILE);
    let manifest =
        Manifest::decode(&std::fs::read(&path).expect("manifest reads"), &path).expect("decodes");
    artifact::seal(dir, &manifest).expect("manifest seals")
}

const CORE_VERDICTS: &str = include_str!("../testdata/regtest/core-verdicts.txt");
const SHORT_VERDICTS: &str = include_str!("../testdata/regtest/core-verdicts-short.txt");

fn block_hex(block: &bitcoin::Block) -> String {
    consensus::hex::hex_encode(&bitcoin::consensus::encode::serialize(block))
}

fn block_digest(block: &bitcoin::Block) -> String {
    artifact::digest_hex(&artifact::digest(&bitcoin::consensus::encode::serialize(
        block,
    )))
}

#[test]
#[ignore = "writes the regtest fixture for testdata/regtest/core_verdicts.py"]
fn export_regtest_fixture_for_the_core_oracle() {
    let out = std::path::PathBuf::from(
        std::env::var("SWIFTSYNC_FIXTURE_OUT").expect("SWIFTSYNC_FIXTURE_OUT names a directory"),
    );
    let fixture = regtest::build();
    write_fixture(&out, &fixture.blocks, &fixture.variants);
}

#[test]
#[ignore = "writes the short regtest fixture for testdata/regtest/core_verdicts.py"]
fn export_short_fixture_for_the_core_oracle() {
    let out = std::path::PathBuf::from(
        std::env::var("SWIFTSYNC_FIXTURE_OUT").expect("SWIFTSYNC_FIXTURE_OUT names a directory"),
    );
    let fixture = short::build();
    write_fixture(&out, &fixture.blocks, &fixture.variants);
}

fn write_fixture(
    out: &std::path::Path,
    chain: &[bitcoin::Block],
    judged: &[(&'static str, u32, bitcoin::Block)],
) {
    std::fs::create_dir_all(out).expect("fixture directory");
    let mut blocks = String::new();
    for (height, block) in chain.iter().enumerate().skip(1) {
        writeln!(blocks, "{height} {}", block_hex(block)).expect("string write");
    }
    std::fs::write(out.join("blocks.txt"), blocks).expect("blocks write");
    let mut variants = String::new();
    for (name, height, block) in judged {
        let digest = block_digest(block);
        writeln!(variants, "{name} {height} {digest} {}", block_hex(block)).expect("string write");
    }
    std::fs::write(out.join("variants.txt"), variants).expect("variants write");
}

struct CoreVerdicts {
    tip: (u32, String),
    utxo: (u64, u64, String),
    mediantime: Vec<(u32, u32)>,
    variants: Vec<(String, u32, String, String)>,
}

fn core_verdicts() -> CoreVerdicts {
    parse_verdicts(CORE_VERDICTS)
}

fn parse_verdicts(text: &str) -> CoreVerdicts {
    let mut verdicts = CoreVerdicts {
        tip: (0, String::new()),
        utxo: (0, 0, String::new()),
        mediantime: Vec::new(),
        variants: Vec::new(),
    };
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split(' ').collect();
        let number = |index: usize| fields[index].parse::<u64>().expect("number field");
        match fields[0] {
            "tip" => {
                verdicts.tip = (
                    u32::try_from(number(1)).expect("height"),
                    fields[2].to_owned(),
                );
            }
            "utxo" => verdicts.utxo = (number(1), number(2), fields[3].to_owned()),
            "mediantime" => verdicts.mediantime.push((
                u32::try_from(number(1)).expect("height"),
                u32::try_from(number(2)).expect("time"),
            )),
            "variant" => verdicts.variants.push((
                fields[1].to_owned(),
                u32::try_from(number(2)).expect("height"),
                fields[3].to_owned(),
                fields[4..].join(" "),
            )),
            other => panic!("unknown verdict line {other}"),
        }
    }
    verdicts
}

fn regtest_archive(blocks: &[bitcoin::Block], directory: &std::path::Path) -> Archive {
    let mut bytes = Vec::new();
    for block in blocks {
        let block = bitcoin::consensus::encode::serialize(block);
        bytes.extend_from_slice(&Network::Regtest.magic());
        bytes.extend_from_slice(&u32::try_from(block.len()).expect("length").to_le_bytes());
        bytes.extend_from_slice(&block);
    }
    let path = directory.join("regtest.archive.bin");
    std::fs::write(&path, bytes).expect("archive writes");
    Archive::read(&path, Network::Regtest).expect("archive frames parse")
}

fn certify(
    blocks: &[bitcoin::Block],
    mode: Mode,
    chunk_blocks: u32,
) -> Result<hinted::Report, Error> {
    let directory = tempfile::tempdir().expect("temporary directory");
    let archive = regtest_archive(blocks, directory.path());
    let out = directory.path().join("artifacts");
    let produced = produce::produce(&archive, Network::Regtest, mode, chunk_blocks, &out)?;
    let artifacts = Artifacts::load(&out, &[produced.manifest])?;
    let report = hinted::validate(
        &archive,
        &artifacts,
        Salt::new([3; 32]),
        Network::Regtest,
        Order::Stride,
    )?;
    assert_eq!(
        produced.stats.muhash.finalize_hash(),
        report.stats.muhash.finalize_hash(),
        "{mode:?}: the producer's coin set is the validator's"
    );
    Ok(report)
}

fn regtest_fixture() -> &'static regtest::Fixture {
    static FIXTURE: std::sync::OnceLock<regtest::Fixture> = std::sync::OnceLock::new();
    FIXTURE.get_or_init(regtest::build)
}

#[test]
fn the_regtest_fixture_is_the_chain_core_judged() {
    let fixture = regtest_fixture();
    let verdicts = core_verdicts();
    let tip = fixture.blocks.last().expect("tip");
    assert_eq!(
        (regtest::TIP, tip.block_hash().to_string()),
        verdicts.tip,
        "the generator still builds the chain Core 31.1 accepted"
    );
    let judged: Vec<(String, u32, String)> = verdicts
        .variants
        .iter()
        .map(|(name, height, digest, _)| (name.clone(), *height, digest.clone()))
        .collect();
    let built: Vec<(String, u32, String)> = fixture
        .variants
        .iter()
        .map(|(name, height, block)| ((*name).to_owned(), *height, block_digest(block)))
        .collect();
    assert_eq!(built, judged, "every variant is the block Core judged");
}

#[test]
fn median_time_past_of_the_regtest_chain_equals_core_mediantime() {
    let fixture = regtest_fixture();
    let times: Vec<u32> = fixture
        .blocks
        .iter()
        .map(|block| block.header.time)
        .collect();
    let mtp = produce::median_time_pasts(&times);
    let verdicts = core_verdicts();
    assert_eq!(verdicts.mediantime.len(), 12);
    for (height, mediantime) in verdicts.mediantime {
        assert_eq!(
            mtp[usize::try_from(height).expect("height")],
            mediantime,
            "Core getblockheader mediantime at {height}"
        );
    }
}

#[test]
fn the_regtest_chain_above_every_activation_certifies_core_muhash_in_both_modes() {
    let fixture = regtest_fixture();
    let (txouts, total_amount, muhash) = core_verdicts().utxo;
    for mode in [Mode::Full, Mode::AssumeValid] {
        let report =
            certify(&fixture.blocks, mode, 200).expect("the Core-accepted chain validates");
        assert_eq!(report.chunks, 7);
        assert_eq!(report.stats.utxo_count, txouts, "{mode:?} txouts");
        assert_eq!(
            report.stats.total_amount, total_amount,
            "{mode:?} total_amount"
        );
        assert_eq!(
            report.stats.muhash.finalize_hash().to_string_be(),
            muhash,
            "{mode:?} Core gettxoutsetinfo muhash"
        );
        assert_eq!(report.lock_times, 1, "one time-based BIP68 input at 440");
    }
}

fn variant_chain(name: &str) -> (u32, Vec<bitcoin::Block>) {
    let fixture = regtest_fixture();
    let (_, height, block) = fixture
        .variants
        .iter()
        .find(|(candidate, _, _)| *candidate == name)
        .expect("named variant");
    let index = usize::try_from(*height).expect("height");
    let mut blocks = fixture.blocks[..index].to_vec();
    blocks.push(block.clone());
    (*height, blocks)
}

fn rule_of(error: &Error) -> String {
    match error {
        Error::BadVersion { required, .. } => format!("version>={required}"),
        Error::Consensus { source, .. } => match source {
            ConsensusError::Bip { bip, .. } => (*bip).to_owned(),
            ConsensusError::Script { .. } => "script".to_owned(),
            ConsensusError::BlockWeight { .. } => "weight".to_owned(),
            ConsensusError::UnexpectedWitness
            | ConsensusError::WitnessNonceSize
            | ConsensusError::WitnessCommitment => "witness".to_owned(),
            other => format!("{other:?}"),
        },
        other => format!("{other:?}"),
    }
}

#[test]
fn every_variant_core_rejects_is_rejected_by_the_rule_core_names() {
    let verdicts = core_verdicts();
    assert_eq!(verdicts.variants.len(), 16);
    for (name, height, _, core) in &verdicts.variants {
        let expected = match core.split(' ').next().expect("reason") {
            "bad-cb-height" => "BIP34",
            "bad-version(0x00000001)" => "version>=2",
            "bad-version(0x00000002)" => "version>=3",
            "bad-version(0x00000003)" => "version>=4",
            "bad-txns-nonfinal" if name.starts_with("bip68") => "BIP68",
            "bad-txns-nonfinal" => "BIP113",
            "bad-witness-merkle-match" | "unexpected-witness" => "witness",
            "bad-blk-weight" => "weight",
            reason if reason.contains("script-verify-flag-failed") => "script",
            reason => panic!("{name}: no rule mapped for Core reason {reason}"),
        };
        let (variant_height, blocks) = variant_chain(name);
        assert_eq!(variant_height, *height);
        let error = certify(&blocks, Mode::Full, 200)
            .err()
            .unwrap_or_else(|| panic!("{name}: Core says {core}, the validator accepted"));
        assert!(
            matches!(&error, Error::Consensus { height: at, .. } | Error::BadVersion { height: at, .. } if at == height),
            "{name}: rejected at the wrong height: {error}"
        );
        assert_eq!(
            rule_of(&error),
            expected,
            "{name}: Core says {core}; got {error}"
        );
    }
}

#[test]
fn assumevalid_mode_rejects_every_variant_except_the_script_only_ones() {
    for (name, _, _, core) in &core_verdicts().variants {
        let (_, blocks) = variant_chain(name);
        let result = certify(&blocks, Mode::AssumeValid, 200);
        if core.contains("script-verify-flag-failed") {
            assert!(result.is_ok(), "{name}: scripts are what assumevalid skips");
        } else {
            assert!(
                result.is_err(),
                "{name}: Core says {core}; assumevalid keeps this rule"
            );
        }
    }
}

fn regtest_artifacts(
    mode: Mode,
    chunk_blocks: u32,
) -> (tempfile::TempDir, Archive, std::path::PathBuf) {
    let directory = tempfile::tempdir().expect("temporary directory");
    let archive = regtest_archive(&regtest_fixture().blocks, directory.path());
    let out = directory.path().join("artifacts");
    produce::produce(&archive, Network::Regtest, mode, chunk_blocks, &out)
        .expect("artifacts produce");
    (directory, archive, out)
}

fn validate_pinned(
    archive: &Archive,
    out: &std::path::Path,
    pinned: artifact::Digest,
) -> Result<hinted::Report, Error> {
    let artifacts = Artifacts::load(out, &[pinned])?;
    hinted::validate(
        archive,
        &artifacts,
        Salt::new([5; 32]),
        Network::Regtest,
        Order::Stride,
    )
}

#[test]
fn a_bad_chunk_is_named_and_a_refetch_of_it_alone_completes_the_run() {
    let (directory, archive, out) = regtest_artifacts(Mode::Full, 200);
    let manifest_path = out.join(artifact::MANIFEST_FILE);
    let pinned = artifact::digest(&std::fs::read(&manifest_path).expect("manifest"));
    let pristine = directory.path().join("pristine");
    std::fs::create_dir_all(&pristine).expect("pristine dir");
    for index in 0..7 {
        let name = artifact::chunk_file(index);
        std::fs::copy(out.join(&name), pristine.join(&name)).expect("copy chunk");
    }
    rewrite_chunk(&out.join(artifact::chunk_file(6)), |height, undo| {
        if height == 1_260 {
            let coin = undo.spent.last_mut().expect("the der-post spend");
            assert_eq!(
                coin.height, 300,
                "a coin created in chunk 1, spent in chunk 6"
            );
            coin.txout.value = consensus::Amount::from_sat(coin.txout.value.to_sat() + 1);
        }
    });
    let chunk_one = out.join(artifact::chunk_file(1));
    let block_300 = Chunk::parse(std::fs::read(&chunk_one).expect("chunk 1"), &chunk_one)
        .expect("chunk 1 parses")
        .outputs(100)
        .expect("block 300 outputs")
        .0;
    flip_hint(&chunk_one, block_300);
    assert!(matches!(
        validate_pinned(&archive, &out, pinned),
        Err(Error::ChunkArtifacts { ref chunks }) if chunks == &[1, 6]
    ));
    std::fs::copy(
        pristine.join(artifact::chunk_file(6)),
        out.join(artifact::chunk_file(6)),
    )
    .expect("refetch chunk 6");
    assert!(matches!(
        validate_pinned(&archive, &out, pinned),
        Err(Error::ChunkArtifacts { ref chunks }) if chunks == &[1]
    ));
    std::fs::copy(
        pristine.join(artifact::chunk_file(1)),
        out.join(artifact::chunk_file(1)),
    )
    .expect("refetch chunk 1");
    validate_pinned(&archive, &out, pinned).expect("the refetched artifacts validate");
}

fn flip_output(out: &std::path::Path, height: u32, offset: u64, unspent: bool) {
    let path = out.join(artifact::chunk_file(1));
    let parsed = Chunk::parse(std::fs::read(&path).expect("chunk reads"), &path).expect("parses");
    let local = usize::try_from(height - parsed.first_height()).expect("local block");
    let index = parsed.outputs(local).expect("block outputs").0 + offset;
    assert_eq!(
        parsed.is_unspent(index),
        unspent,
        "hint state before the flip"
    );
    flip_hint(&path, index);
}

#[test]
fn a_pinned_manifest_with_wrong_hints_or_undo_fails_the_aggregate_in_both_modes() {
    type Edit = fn(&std::path::Path);
    let edits: [(&str, Edit); 5] = [
        ("spent hint set unspent", |out| {
            flip_output(out, 300, 5, false);
        }),
        ("unspent hint set spent", |out| {
            flip_output(out, 300, 8, true);
        }),
        ("undo value", |out| {
            rewrite_chunk(&out.join(artifact::chunk_file(6)), |height, undo| {
                if height == 1_260 {
                    let coin = undo.spent.last_mut().expect("the der-post spend");
                    coin.txout.value = consensus::Amount::from_sat(coin.txout.value.to_sat() + 1);
                }
            });
        }),
        ("undo height", |out| {
            rewrite_chunk(&out.join(artifact::chunk_file(6)), |height, undo| {
                if height == 1_260 {
                    undo.spent.last_mut().expect("the der-post spend").height += 1;
                }
            });
        }),
        ("undo coinbase flag", |out| {
            rewrite_chunk(&out.join(artifact::chunk_file(6)), |height, undo| {
                if height == 1_260 {
                    undo.spent.last_mut().expect("the der-post spend").coinbase = true;
                }
            });
        }),
    ];
    for mode in [Mode::Full, Mode::AssumeValid] {
        for (what, edit) in edits {
            let (_directory, archive, out) = regtest_artifacts(mode, 200);
            edit(&out);
            let manifest = reseal(&out);
            let result = validate_pinned(&archive, &out, manifest);
            assert!(
                matches!(result, Err(Error::AggregateUnbalanced { .. })),
                "{mode:?} {what}: {result:?}"
            );
        }
    }
}

#[test]
fn each_chunk_keeps_its_own_residual_and_only_their_sum_is_zero() {
    let report = certify(&regtest_fixture().blocks, Mode::Full, 200).expect("chain validates");
    assert_eq!(report.residuals.len(), 7);
    assert!(
        report.residuals.iter().all(|residual| !residual.is_zero()),
        "every chunk spends coins of an earlier chunk or has its coins spent later"
    );
    let mut sum = Aggregate::ZERO;
    for residual in &report.residuals {
        sum.merge(*residual);
    }
    assert!(sum.is_zero());
}

#[test]
fn mainnet_script_flags_and_softforks_switch_at_core_heights() {
    use bitcoin_rs_consensus::script::VerifyFlags;
    let hash = consensus::Hash256::from_le_bytes(&[0x11; 32]);
    let flags = |height| {
        hinted::script_flags(
            Network::Mainnet,
            height,
            hash,
            hinted::softfork_state(Network::Mainnet, height),
        )
    };
    for (height, flag, what) in [
        (
            363_725,
            VerifyFlags::DERSIG,
            "BIP66Height, chainparams.cpp:92",
        ),
        (
            388_381,
            VerifyFlags::CHECKLOCKTIMEVERIFY,
            "BIP65Height, chainparams.cpp:91",
        ),
        (
            419_328,
            VerifyFlags::CHECKSEQUENCEVERIFY,
            "CSVHeight, chainparams.cpp:93",
        ),
        (
            481_824,
            VerifyFlags::NULLDUMMY,
            "SegwitHeight, chainparams.cpp:94",
        ),
    ] {
        assert!(
            !flags(height - 1).contains(flag),
            "{what}: off one block before"
        );
        assert!(flags(height).contains(flag), "{what}: on at the height");
    }
    for (height, csv, segwit) in [
        (419_327, false, false),
        (419_328, true, false),
        (481_823, true, false),
        (481_824, true, true),
    ] {
        let state = hinted::softfork_state(Network::Mainnet, height);
        assert_eq!(
            (state.csv_active, state.segwit_active),
            (csv, segwit),
            "{height}"
        );
    }
}

fn hash_from_display(hex: &str) -> consensus::Hash256 {
    let mut bytes = consensus::hex::hex_decode(hex).expect("hex hash");
    bytes.reverse();
    consensus::Hash256::from_le_bytes(&bytes.try_into().expect("32 bytes"))
}

#[test]
fn script_flags_follow_core_get_block_script_flags_and_its_two_exceptions() {
    use bitcoin_rs_consensus::script::VerifyFlags;
    let at = |height, hash| {
        hinted::script_flags(
            Network::Mainnet,
            height,
            hash,
            hinted::softfork_state(Network::Mainnet, height),
        )
    };
    let always = VerifyFlags::P2SH
        .union(VerifyFlags::WITNESS)
        .union(VerifyFlags::TAPROOT);
    let ordinary = consensus::Hash256::from_le_bytes(&[0x11; 32]);
    assert_eq!(
        at(1, ordinary),
        always,
        "validation.cpp:2266: P2SH, WITNESS and TAPROOT on every block"
    );
    assert_eq!(
        at(400_000, ordinary),
        always
            .union(VerifyFlags::DERSIG)
            .union(VerifyFlags::CHECKLOCKTIMEVERIFY)
    );
    let bip16 =
        hash_from_display("00000000000002dc756eebf4f49723ed8d30cc28a5f108eb94b1ba88ac4f9c22");
    assert_eq!(
        at(170_060, bip16),
        VerifyFlags::NONE,
        "chainparams.cpp:85-86: the BIP16 exception has SCRIPT_VERIFY_NONE"
    );
    let taproot =
        hash_from_display("0000000000000000000f14c35b2d841e986ab5441de8c585d5ffe55ea1e395ad");
    assert_eq!(
        at(692_261, taproot),
        VerifyFlags::P2SH
            .union(VerifyFlags::WITNESS)
            .union(VerifyFlags::DERSIG)
            .union(VerifyFlags::CHECKLOCKTIMEVERIFY)
            .union(VerifyFlags::CHECKSEQUENCEVERIFY)
            .union(VerifyFlags::NULLDUMMY),
        "chainparams.cpp:87-88: the taproot exception keeps P2SH and WITNESS only, then the buried deployments"
    );
}

struct OnePrevout(OutPoint, consensus::TxOut);

impl bitcoin_rs_consensus::UtxoView for OnePrevout {
    fn lookup(&self, outpoint: &OutPoint) -> Option<consensus::TxOut> {
        (*outpoint == self.0).then(|| self.1.clone())
    }
}

#[test]
fn a_witness_program_spent_without_a_witness_below_segwit_height_is_rejected() {
    let prevout = outpoint(9, 0);
    let view = OnePrevout(
        prevout,
        consensus::TxOut {
            value: consensus::Amount::from_sat(10_000),
            script_pubkey: consensus::Script::from_bytes([vec![0x00, 0x14], vec![2; 20]].concat()),
        },
    );
    let tx = consensus::Tx {
        version: 1,
        lock_time: consensus::LockTime::ZERO,
        inputs: vec![consensus::TxIn {
            previous_output: prevout,
            script_sig: consensus::Script::from_bytes(Vec::new()),
            sequence: consensus::Sequence::from_consensus(u32::MAX),
            witness: consensus::Witness::default(),
        }],
        outputs: vec![consensus::TxOut {
            value: consensus::Amount::from_sat(9_000),
            script_pubkey: consensus::Script::from_bytes(vec![0x51]),
        }],
    };
    let height = 400_000;
    let flags = hinted::script_flags(
        Network::Mainnet,
        height,
        consensus::Hash256::from_le_bytes(&[0x11; 32]),
        hinted::softfork_state(Network::Mainnet, height),
    );
    let result = bitcoin_rs_consensus::verify_transaction(
        &tx,
        &view,
        height,
        u32::MAX,
        flags,
        bitcoin_rs_consensus::ValidationEngine::Native,
        None,
    );
    assert!(
        matches!(result, Err(ConsensusError::Script { .. })),
        "interpreter.cpp:1940: WITNESS is on below segwit height, so a P2WPKH spend without its two witness items fails: {result:?}"
    );
}

fn short_fixture() -> &'static short::Fixture {
    static FIXTURE: std::sync::OnceLock<short::Fixture> = std::sync::OnceLock::new();
    FIXTURE.get_or_init(short::build)
}

fn short_variant(name: &str) -> Vec<bitcoin::Block> {
    let fixture = short_fixture();
    let (_, height, block) = fixture
        .variants
        .iter()
        .find(|(candidate, _, _)| *candidate == name)
        .expect("named variant");
    let mut blocks = fixture.blocks[..usize::try_from(*height).expect("height")].to_vec();
    blocks.push(block.clone());
    blocks
}

#[test]
fn the_short_chain_is_the_one_core_judged_and_certifies_its_muhash() {
    let fixture = short_fixture();
    let verdicts = parse_verdicts(SHORT_VERDICTS);
    assert_eq!(
        (
            short::TIP,
            fixture.blocks.last().expect("tip").block_hash().to_string()
        ),
        verdicts.tip
    );
    let built: Vec<(String, u32, String)> = fixture
        .variants
        .iter()
        .map(|(name, height, block)| ((*name).to_owned(), *height, block_digest(block)))
        .collect();
    let judged: Vec<(String, u32, String)> = verdicts
        .variants
        .iter()
        .map(|(name, height, digest, _)| (name.clone(), *height, digest.clone()))
        .collect();
    assert_eq!(built, judged);
    let (txouts, total_amount, muhash) = verdicts.utxo;
    for mode in [Mode::Full, Mode::AssumeValid] {
        let report = certify(&fixture.blocks, mode, 50).expect("the Core-accepted chain validates");
        assert_eq!(
            (
                report.stats.utxo_count,
                report.stats.total_amount,
                report.stats.muhash.finalize_hash().to_string_be()
            ),
            (txouts, total_amount, muhash.clone()),
            "{mode:?}: Core gettxoutsetinfo"
        );
    }
}

#[test]
fn a_consolidation_with_twenty_thousand_inputs_validates() {
    let inputs = 20_000_u32;
    let source = short::coinbase(1);
    let funded = source.output[0].value.to_sat();
    let each = 100_000_u64;
    assert!(
        u64::from(inputs) * each < funded,
        "the funding coin covers every consolidation input"
    );
    let funding = short::transaction(
        vec![(bitcoin::OutPoint::new(source.compute_txid(), 0), Vec::new())],
        (0..inputs)
            .map(|_| (each, bitcoin::ScriptBuf::from_bytes(vec![0x51])))
            .collect(),
    );
    let funding_txid = funding.compute_txid();
    let spend = short::transaction(
        (0..inputs)
            .map(|vout| (bitcoin::OutPoint::new(funding_txid, vout), Vec::new()))
            .collect(),
        vec![(
            u64::from(inputs) * each - 1_000,
            bitcoin::ScriptBuf::from_bytes(vec![0x51]),
        )],
    );
    let mut blocks = vec![bitcoin::blockdata::constants::genesis_block(
        bitcoin::Network::Regtest,
    )];
    for height in 1..=101_u32 {
        let coin = if height == 1 {
            source.clone()
        } else {
            short::coinbase(height)
        };
        let next = short::mine(blocks.last().expect("parent"), height, vec![coin]);
        blocks.push(next);
    }
    let funding_block = short::mine(
        blocks.last().expect("parent"),
        102,
        vec![short::coinbase(102), funding],
    );
    blocks.push(funding_block);
    let spend_block = short::mine(
        blocks.last().expect("parent"),
        103,
        vec![short::coinbase(103), spend],
    );
    blocks.push(spend_block);
    let directory = tempfile::tempdir().expect("temporary directory");
    let archive = regtest_archive(&blocks, directory.path());
    let out = directory.path().join("artifacts");
    let produced = produce::produce(&archive, Network::Regtest, Mode::Full, 50, &out)
        .expect("artifacts produce");
    let artifacts = Artifacts::load(&out, &[produced.manifest]).expect("artifacts load");
    let report = hinted::validate(
        &archive,
        &artifacts,
        Salt::new([7; 32]),
        Network::Regtest,
        Order::Stride,
    )
    .expect("the consolidation validates");
    assert_eq!(
        produced.stats.muhash.finalize_hash(),
        report.stats.muhash.finalize_hash(),
        "the producer coin set is the validator coin set"
    );
    assert_eq!(
        report.inputs,
        u64::from(inputs) + 1,
        "every consolidation input resolves"
    );
}

#[test]
fn stride_order_visits_every_height_of_a_three_block_archive() {
    let mut blocks = vec![bitcoin::blockdata::constants::genesis_block(
        bitcoin::Network::Regtest,
    )];
    for height in 1..=2_u32 {
        let next = short::mine(
            blocks.last().expect("parent"),
            height,
            vec![short::coinbase(height)],
        );
        blocks.push(next);
    }
    let directory = tempfile::tempdir().expect("temporary directory");
    let archive = regtest_archive(&blocks, directory.path());
    let out = directory.path().join("artifacts");
    let produced = produce::produce(&archive, Network::Regtest, Mode::Full, 50, &out)
        .expect("artifacts produce");
    let artifacts = Artifacts::load(&out, &[produced.manifest]).expect("artifacts load");
    for order in [Order::Forward, Order::Stride] {
        let report = hinted::validate(
            &archive,
            &artifacts,
            Salt::new([11; 32]),
            Network::Regtest,
            order,
        )
        .expect("the three-block chain validates");
        assert_eq!(report.blocks, 3, "{order:?}: every height validates");
        assert_eq!(
            produced.stats.muhash.finalize_hash(),
            report.stats.muhash.finalize_hash(),
            "{order:?}: the producer coin set is the validator coin set"
        );
    }
}

#[test]
fn chunk_lookup_stops_at_the_manifest_block_count() {
    let blocks = regtest_fixture().blocks.len();
    let chunk_blocks = u32::try_from(blocks - 1).expect("chunk size");
    let (_directory, _archive, out) = regtest_artifacts(Mode::Full, chunk_blocks);
    let manifest_path = out.join(artifact::MANIFEST_FILE);
    let pinned = artifact::digest(&std::fs::read(&manifest_path).expect("manifest"));
    let artifacts = Artifacts::load(&out, &[pinned]).expect("artifacts load");
    assert_eq!(artifacts.blocks(), blocks, "the fixture loads whole");
    assert!(
        artifacts.chunk(blocks - 1).is_some(),
        "the last real height still resolves"
    );
    assert!(
        artifacts.chunk(blocks).is_none(),
        "a height past the manifest is not a chunk"
    );
}

fn set_unspent(out: &std::path::Path, chunk_blocks: u32, height: u32, offset: u64) {
    let path = out.join(artifact::chunk_file(
        usize::try_from(height / chunk_blocks).expect("chunk"),
    ));
    let parsed = Chunk::parse(std::fs::read(&path).expect("chunk reads"), &path).expect("parses");
    let local = usize::try_from(height - parsed.first_height()).expect("local block");
    let index = parsed.outputs(local).expect("block outputs").0 + offset;
    assert!(
        !parsed.is_unspent(index),
        "the output is hinted spent before the edit"
    );
    flip_hint(&path, index);
}

fn crafted_repeat(
    blocks: &[bitcoin::Block],
    mode: Mode,
    edit: impl Fn(&std::path::Path, &mut dyn FnMut(u32, &mut BlockUndo)),
) -> Result<hinted::Report, Error> {
    let directory = tempfile::tempdir().expect("temporary directory");
    let archive = regtest_archive(blocks, directory.path());
    let out = directory.path().join("artifacts");
    produce::produce(&archive, Network::Regtest, mode, 50, &out).expect("artifacts produce");
    edit(&out, &mut |height, undo| {
        if height == short::TIP {
            undo.overwritten.clear();
        }
    });
    validate_pinned(&archive, &out, reseal(&out))
}

#[test]
fn a_repeated_non_coinbase_transaction_core_rejects_is_rejected_in_both_modes() {
    let verdicts = parse_verdicts(SHORT_VERDICTS);
    let (_, height, _, core) = verdicts
        .variants
        .iter()
        .find(|(name, ..)| name == "bip30-repeated-transaction")
        .expect("judged");
    assert_eq!(core, "bad-txns-BIP30");
    let repeated = short_variant("bip30-repeated-transaction");
    let mut then_spent = repeated.clone();
    then_spent.push(short::spend_of_repeat(repeated.last().expect("repeat")));
    for mode in [Mode::Full, Mode::AssumeValid] {
        assert!(
            certify(&repeated, mode, 50).is_err(),
            "{mode:?}: honest artifacts record an overwrite, which only a BIP30 exception may carry"
        );
        let both_unspent = crafted_repeat(&repeated, mode, |out, clear| {
            rewrite_chunk(&out.join(artifact::chunk_file(4)), clear);
            set_unspent(out, 50, 101, 1);
        });
        assert!(
            matches!(&both_unspent, Err(Error::RepeatedTransaction { height: at, .. }) if at == height),
            "{mode:?}, both T:0 copies hinted unspent: {both_unspent:?}"
        );
        let later_spends_first = crafted_repeat(&then_spent, mode, |out, clear| {
            rewrite_chunk(&out.join(artifact::chunk_file(4)), |at, undo| {
                clear(at, undo);
                if at == short::TIP + 1 {
                    undo.spent[0].height = 101;
                }
            });
            set_unspent(out, 50, short::TIP, 1);
        });
        assert!(
            matches!(&later_spends_first, Err(Error::RepeatedTransaction { height: at, .. }) if at == height),
            "{mode:?}, U claims the first T:0 and the second stays unspent: {later_spends_first:?}"
        );
    }
}

#[test]
fn a_repeat_whose_earlier_outputs_are_all_spent_validates_in_both_modes() {
    let fixture = short_fixture();
    let repeat = short::repeat_spend();
    let spend = short::transaction(
        vec![(bitcoin::OutPoint::new(repeat.compute_txid(), 0), Vec::new())],
        vec![(48 * short::COIN, bitcoin::ScriptBuf::from_bytes(vec![0x51]))],
    );
    let mut blocks = fixture.blocks[..103].to_vec();
    for height in 103..=short::TIP {
        let txdata = if height == 103 {
            vec![short::coinbase(height), spend.clone()]
        } else if height == short::TIP {
            vec![short::coinbase(height), repeat.clone()]
        } else {
            fixture.blocks[usize::try_from(height).expect("height")]
                .txdata
                .clone()
        };
        let next = short::mine(blocks.last().expect("parent"), height, txdata);
        blocks.push(next);
    }
    for mode in [Mode::Full, Mode::AssumeValid] {
        match certify(&blocks, mode, 50) {
            Ok(report) => assert_eq!(
                report.coinbase_duplicates, 1,
                "{mode:?}: the repeated coinbase is still detected, then excused"
            ),
            Err(error) => {
                panic!(
                    "{mode:?}: BIP30 permits the repeat once no coin with its txid remains: {error:?}"
                )
            }
        }
    }
}

/// Naive reference for the Core coins rule that `check_bip30_and_bip34` enforces:
/// a repeat fails exactly when an earlier occurrence below the repeat height
/// keeps a spendable output that no earlier block spends.
fn oracle_bip30(blocks: &[bitcoin::Block]) -> Option<(u32, String)> {
    struct Occurrence {
        height: u32,
        index: usize,
        txid: bitcoin::Txid,
        inputs: Vec<bitcoin::OutPoint>,
        spendable: Vec<u32>,
    }
    let mut occurrences = Vec::new();
    for (height, block) in blocks.iter().enumerate().skip(1) {
        let height = u32::try_from(height).expect("height fits");
        for (index, tx) in block.txdata.iter().enumerate() {
            let spendable = tx
                .output
                .iter()
                .enumerate()
                .filter(|(_, txout)| !txout.script_pubkey.is_op_return())
                .map(|(vout, _)| u32::try_from(vout).expect("vout fits"))
                .collect();
            occurrences.push(Occurrence {
                height,
                index,
                txid: tx.compute_txid(),
                inputs: tx
                    .input
                    .iter()
                    .filter(|_| !tx.is_coinbase())
                    .map(|input| input.previous_output)
                    .collect(),
                spendable,
            });
        }
    }
    for (position, current) in occurrences.iter().enumerate() {
        let mut excused = true;
        let mut seen = false;
        for first in occurrences[..position]
            .iter()
            .filter(|other| other.txid == current.txid && other.height < current.height)
        {
            seen = true;
            for vout in &first.spendable {
                let spent = occurrences.iter().any(|spend| {
                    let after_first = spend.height > first.height
                        || (spend.height == first.height && spend.index > first.index);
                    after_first
                        && spend.height < current.height
                        && spend
                            .inputs
                            .iter()
                            .any(|out| out.txid == current.txid && out.vout == *vout)
                });
                if !spent {
                    excused = false;
                    break;
                }
            }
            if !excused {
                break;
            }
        }
        if seen && !excused {
            return Some((current.height, current.txid.to_string()));
        }
    }
    None
}

fn forged_validate(
    blocks: &[bitcoin::Block],
    mode: Mode,
    clear_overwrite: Option<u32>,
    marks: &[(u32, u64)],
) -> Result<hinted::Report, Error> {
    let directory = tempfile::tempdir().expect("temporary directory");
    let archive = regtest_archive(blocks, directory.path());
    let out = directory.path().join("artifacts");
    produce::produce(&archive, Network::Regtest, mode, 50, &out).expect("artifacts produce");
    if clear_overwrite.is_some() || !marks.is_empty() {
        rewrite_chunk(
            &out.join(artifact::chunk_file(4)),
            &mut |height: u32, undo: &mut BlockUndo| {
                if Some(height) == clear_overwrite {
                    undo.overwritten.clear();
                }
            },
        );
        for (height, offset) in marks {
            set_unspent(&out, 50, *height, *offset);
        }
    }
    validate_pinned(&archive, &out, reseal(&out))
}

fn descendant_repeat_chain(
    fixture: &short::Fixture,
    first: bitcoin::Transaction,
    child: bitcoin::Transaction,
) -> Vec<bitcoin::Block> {
    let mut descendant = fixture.blocks[..103].to_vec();
    for height in 103..202_u32 {
        let txdata = if height == 103 {
            vec![short::coinbase(height), child.clone()]
        } else {
            fixture.blocks[usize::try_from(height).expect("height")]
                .txdata
                .clone()
        };
        descendant.push(short::mine(
            descendant.last().expect("parent"),
            height,
            txdata,
        ));
    }
    descendant.push(short::mine(
        descendant.last().expect("parent"),
        202,
        vec![short::coinbase(202), first],
    ));
    descendant.push(short::mine(
        descendant.last().expect("parent"),
        203,
        vec![short::coinbase(203), child],
    ));
    descendant
}

fn same_block_spend_chain(
    fixture: &short::Fixture,
    first: bitcoin::Transaction,
    child: bitcoin::Transaction,
) -> Vec<bitcoin::Block> {
    let mut chain = fixture.blocks[..202].to_vec();
    chain.push(short::mine(
        chain.last().expect("parent"),
        short::TIP,
        vec![short::coinbase(short::TIP), child, first],
    ));
    chain
}

#[test]
fn bip30_repeats_follow_the_core_coins_rule_in_both_modes() {
    let fixture = short_fixture();
    let first_spend = short::repeat_spend();
    let first_txid = first_spend.compute_txid();
    let child = short::transaction(
        vec![(bitcoin::OutPoint::new(first_txid, 0), Vec::new())],
        vec![(48 * short::COIN, bitcoin::ScriptBuf::from_bytes(vec![0x51]))],
    );
    let child_txid = child.compute_txid();
    let descendant = descendant_repeat_chain(fixture, first_spend.clone(), child.clone());
    let same_block_spend = same_block_spend_chain(fixture, first_spend, child);
    struct Bip30Row {
        name: &'static str,
        blocks: Vec<bitcoin::Block>,
        expected: Option<(u32, String)>,
        clear_overwrite: Option<u32>,
        marks: Vec<(u32, u64)>,
        duplicates: Option<usize>,
    }
    let rows = vec![
        Bip30Row {
            name: "the fixture chain carries one excused coinbase copy",
            blocks: fixture.blocks.clone(),
            expected: None,
            clear_overwrite: None,
            marks: Vec::new(),
            duplicates: Some(1),
        },
        Bip30Row {
            name: "a repeat with an unspent first copy fails",
            blocks: short_variant("bip30-repeated-transaction"),
            expected: Some((short::TIP, first_txid.to_string())),
            clear_overwrite: Some(short::TIP),
            marks: vec![(101, 1)],
            duplicates: None,
        },
        Bip30Row {
            name: "a repeat of a descendant with an unspent first copy fails",
            blocks: descendant,
            expected: Some((203, child_txid.to_string())),
            clear_overwrite: Some(203),
            marks: vec![(103, 1)],
            duplicates: None,
        },
        Bip30Row {
            name: "a spend before the repeat inside its block does not excuse it",
            blocks: same_block_spend,
            expected: Some((short::TIP, first_txid.to_string())),
            clear_overwrite: None,
            marks: Vec::new(),
            duplicates: None,
        },
    ];
    for row in &rows {
        assert_eq!(
            oracle_bip30(&row.blocks),
            row.expected,
            "{}: the naive reference pins the row",
            row.name
        );
        for mode in [Mode::Full, Mode::AssumeValid] {
            let result = forged_validate(&row.blocks, mode, row.clear_overwrite, &row.marks);
            match (&row.expected, &result) {
                (None, Ok(report)) => assert_eq!(
                    report.coinbase_duplicates,
                    row.duplicates
                        .expect("excused row counts its coinbase copy"),
                    "{mode:?} {}: the excused copy is still detected",
                    row.name
                ),
                (
                    Some((height, txid)),
                    Err(Error::RepeatedTransaction {
                        height: at,
                        txid: id,
                    }),
                ) => {
                    assert_eq!(at, height, "{mode:?} {}: the repeat height", row.name);
                    assert_eq!(id, txid, "{mode:?} {}: the repeat txid", row.name);
                }
                _ => panic!(
                    "{mode:?} {}: {result:?} diverges from {:?}",
                    row.name, row.expected
                ),
            }
        }
    }
}

#[test]
fn p2sh_sigops_over_the_block_limit_core_rejects_are_rejected_in_both_modes() {
    let verdicts = parse_verdicts(SHORT_VERDICTS);
    let (_, height, _, core) = verdicts
        .variants
        .iter()
        .find(|(name, ..)| name == "p2sh-sigops-over-limit")
        .expect("judged");
    assert_eq!(core, "bad-blk-sigops");
    let blocks = short_variant("p2sh-sigops-over-limit");
    for mode in [Mode::Full, Mode::AssumeValid] {
        let result = certify(&blocks, mode, 50);
        assert!(
            matches!(
                &result,
                Err(Error::Consensus { height: at, source: ConsensusError::SigopsLimit { .. } }) if at == height
            ),
            "{mode:?}: {result:?}"
        );
    }
}

#[test]
fn an_assumevalid_undo_script_dropped_or_changed_fails_the_aggregate() {
    type Change = fn(&mut consensus::TxOut);
    let changes: [(&str, Change); 2] = [
        ("dropped", |txout| {
            txout.script_pubkey = consensus::Script::from_bytes(Vec::new());
        }),
        ("changed", |txout| {
            let mut bytes = txout.script_pubkey.as_bytes().to_vec();
            *bytes.last_mut().expect("script byte") ^= 1;
            txout.script_pubkey = consensus::Script::from_bytes(bytes);
        }),
    ];
    for (what, change) in changes {
        let (_directory, archive, out) = regtest_artifacts(Mode::AssumeValid, 200);
        let mut edited = None;
        for index in 0..7 {
            if edited.is_some() {
                break;
            }
            rewrite_chunk(&out.join(artifact::chunk_file(index)), |height, undo| {
                if edited.is_none()
                    && let Some(coin) = undo
                        .spent
                        .iter_mut()
                        .find(|coin| !coin.txout.script_pubkey.as_bytes().is_empty())
                {
                    change(&mut coin.txout);
                    edited = Some(height);
                }
            });
        }
        assert!(
            edited.is_some(),
            "the fixture spends a P2SH or witness coin"
        );
        let result = validate_pinned(&archive, &out, reseal(&out));
        assert!(
            matches!(result, Err(Error::AggregateUnbalanced { .. })),
            "{what} at {edited:?}: {result:?}"
        );
    }
}

#[expect(
    unreachable_pub,
    reason = "the fixture module exports to the suite root only"
)]
mod regtest {
    use std::collections::HashMap;

    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header, Version as BlockVersion};
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::hashes::Hash;
    use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CLTV, OP_CSV, OP_DROP, OP_NOT, OP_PUSHBYTES_0};
    use bitcoin::script::Builder;
    use bitcoin::transaction::Version;
    use bitcoin::{
        Amount, Block, BlockHash, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, Target,
        Transaction, TxIn, TxOut, Witness,
    };

    pub const TIP: u32 = 1_380;
    const BASE_TIME: u32 = 1_700_000_000;
    const BITS: u32 = 0x207f_ffff;
    const FEE: u64 = 1_000;
    const HALVING: u32 = 150;
    const SEQUENCE_FINAL: u32 = 0xffff_ffff;
    const SEQUENCE_LOCKTIME: u32 = 0xffff_fffe;
    const TIME_FLAG: u32 = 1 << 22;
    const BIP34_HEIGHT: u32 = 500;
    const BIP66_HEIGHT: u32 = 1_251;
    const BIP65_HEIGHT: u32 = 1_351;
    const PUBKEY: [u8; 33] = [0x02; 33];

    #[derive(Clone, Debug)]
    struct Lock {
        script_pubkey: ScriptBuf,
        script_sig: Vec<u8>,
        witness: Vec<Vec<u8>>,
    }

    #[derive(Clone, Debug)]
    struct Coin {
        outpoint: OutPoint,
        value: u64,
        lock: Lock,
    }

    fn push(bytes: &[u8]) -> Vec<u8> {
        if bytes.is_empty() {
            return vec![OP_PUSHBYTES_0.to_u8()];
        }
        let mut out = vec![u8::try_from(bytes.len()).expect("short push")];
        out.extend_from_slice(bytes);
        out
    }

    fn op_true() -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51])
    }

    fn bare(script: ScriptBuf) -> Lock {
        Lock {
            script_pubkey: script,
            script_sig: Vec::new(),
            witness: Vec::new(),
        }
    }

    fn wsh(script: &ScriptBuf) -> Lock {
        Lock {
            script_pubkey: ScriptBuf::new_p2wsh(&script.wscript_hash()),
            script_sig: Vec::new(),
            witness: vec![script.to_bytes()],
        }
    }

    fn sh(script: &ScriptBuf) -> Lock {
        Lock {
            script_pubkey: ScriptBuf::new_p2sh(&script.script_hash()),
            script_sig: push(script.as_bytes()),
            witness: Vec::new(),
        }
    }

    fn csv_script() -> ScriptBuf {
        Builder::new()
            .push_int(1)
            .push_opcode(OP_CSV)
            .push_opcode(OP_DROP)
            .push_int(1)
            .into_script()
    }

    fn cltv_script() -> ScriptBuf {
        Builder::new()
            .push_int(500)
            .push_opcode(OP_CLTV)
            .push_opcode(OP_DROP)
            .push_int(1)
            .into_script()
    }

    fn checksig_not() -> ScriptBuf {
        Builder::new()
            .push_opcode(OP_CHECKSIG)
            .push_opcode(OP_NOT)
            .into_script()
    }

    fn subsidy(height: u32) -> u64 {
        (50 * 100_000_000_u64) >> (height / HALVING).min(63)
    }

    fn block_time(height: u32) -> u32 {
        BASE_TIME + height * 600
    }

    pub fn median_time_past(height: u32) -> u32 {
        let genesis = genesis_block(Network::Regtest).header.time;
        let mut window: Vec<u32> = (height.saturating_sub(10)..=height)
            .map(|h| if h == 0 { genesis } else { block_time(h) })
            .collect();
        window.sort_unstable();
        window[window.len() / 2]
    }

    #[derive(Clone)]
    struct Spend {
        coins: Vec<Coin>,
        outputs: Vec<Lock>,
        version: i32,
        lock_time: u32,
        sequence: u32,
        script_sig: Option<Vec<u8>>,
        witness: Option<Vec<Vec<u8>>>,
    }

    impl Spend {
        fn new(coins: Vec<Coin>, outputs: Vec<Lock>) -> Self {
            Self {
                coins,
                outputs,
                version: 2,
                lock_time: 0,
                sequence: SEQUENCE_FINAL,
                script_sig: None,
                witness: None,
            }
        }

        fn to(coin: Coin) -> Self {
            Self::new(vec![coin], vec![bare(op_true())])
        }

        fn build(&self, values: &mut HashMap<OutPoint, u64>) -> (Transaction, Vec<Coin>) {
            let total: u64 = self.coins.iter().map(|coin| coin.value).sum();
            let count = u64::try_from(self.outputs.len()).expect("output count");
            let each = (total - FEE) / count;
            let tx = Transaction {
                version: Version(self.version),
                lock_time: LockTime::from_consensus(self.lock_time),
                input: self
                    .coins
                    .iter()
                    .map(|coin| TxIn {
                        previous_output: coin.outpoint,
                        script_sig: ScriptBuf::from_bytes(
                            self.script_sig
                                .clone()
                                .unwrap_or_else(|| coin.lock.script_sig.clone()),
                        ),
                        sequence: Sequence(self.sequence),
                        witness: Witness::from_slice(
                            &self
                                .witness
                                .clone()
                                .unwrap_or_else(|| coin.lock.witness.clone()),
                        ),
                    })
                    .collect(),
                output: self
                    .outputs
                    .iter()
                    .enumerate()
                    .map(|(index, lock)| TxOut {
                        value: Amount::from_sat(if index + 1 == self.outputs.len() {
                            total - FEE - each * (count - 1)
                        } else {
                            each
                        }),
                        script_pubkey: lock.script_pubkey.clone(),
                    })
                    .collect(),
            };
            let txid = tx.compute_txid();
            let created: Vec<Coin> = self
                .outputs
                .iter()
                .zip(&tx.output)
                .enumerate()
                .map(|(vout, (lock, txout))| Coin {
                    outpoint: OutPoint::new(txid, u32::try_from(vout).expect("vout")),
                    value: txout.value.to_sat(),
                    lock: lock.clone(),
                })
                .collect();
            for coin in &created {
                values.insert(coin.outpoint, coin.value);
            }
            (tx, created)
        }
    }

    #[derive(Clone)]
    struct Plan {
        height: u32,
        version: i32,
        time: u32,
        coinbase_sig: Vec<u8>,
        txs: Vec<Transaction>,
    }

    fn coinbase_lock(height: u32) -> Lock {
        match height % 3 {
            0 => bare(op_true()),
            1 => wsh(&op_true()),
            _ => sh(&op_true()),
        }
    }

    fn old_coinbase_sig(height: u32) -> Vec<u8> {
        let mut sig = vec![0x04];
        sig.extend_from_slice(&height.to_le_bytes());
        sig
    }

    fn bip34_coinbase_sig(height: u32) -> Vec<u8> {
        Builder::new()
            .push_int(i64::from(height))
            .into_script()
            .to_bytes()
    }

    fn base_version(height: u32) -> i32 {
        match height {
            h if h >= BIP65_HEIGHT => 4,
            h if h >= BIP66_HEIGHT => 3,
            h if h >= BIP34_HEIGHT => 2,
            _ => 1,
        }
    }

    fn fees_of(txs: &[Transaction], values: &HashMap<OutPoint, u64>) -> u64 {
        txs.iter()
            .map(|tx| {
                let input: u64 = tx
                    .input
                    .iter()
                    .map(|input| values[&input.previous_output])
                    .sum();
                let output: u64 = tx.output.iter().map(|txout| txout.value.to_sat()).sum();
                input - output
            })
            .sum()
    }

    fn assemble(
        plan: &Plan,
        prev: BlockHash,
        values: &HashMap<OutPoint, u64>,
        commit: bool,
    ) -> Block {
        let witness = plan
            .txs
            .iter()
            .any(|tx| tx.input.iter().any(|input| !input.witness.is_empty()));
        let coinbase = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(plan.coinbase_sig.clone()),
                sequence: Sequence::MAX,
                witness: if witness && commit {
                    Witness::from_slice(&[[0_u8; 32]])
                } else {
                    Witness::new()
                },
            }],
            output: vec![TxOut {
                value: Amount::from_sat(subsidy(plan.height) + fees_of(&plan.txs, values)),
                script_pubkey: coinbase_lock(plan.height).script_pubkey,
            }],
        };
        let mut txdata = vec![coinbase];
        txdata.extend(plan.txs.iter().cloned());
        let mut block = Block {
            header: Header {
                version: BlockVersion::from_consensus(plan.version),
                prev_blockhash: prev,
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: plan.time,
                bits: CompactTarget::from_consensus(BITS),
                nonce: 0,
            },
            txdata,
        };
        if witness && commit {
            let root = block.witness_root().expect("witness root");
            let commitment = Block::compute_witness_commitment(&root, &[0_u8; 32]);
            let mut script = vec![0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed];
            script.extend_from_slice(commitment.as_byte_array());
            block.txdata[0].output.push(TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(script),
            });
        }
        mine(&mut block);
        block
    }

    fn mine(block: &mut Block) {
        block.header.merkle_root = block.compute_merkle_root().expect("merkle root");
        let target = Target::from_compact(CompactTarget::from_consensus(BITS));
        while !target.is_met_by(block.block_hash()) {
            block.header.nonce += 1;
        }
    }

    #[derive(Clone, Default)]
    struct State {
        coinbases: HashMap<u32, Coin>,
        pool_a: HashMap<u32, Coin>,
        pool_b: HashMap<u32, Coin>,
        named: HashMap<&'static str, Coin>,
        values: HashMap<OutPoint, u64>,
    }

    impl State {
        fn take(&mut self, name: &str) -> Coin {
            self.named.remove(name).expect("named coin")
        }
    }

    fn funding(height: u32) -> &'static [&'static str] {
        match height {
            300 => &[
                "csv-pre",
                "csv-post",
                "der-pre",
                "der-post",
                "cltv-pre",
                "cltv-post",
                "p2sh-false",
                "witness",
                "weight",
                "bip113-pre",
                "bip113-post",
            ],
            435 => &["lock-height", "lock-time"],
            _ => &[],
        }
    }

    fn funded_lock(name: &str) -> Lock {
        match name {
            "csv-pre" | "csv-post" => bare(csv_script()),
            "der-pre" | "der-post" => bare(checksig_not()),
            "cltv-pre" | "cltv-post" => bare(cltv_script()),
            "p2sh-false" => sh(&ScriptBuf::from_bytes(vec![0x00])),
            "witness" | "weight" => wsh(&op_true()),
            _ => bare(op_true()),
        }
    }

    fn special(height: u32, state: &mut State) -> Option<Spend> {
        let named = |state: &mut State, name| Spend::to(state.take(name));
        let spend = match height {
            400 => Spend {
                version: 1,
                ..named(state, "csv-pre")
            },
            420 | 450 => Spend {
                lock_time: median_time_past(height - 1) - u32::from(height == 450),
                sequence: SEQUENCE_LOCKTIME,
                ..named(
                    state,
                    if height == 420 {
                        "bip113-pre"
                    } else {
                        "bip113-post"
                    },
                )
            },
            440 => Spend {
                sequence: TIME_FLAG | 5,
                ..named(state, "lock-time")
            },
            445 => Spend {
                sequence: 10,
                ..named(state, "lock-height")
            },
            460 => Spend {
                sequence: 1,
                ..named(state, "csv-post")
            },
            470 => named(state, "witness"),
            1_240 => Spend {
                script_sig: Some([push(&[0x01]), push(&PUBKEY)].concat()),
                ..named(state, "der-pre")
            },
            1_260 => Spend {
                script_sig: Some([push(&[]), push(&PUBKEY)].concat()),
                ..named(state, "der-post")
            },
            1_340 => named(state, "cltv-pre"),
            1_360 => Spend {
                lock_time: 500,
                sequence: SEQUENCE_LOCKTIME,
                ..named(state, "cltv-post")
            },
            _ => return None,
        };
        Some(spend)
    }

    fn base_txs(height: u32, state: &mut State) -> Vec<Transaction> {
        let mut txs = Vec::new();
        if let Some(coin) = height
            .checked_sub(100)
            .and_then(|old| state.coinbases.remove(&old))
        {
            let names = funding(height);
            if names.is_empty() {
                let spend = Spend::new(vec![coin], vec![bare(op_true()), wsh(&op_true())]);
                let (tx, created) = spend.build(&mut state.values);
                state.pool_a.insert(height, created[0].clone());
                state.pool_b.insert(height, created[1].clone());
                txs.push(tx);
            } else {
                let mut locks: Vec<Lock> = names.iter().map(|name| funded_lock(name)).collect();
                locks.push(bare(op_true()));
                let (tx, created) = Spend::new(vec![coin], locks).build(&mut state.values);
                for (name, coin) in names.iter().zip(created) {
                    state.named.insert(name, coin);
                }
                txs.push(tx);
            }
        }
        let a_height = height.wrapping_sub(1);
        let b_height = height.wrapping_sub(2);
        if state.pool_a.contains_key(&a_height) && state.pool_b.contains_key(&b_height) {
            let a = state.pool_a.remove(&a_height).expect("pool a");
            let b = state.pool_b.remove(&b_height).expect("pool b");
            let (tx, _) = Spend::new(vec![a, b], vec![bare(op_true())]).build(&mut state.values);
            txs.push(tx);
        }
        if let Some(spend) = special(height, state) {
            txs.push(spend.build(&mut state.values).0);
        }
        txs
    }

    fn variant(
        plan: &Plan,
        prev: BlockHash,
        values: &HashMap<OutPoint, u64>,
        commit: bool,
    ) -> Block {
        let mut plan = plan.clone();
        plan.time += 1;
        assemble(&plan, prev, values, commit)
    }

    #[expect(clippy::too_many_lines, reason = "one arm per Core-judged variant")]
    fn variants_at(
        plan: &Plan,
        before: &State,
        prev: BlockHash,
        block: &Block,
    ) -> Vec<(&'static str, Block)> {
        let mut state = before.clone();
        let mut values = before.values.clone();
        let with_extra = |spend: Spend, values: &mut HashMap<OutPoint, u64>| {
            let mut plan = plan.clone();
            plan.txs.push(spend.build(values).0);
            plan
        };
        let with_last = |spend: Spend, values: &mut HashMap<OutPoint, u64>| {
            let mut plan = plan.clone();
            *plan.txs.last_mut().expect("special spend") = spend.build(values).0;
            plan
        };
        let mut out = Vec::new();
        let mut add = |name, plan: Plan, values: &HashMap<OutPoint, u64>, commit| {
            out.push((name, variant(&plan, prev, values, commit)));
        };
        match plan.height {
            350 => {
                let plan = with_extra(Spend::to(state.take("p2sh-false")), &mut values);
                add("p2sh-redeem-false", plan, &values, true);
            }
            439 => {
                let spend = Spend {
                    sequence: TIME_FLAG | 5,
                    ..Spend::to(state.take("lock-time"))
                };
                let plan = with_extra(spend, &mut values);
                add("bip68-time-early", plan, &values, true);
            }
            444 => {
                let spend = Spend {
                    sequence: 10,
                    ..Spend::to(state.take("lock-height"))
                };
                let plan = with_extra(spend, &mut values);
                add("bip68-height-early", plan, &values, true);
            }
            450 => {
                let spend = Spend {
                    lock_time: median_time_past(449),
                    sequence: SEQUENCE_LOCKTIME,
                    ..Spend::to(state.take("bip113-post"))
                };
                let plan = with_last(spend, &mut values);
                add("bip113-locktime-at-mtp", plan, &values, true);
            }
            460 => {
                let spend = Spend {
                    version: 1,
                    ..Spend::to(state.take("csv-post"))
                };
                let plan = with_last(spend, &mut values);
                add("csv-opcode-version-one", plan, &values, true);
            }
            470 => {
                let spend = Spend {
                    witness: Some(vec![vec![0x00]]),
                    ..Spend::to(state.take("witness"))
                };
                let mismatched = with_last(spend, &mut values);
                add("witness-script-mismatch", mismatched, &values, true);
                add("witness-without-commitment", plan.clone(), &values, false);
                let mut edited = block.clone();
                let last = edited.txdata.last_mut().expect("witness spend");
                last.input[0].witness = Witness::from_slice(&[vec![0x51], vec![0x51]]);
                edited.header.time += 1;
                mine(&mut edited);
                out.push(("witness-edited-after-commitment", edited));
            }
            480 => {
                let spend = Spend {
                    witness: Some(vec![vec![0_u8; 4_000_000], vec![0x51]]),
                    ..Spend::to(state.take("weight"))
                };
                let plan = with_extra(spend, &mut values);
                add("weight-over-limit", plan, &values, true);
            }
            500 => {
                let mut missing = plan.clone();
                missing.coinbase_sig = old_coinbase_sig(500);
                add("bip34-height-missing", missing, &values, true);
                let mut old = plan.clone();
                old.version = 1;
                add("version-1-after-bip34", old, &values, true);
            }
            600 => {
                let mut wrong = plan.clone();
                wrong.coinbase_sig = bip34_coinbase_sig(601);
                add("bip34-height-wrong", wrong, &values, true);
            }
            1_251 => {
                let mut old = plan.clone();
                old.version = 2;
                add("version-2-after-bip66", old, &values, true);
            }
            1_260 => {
                let spend = Spend {
                    script_sig: Some([push(&[0x01]), push(&PUBKEY)].concat()),
                    ..Spend::to(state.take("der-post"))
                };
                let plan = with_last(spend, &mut values);
                add("dersig-non-der-signature", plan, &values, true);
            }
            1_351 => {
                let mut old = plan.clone();
                old.version = 3;
                add("version-3-after-bip65", old, &values, true);
            }
            1_360 => {
                let plan = with_last(Spend::to(state.take("cltv-post")), &mut values);
                add("cltv-unsatisfied", plan, &values, true);
            }
            _ => {}
        }
        out
    }

    pub struct Fixture {
        pub blocks: Vec<Block>,
        pub variants: Vec<(&'static str, u32, Block)>,
    }

    pub fn build() -> Fixture {
        let genesis = genesis_block(Network::Regtest);
        let mut prev = genesis.block_hash();
        let mut blocks = vec![genesis];
        let mut variants = Vec::new();
        let mut state = State::default();
        for height in 1..=TIP {
            let before = state.clone();
            let plan = Plan {
                height,
                version: base_version(height),
                time: block_time(height),
                coinbase_sig: if height >= BIP34_HEIGHT {
                    bip34_coinbase_sig(height)
                } else {
                    old_coinbase_sig(height)
                },
                txs: base_txs(height, &mut state),
            };
            let block = assemble(&plan, prev, &state.values, true);
            for (name, edited) in variants_at(&plan, &before, prev, &block) {
                variants.push((name, height, edited));
            }
            let coinbase = &block.txdata[0];
            let coin = Coin {
                outpoint: OutPoint::new(coinbase.compute_txid(), 0),
                value: coinbase.output[0].value.to_sat(),
                lock: coinbase_lock(height),
            };
            state.values.insert(coin.outpoint, coin.value);
            state.coinbases.insert(height, coin);
            prev = block.block_hash();
            blocks.push(block);
        }
        Fixture { blocks, variants }
    }
}

/// A 203-block regtest chain below the BIP34 height, where coinbases can
/// repeat. Coinbase A is mined at 1 and again at 102; T spends the first A:0
/// at 101. Variant `bip30-repeated-transaction` repeats T at 202, spending the
/// second A:0 while the first T:0 is unspent. F at 110 funds seven P2SH outputs
/// whose redeem script counts 3,168 sigops; variant `p2sh-sigops-over-limit`
/// spends four of them in one transaction and three in another at 202. Each
/// transaction stays under the 80,000 limit (50,688 and 38,016 sigop cost, none
/// of it legacy); only the block sum, 88,704, is over it.
#[expect(
    unreachable_pub,
    reason = "the fixture module exports to the suite root only"
)]
mod short {
    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header, Version as BlockVersion};
    use bitcoin::blockdata::constants::genesis_block;
    use bitcoin::hashes::Hash;
    use bitcoin::script::{Builder, PushBytesBuf};
    use bitcoin::transaction::Version;
    use bitcoin::{
        Amount, Block, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
        TxOut, Witness,
    };

    pub const TIP: u32 = 202;
    pub const COIN: u64 = 100_000_000;

    pub struct Fixture {
        pub blocks: Vec<Block>,
        pub variants: Vec<(&'static str, u32, Block)>,
    }

    fn op_true() -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51])
    }

    pub fn repeat_spend() -> Transaction {
        let repeated = coinbase(1);
        transaction(
            vec![(OutPoint::new(repeated.compute_txid(), 0), Vec::new())],
            vec![(49 * COIN, op_true())],
        )
    }

    pub fn coinbase(height: u32) -> Transaction {
        let mut script_sig = vec![0x04];
        script_sig.extend_from_slice(&height.to_le_bytes());
        transaction(
            vec![(OutPoint::null(), script_sig)],
            vec![(subsidy(height), op_true())],
        )
    }

    fn subsidy(height: u32) -> u64 {
        (50 * COIN) >> (height / 150)
    }

    pub fn transaction(
        inputs: Vec<(OutPoint, Vec<u8>)>,
        outputs: Vec<(u64, ScriptBuf)>,
    ) -> Transaction {
        Transaction {
            version: Version::ONE,
            lock_time: LockTime::ZERO,
            input: inputs
                .into_iter()
                .map(|(previous_output, script_sig)| TxIn {
                    previous_output,
                    script_sig: ScriptBuf::from_bytes(script_sig),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output: outputs
                .into_iter()
                .map(|(value, script_pubkey)| TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey,
                })
                .collect(),
        }
    }

    fn sigop_redeem() -> ScriptBuf {
        let mut bytes = vec![0x00, 0x63];
        for _ in 0..198 {
            bytes.extend_from_slice(&[0x60, 0xae]);
        }
        bytes.extend_from_slice(&[0x68, 0x51]);
        ScriptBuf::from_bytes(bytes)
    }

    pub fn mine(prev: &Block, height: u32, txdata: Vec<Transaction>) -> Block {
        let mut block = Block {
            header: Header {
                version: BlockVersion::ONE,
                prev_blockhash: prev.block_hash(),
                merkle_root: bitcoin::TxMerkleNode::all_zeros(),
                time: 1_700_000_000 + height * 600,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: 0,
            },
            txdata,
        };
        block.header.merkle_root = block.compute_merkle_root().expect("merkle root");
        let target = block.header.target();
        while block.header.validate_pow(target).is_err() {
            block.header.nonce += 1;
        }
        block
    }

    pub fn spend_of_repeat(parent: &Block) -> Block {
        let repeat_spend = &parent.txdata[1];
        let spend = transaction(
            vec![(OutPoint::new(repeat_spend.compute_txid(), 0), Vec::new())],
            vec![(48 * COIN, op_true())],
        );
        mine(parent, TIP + 1, vec![coinbase(TIP + 1), spend])
    }
    pub fn build() -> Fixture {
        let repeated = coinbase(1);
        let repeat_spend = repeat_spend();
        let redeem = sigop_redeem();
        let funding = transaction(
            vec![(OutPoint::new(coinbase(10).compute_txid(), 0), Vec::new())],
            std::iter::repeat_n((COIN, ScriptBuf::new_p2sh(&redeem.script_hash())), 7)
                .chain([(42 * COIN, op_true())])
                .collect(),
        );
        let push = Builder::new()
            .push_slice(PushBytesBuf::try_from(redeem.to_bytes()).expect("redeem fits a push"))
            .into_script()
            .into_bytes();
        let sigop_spend = |vouts: std::ops::Range<u32>| {
            transaction(
                vouts
                    .map(|vout| (OutPoint::new(funding.compute_txid(), vout), push.clone()))
                    .collect(),
                vec![(COIN / 2, op_true())],
            )
        };
        let mut blocks = vec![genesis_block(Network::Regtest)];
        for height in 1..=TIP {
            let mut txdata = vec![if height == 102 {
                repeated.clone()
            } else {
                coinbase(height)
            }];
            if height == 101 {
                txdata.push(repeat_spend.clone());
            }
            if height == 110 {
                txdata.push(funding.clone());
            }
            let block = mine(blocks.last().expect("parent"), height, txdata);
            blocks.push(block);
        }
        let parent = &blocks[usize::try_from(TIP - 1).expect("height")];
        let variants = vec![
            (
                "bip30-repeated-transaction",
                TIP,
                mine(parent, TIP, vec![coinbase(TIP), repeat_spend]),
            ),
            (
                "p2sh-sigops-over-limit",
                TIP,
                mine(
                    parent,
                    TIP,
                    vec![coinbase(TIP), sigop_spend(0..4), sigop_spend(4..7)],
                ),
            ),
        ];
        Fixture { blocks, variants }
    }
}
