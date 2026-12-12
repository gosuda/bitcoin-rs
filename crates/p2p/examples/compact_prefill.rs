use bitcoin::bip152::{BlockTransactions, HeaderAndShortIds};
use bitcoin::p2p::Magic;
use bitcoin::p2p::message_compact_blocks::{BlockTxn, CmpctBlock};
use bitcoin_rs_consensus::primitives::{self, Block, Tx, Txid, Wtxid};
use bitcoin_rs_p2p::compact_blocks::Outcome;
use bitcoin_rs_p2p::wire::{read_message, wire_len, write_message};
use bitcoin_rs_p2p::{CompactBlockHints, Message, PeerError, Reconstruction};
use std::collections::HashMap;
use std::path::Path;
use std::time::Instant;

#[derive(Debug, thiserror::Error)]
enum StudyError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Block(#[from] bitcoin::consensus::encode::Error),
    #[error(transparent)]
    NativeBlock(#[from] primitives::DecodeError),
    #[error(transparent)]
    Compact(#[from] bitcoin::bip152::Error),
    #[error(transparent)]
    Wire(#[from] PeerError),
    #[error("unexpected replay result: {0}")]
    Replay(&'static str),
}

#[derive(Default)]
struct Inventory<'a> {
    by_txid: HashMap<Txid, (Wtxid, &'a Tx)>,
    by_wtxid: HashMap<Wtxid, &'a Tx>,
}

impl<'a> Inventory<'a> {
    fn from_block(block: &'a Block, has: impl Fn(&[u8; 32]) -> bool) -> Self {
        let mut inventory = Self::default();
        for tx in block.txs.iter().skip(1) {
            let txid = tx.txid();
            if has(txid.as_bytes()) {
                let wtxid = tx.wtxid();
                inventory.by_txid.insert(txid, (wtxid, tx));
                inventory.by_wtxid.insert(wtxid, tx);
            }
        }
        inventory
    }
}

impl CompactBlockHints for Inventory<'_> {
    fn for_each_identity(&self, emit: &mut dyn FnMut(Txid, Wtxid)) {
        for (&txid, &(wtxid, _)) in &self.by_txid {
            emit(txid, wtxid);
        }
    }

    fn get_tx_by_txid(&self, id: Txid) -> Option<Tx> {
        self.by_txid.get(&id).map(|(_, tx)| (*tx).clone())
    }

    fn get_tx_by_wtxid(&self, id: Wtxid) -> Option<Tx> {
        self.by_wtxid.get(&id).copied().cloned()
    }
}

fn announcement(
    block: &bitcoin::Block,
    nonce: u64,
    version: u32,
    indexes: &[usize],
) -> Result<Message, StudyError> {
    Ok(Message::CmpctBlock(CmpctBlock {
        compact_block: HeaderAndShortIds::from_block(block, nonce, version, indexes)?,
    }))
}

fn select_prefills(
    block: &bitcoin::Block,
    native: &Block,
    sender: &Inventory,
    nonce: u64,
    version: u32,
    baseline_bytes: usize,
    budget: usize,
) -> Result<Vec<usize>, StudyError> {
    if budget == 0 {
        return Ok(Vec::new());
    }
    let mut candidates = Vec::new();
    for (index, tx) in native.txs.iter().enumerate().skip(1) {
        let unknown = if version == 1 {
            !sender.by_txid.contains_key(&tx.txid())
        } else {
            !sender.by_wtxid.contains_key(&tx.wtxid())
        };
        if unknown {
            let tx = &block.txdata[index];
            let size = if version == 1 {
                tx.base_size()
            } else {
                tx.total_size()
            };
            candidates.push((size, index));
        }
    }
    candidates.sort_unstable();
    let mut selected = Vec::new();
    for (_, index) in candidates {
        let position = selected.partition_point(|&previous| previous < index);
        selected.insert(position, index);
        let candidate = announcement(block, nonce, version, &selected)?;
        if wire_len(&candidate)? > baseline_bytes + budget {
            selected.remove(position);
        }
    }
    Ok(selected)
}

fn transfer(message: &Message) -> Result<(Message, usize), StudyError> {
    let mut frame = Vec::new();
    write_message(&mut frame, Magic::BITCOIN, message)?;
    let (decoded, _) = read_message(&mut &frame[..], Magic::BITCOIN)?;
    Ok((decoded, frame.len()))
}

struct Exchange {
    announcement: usize,
    request: usize,
    response: usize,
}

fn replay(
    block: &bitcoin::Block,
    native: &Block,
    message: &Message,
    receiver: &Inventory,
    version: u32,
) -> Result<Exchange, StudyError> {
    let (Message::CmpctBlock(compact), announcement) = transfer(message)? else {
        return Err(StudyError::Replay("expected cmpctblock"));
    };
    let mut sizes = Exchange {
        announcement,
        request: 0,
        response: 0,
    };
    let mut reconstruction = Reconstruction::new();
    let now = Instant::now();
    let mut outcome =
        reconstruction.receive_cmpctblock(&compact, u64::from(version), receiver, now);
    if let Outcome::RequestMissing(request) = outcome {
        let (Message::GetBlockTxn(request), bytes) = transfer(&Message::GetBlockTxn(request))?
        else {
            return Err(StudyError::Replay("expected getblocktxn"));
        };
        sizes.request = bytes;
        let mut transactions = Vec::new();
        for index in request.txs_request.indexes {
            let mut tx = usize::try_from(index)
                .ok()
                .and_then(|i| block.txdata.get(i))
                .cloned()
                .ok_or(StudyError::Replay("requested index outside block"))?;
            if version == 1 {
                for input in &mut tx.input {
                    input.witness.clear();
                }
            }
            transactions.push(tx);
        }
        let response = Message::BlockTxn(BlockTxn {
            transactions: BlockTransactions {
                block_hash: block.block_hash(),
                transactions,
            },
        });
        let (Message::BlockTxn(response), bytes) = transfer(&response)? else {
            return Err(StudyError::Replay("expected blocktxn"));
        };
        sizes.response = bytes;
        outcome = reconstruction.receive_blocktxn(&response, now);
    }
    let Outcome::Complete(image) = outcome else {
        return Err(StudyError::Replay("receiver did not complete the block"));
    };
    let result = image.materialize();
    let same_transactions = if version == 1 {
        result
            .txs
            .iter()
            .map(Tx::txid)
            .eq(native.txs.iter().map(Tx::txid))
    } else {
        result.txs == native.txs
    };
    if result.header != native.header || !same_transactions {
        return Err(StudyError::Replay(
            "reconstruction differs from pinned block",
        ));
    }
    Ok(sizes)
}

fn main() -> Result<(), StudyError> {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/consensus/blocks");
    println!(
        "height,version,scenario,budget,extra_prefills,cmpctblock_bytes,getblocktxn_bytes,blocktxn_bytes,recovery_round_trips,total_bytes"
    );
    for height in [173_818, 481_824, 800_000, 880_000] {
        let raw = std::fs::read(fixtures.join(format!("{height}.bin")))?;
        let block: bitcoin::Block = bitcoin::consensus::deserialize(&raw)?;
        let native: Block = primitives::deserialize(&raw)?;
        let sender = Inventory::from_block(&native, |id| id[0] > 0);
        let ahead = Inventory::from_block(&native, |_| true);
        let behind = Inventory::from_block(&native, |id| id[0] > 1);
        let mixed = Inventory::from_block(&native, |id| id[0] != id[1] % 2);
        for version in [1, 2] {
            let baseline = wire_len(&announcement(&block, height, version, &[])?)?;
            for budget in [0, 1024, 8192] {
                let selected =
                    select_prefills(&block, &native, &sender, height, version, baseline, budget)?;
                let message = announcement(&block, height, version, &selected)?;
                for (scenario, receiver) in [
                    ("shared-gaps", &sender),
                    ("receiver-ahead", &ahead),
                    ("receiver-behind", &behind),
                    ("mixed-gaps", &mixed),
                ] {
                    let sizes = replay(&block, &native, &message, receiver, version)?;
                    let round_trips = u8::from(sizes.request > 0);
                    let total = sizes.announcement + sizes.request + sizes.response;
                    println!(
                        "{height},{version},{scenario},{budget},{},{},{},{},{round_trips},{total}",
                        selected.len(),
                        sizes.announcement,
                        sizes.request,
                        sizes.response
                    );
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_incremental_budget_fits_a_second_prefill() -> Result<(), StudyError> {
        let raw = include_bytes!("../../../testdata/consensus/blocks/170.bin");
        let block: bitcoin::Block = bitcoin::consensus::deserialize(raw)?;
        let native: Block = primitives::deserialize(raw)?;
        assert_eq!(block.txdata.len(), 2);
        let increment = block.txdata[1].base_size() + 1 - 6;
        let baseline = wire_len(&announcement(&block, 170, 1, &[])?)?;
        for (budget, expected) in [(increment - 1, vec![]), (increment, vec![1])] {
            let selected = select_prefills(
                &block,
                &native,
                &Inventory::default(),
                170,
                1,
                baseline,
                budget,
            )?;
            assert_eq!(selected, expected);
        }
        Ok(())
    }
}
