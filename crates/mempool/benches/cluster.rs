use bitcoin::hex::DisplayHex as _;
use bitcoin_rs_consensus::primitives::{
    Amount, Hash256, LockTime, OutPoint, Script, Sequence, Tx, TxIn, TxOut, Txid, Witness,
};
use bitcoin_rs_mempool::{Mempool, MempoolEntry, MempoolError, MempoolLimits, PrioritiseError};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug, thiserror::Error)]
enum BenchError {
    #[error(transparent)]
    Pool(#[from] MempoolError),
    #[error(transparent)]
    Priority(#[from] PrioritiseError),
    #[error(transparent)]
    Size(#[from] std::num::TryFromIntError),
}

#[derive(Clone, Copy, Debug)]
enum Shape {
    Chain,
    Fan,
    Tree,
    Branches,
    Joins,
}

fn cluster(shape: Shape, count: usize) -> Result<Vec<MempoolEntry>, BenchError> {
    let mut inputs = vec![Vec::new(); count];
    let mut outputs = vec![vec![100_000_u64]; count];
    let mut fees = vec![0; count];
    for i in (0..count).rev() {
        fees[i] = 5_000 + u64::try_from(i)? * 7_567 % 20_000;
        if i == 0 {
            break;
        }
        let mut parents = match shape {
            Shape::Chain => vec![i - 1],
            Shape::Fan => vec![0],
            Shape::Tree => vec![(i - 1) / 2],
            Shape::Branches => vec![(i - 1) & !1],
            Shape::Joins => vec![(i - 1) / 2, i.saturating_sub(2)],
        };
        parents.dedup();
        let required = outputs[i].iter().sum::<u64>() + fees[i];
        let n = u64::try_from(parents.len())?;
        for (j, parent) in parents.into_iter().enumerate() {
            inputs[i].push((parent, u32::try_from(outputs[parent].len())?));
            outputs[parent].push(required / n + if j == 0 { required % n } else { 0 });
        }
    }
    let mut entries: Vec<MempoolEntry> = Vec::with_capacity(count);
    for (i, values) in outputs.into_iter().enumerate() {
        let mut spends: Vec<_> = inputs[i]
            .iter()
            .map(|&(parent, vout)| OutPoint::new(entries[parent].txid, vout))
            .collect();
        if i == 0 {
            spends.push(OutPoint::new(
                Txid::from(Hash256::from_le_bytes(&[1; 32])),
                0,
            ));
        }
        let tx = Arc::new(Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: spends
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    script_sig: Script::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            outputs: values
                .into_iter()
                .map(|value| TxOut {
                    value: Amount::from_sat(value),
                    script_pubkey: Script::from(vec![0x51]),
                })
                .collect(),
        });
        let vsize = u32::try_from(tx.vsize())?;
        entries.push(MempoolEntry::new(
            tx,
            vsize,
            fees[i],
            u64::try_from(i)?,
            1,
            0,
        ));
    }
    Ok(entries)
}

fn record(pool: &Mempool, hash: &mut Sha256) -> Result<(), BenchError> {
    let mut n = 0;
    for chunk in pool.chunks_by_feerate() {
        hash.update(chunk.modified_fee.to_le_bytes());
        hash.update(chunk.charged_weight.to_le_bytes());
        hash.update(u64::try_from(chunk.len())?.to_le_bytes());
        for id in chunk.txids {
            hash.update(id.as_bytes());
            n += 1;
        }
    }
    assert_eq!(n, pool.len());
    Ok(())
}

fn replay(entries: &[MempoolEntry], hash: &mut Sha256) -> Result<(Duration, Duration), BenchError> {
    let mut pool = Mempool::new(MempoolLimits::default());
    let mut insert = Duration::ZERO;
    for item in entries {
        let entry = item.clone();
        let start = Instant::now();
        pool.insert_entry(entry)?;
        insert += start.elapsed();
        record(&pool, hash)?;
    }
    assert_eq!(pool.len(), entries.len());
    let mut adjust = Duration::ZERO;
    for (i, entry) in entries.iter().enumerate() {
        let delta = if i % 2 == 0 { -30_000 } else { 30_000 };
        for change in [delta, -delta] {
            let start = Instant::now();
            pool.prioritise(entry.txid, change)?;
            adjust += start.elapsed();
            record(&pool, hash)?;
        }
    }
    assert!(pool.prioritised_transactions().is_empty());
    Ok((insert, adjust))
}

fn measure(shape: Shape, count: usize, repeats: usize) -> Result<(), BenchError> {
    let entries = cluster(shape, count)?;
    replay(&entries, &mut Sha256::new())?;
    let mut hash = Sha256::new();
    let mut insert = Duration::ZERO;
    let mut adjust = Duration::ZERO;
    for _ in 0..repeats {
        let (added, changed) = replay(&entries, &mut hash)?;
        insert += added;
        adjust += changed;
    }
    println!(
        "{shape:?} {count} {repeats} {} {} {}",
        insert.as_nanos(),
        adjust.as_nanos(),
        hash.finalize().as_slice().to_lower_hex_string()
    );
    Ok(())
}

fn main() -> Result<(), BenchError> {
    println!("shape count repeats insert_ns prioritise_ns sha256");
    measure(Shape::Chain, 2, 512)?;
    for shape in [
        Shape::Chain,
        Shape::Fan,
        Shape::Tree,
        Shape::Branches,
        Shape::Joins,
    ] {
        measure(shape, 64, 1)?;
    }
    Ok(())
}
