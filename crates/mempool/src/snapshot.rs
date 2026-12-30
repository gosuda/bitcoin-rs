use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use bitcoin_rs_consensus::primitives::{
    ConsensusEncode, Hash256, Network, Tx, Txid, consensus_bytes, deserialize,
};
use hashbrown::HashMap;
use sha2::{Digest, Sha256};

use crate::{AdmissionChain, MempoolGateway, MutationResult, SubmitError, SubmitOutcome};

pub const FILE_NAME: &str = "mempool-snapshot.dat";
const MAGIC: &[u8; 8] = b"BRSMPOOL";
const VERSION: u32 = 2;
pub const DEFAULT_MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TX_BYTES: usize = 400_000;
const MAX_AGE: u64 = 14 * 24 * 60 * 60;
const MAX_SUBSET_ATTEMPTS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedTransaction {
    pub tx: Arc<Tx>,
    pub txid: Txid,
    pub time: u64,
    pub unbroadcast: bool,
    pub sigop_cost: u32,
}

impl SavedTransaction {
    fn eligible_at(&self, now: u64) -> bool {
        self.time <= now
            && now - self.time <= MAX_AGE
            && self.sigop_cost <= crate::standardness::MAX_STANDARD_TX_SIGOPS_COST
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    pub transactions: Vec<SavedTransaction>,
    pub deltas: Vec<(Txid, i64)>,
}

#[derive(Debug)]
pub struct RestoreReport {
    pub candidates: usize,
    pub restored: usize,
    pub skipped: usize,
    pub timed_out: bool,
    pub limited: usize,
    pub limited_missing_facts: usize,
    pub limited_cluster_size: usize,
    pub limited_retry_exhausted: usize,
    pub limited_subset_budget: usize,
    pub package_attempts: u64,
}

pub struct SaveOptions<'a> {
    pub network: Network,
    pub max_bytes: u64,
    pub deadline: Instant,
    pub cancelled: &'a dyn Fn() -> bool,
}

#[derive(Clone, Copy)]
pub(crate) struct SnapshotBudget<'a> {
    pub(crate) deadline: Instant,
    pub(crate) cancelled: &'a dyn Fn() -> bool,
}

impl From<Instant> for SnapshotBudget<'static> {
    fn from(deadline: Instant) -> Self {
        Self {
            deadline,
            cancelled: &|| false,
        }
    }
}

impl SnapshotBudget<'_> {
    fn check_cancelled(self) -> io::Result<()> {
        if (self.cancelled)() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }

    pub(crate) fn check(self) -> io::Result<()> {
        self.check_cancelled()?;
        check_deadline(self.deadline)
    }

    pub(crate) fn lock_for_update<T>(
        self,
        mut try_now: impl FnMut() -> Option<T>,
        mut wait_until: impl FnMut(Instant) -> Option<T>,
    ) -> Option<T> {
        self.wait(|end| {
            if let Some(guards) = try_now() {
                return Some(guards);
            }
            drop(wait_until(end));
            None
        })
    }

    pub(crate) fn wait<T>(self, mut acquire: impl FnMut(Instant) -> Option<T>) -> Option<T> {
        const POLL: std::time::Duration = std::time::Duration::from_millis(10);

        while !(self.cancelled)() {
            let now = Instant::now();
            if now >= self.deadline {
                break;
            }
            if let Some(guard) = acquire(self.deadline.min(now + POLL)) {
                return Some(guard);
            }
        }
        None
    }
}

pub struct ImportOptions<'a> {
    pub network: Network,
    pub now: u64,
    pub max_bytes: u64,
    pub deadline: Instant,
    pub cancelled: &'a dyn Fn() -> bool,
}

#[derive(Debug)]
pub struct ImportReport {
    pub candidates: usize,
    /// New commits from this import call; a concurrent removal after a commit does not reduce it. Membership is observed separately.
    pub imported: usize,
    pub skipped: usize,
    pub limited: usize,
    pub timed_out: bool,
}

enum Retain {
    All,
    Transactions,
    Nothing,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[derive(Debug, thiserror::Error)]
#[error(
    "mempool snapshot {} was renamed into place but its directory sync failed; crash durability is uncertain: {error}",
    live.display()
)]
struct PostRenameSyncFailed {
    live: PathBuf,
    #[source]
    error: io::Error,
}

fn check_deadline(deadline: Instant) -> io::Result<()> {
    if Instant::now() >= deadline {
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "mempool snapshot deadline exceeded",
        ))
    } else {
        Ok(())
    }
}

fn read_file(
    path: &Path,
    max_bytes: u64,
    budget: SnapshotBudget<'_>,
) -> io::Result<Option<Vec<u8>>> {
    budget.check()?;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !metadata.is_file() || metadata.len() > max_bytes {
        return Err(invalid("snapshot is not an ordinary bounded file"));
    }
    let mut bytes = Vec::new();
    let mut file = std::fs::File::open(path)?.take(max_bytes.saturating_add(1));
    loop {
        budget.check()?;
        if (&mut file).take(64 * 1024).read_to_end(&mut bytes)? == 0 {
            break;
        }
    }
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(invalid("snapshot exceeds its size limit"));
    }
    budget.check()?;
    Ok(Some(bytes))
}

fn checksum(bytes: &[u8], budget: SnapshotBudget<'_>) -> io::Result<[u8; 32]> {
    let mut digest = Sha256::new();
    for chunk in bytes.chunks(64 * 1024) {
        budget.check()?;
        digest.update(chunk);
    }
    budget.check()?;
    Ok(digest.finalize().into())
}

fn take<const N: usize>(input: &mut &[u8]) -> io::Result<[u8; N]> {
    let (value, rest) = input
        .split_at_checked(N)
        .ok_or_else(|| invalid("truncated snapshot"))?;
    *input = rest;
    value.try_into().map_err(|_| invalid("truncated snapshot"))
}

impl Snapshot {
    fn capture(
        gateway: &MempoolGateway,
        budget: SnapshotBudget<'_>,
        max_bytes: u64,
        max_records: usize,
    ) -> io::Result<Self> {
        let Some(pool) = budget.wait(|end| gateway.pool.try_read_until(end)) else {
            budget.check_cancelled()?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "mempool snapshot read lock busy",
            ));
        };
        let fee_deltas = pool.fee_deltas();
        if 84_u64.saturating_add(
            u64::try_from(fee_deltas.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(40),
        ) > max_bytes
        {
            return Err(invalid("too many mempool snapshot fee deltas"));
        }
        let mut deltas = Vec::with_capacity(fee_deltas.len());
        for delta in fee_deltas {
            check_deadline(budget.deadline)?;
            deltas.push(delta);
        }
        let mut bytes = 84 + u64::try_from(deltas.len()).unwrap_or(u64::MAX) * 40;
        let pool_len = pool.len();
        let mut transactions = Vec::with_capacity(pool_len.min(max_records));
        for cluster in pool.iter_clusters() {
            check_deadline(budget.deadline)?;
            let cluster_bytes: u64 = cluster.iter().map(|row| u64::from(row.size) + 17).sum();
            if transactions.len() + cluster.len() > max_records
                || bytes.saturating_add(cluster_bytes) > max_bytes
                || cluster
                    .iter()
                    .any(|row| usize::try_from(row.size).unwrap_or(usize::MAX) > MAX_TX_BYTES)
            {
                break;
            }
            bytes += cluster_bytes;
            for entry in cluster {
                transactions.push(SavedTransaction {
                    tx: Arc::clone(&entry.tx),
                    txid: entry.txid,
                    time: entry.time,
                    unbroadcast: entry.broadcast_pending && !entry.broadcast_done,
                    sigop_cost: entry.sigop_cost,
                });
            }
        }
        drop(pool);
        if transactions.len() < pool_len {
            log::warn!(
                "mempool snapshot capacity reached; saving complete families within the budget: saved={} omitted={}",
                transactions.len(),
                pool_len - transactions.len()
            );
        }
        budget.check()?;
        transactions.sort_unstable_by_key(|row| row.txid);
        budget.check()?;
        deltas.sort_unstable_by_key(|row| row.0);
        Ok(Self {
            transactions,
            deltas,
        })
    }

    pub fn encode(
        &self,
        network: Network,
        max_bytes: u64,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.write_to(&mut bytes, network, max_bytes, deadline.into())?;
        Ok(bytes)
    }

    fn write_to(
        &self,
        out: &mut impl Write,
        network: Network,
        max_bytes: u64,
        budget: SnapshotBudget<'_>,
    ) -> io::Result<u64> {
        const BATCH: usize = 512 * 1024;
        let mut hash = Sha256::new();
        let mut total = 32_u64;
        let mut flush = |bytes: &mut Vec<u8>| -> io::Result<()> {
            total = total
                .checked_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
                .filter(|&size| size <= max_bytes)
                .ok_or_else(|| invalid("snapshot exceeds its size limit"))?;
            for chunk in bytes.chunks(BATCH) {
                budget.check()?;
                hash.update(chunk);
                budget.check()?;
                out.write_all(chunk)?;
            }
            bytes.clear();
            Ok(())
        };

        let mut bytes = Vec::new();
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&VERSION.to_le_bytes());
        bytes.extend_from_slice(&network.genesis_block_hash().to_le_bytes());
        bytes.extend_from_slice(
            &u32::try_from(self.transactions.len())
                .map_err(|_| invalid("too many transactions"))?
                .to_le_bytes(),
        );
        bytes.extend_from_slice(
            &u32::try_from(self.deltas.len())
                .map_err(|_| invalid("too many fee deltas"))?
                .to_le_bytes(),
        );
        for row in &self.transactions {
            budget.check()?;
            bytes.extend_from_slice(&row.time.to_le_bytes());
            bytes.push(u8::from(row.unbroadcast));
            bytes.extend_from_slice(&row.sigop_cost.to_le_bytes());
            bytes.extend_from_slice(
                &u32::try_from(row.tx.consensus_size())
                    .map_err(|_| invalid("transaction too large"))?
                    .to_le_bytes(),
            );
            row.tx.consensus_encode(&mut bytes);
            if bytes.len() >= BATCH {
                flush(&mut bytes)?;
            }
        }
        for (txid, delta) in &self.deltas {
            budget.check()?;
            bytes.extend_from_slice(txid.as_bytes());
            bytes.extend_from_slice(&delta.to_le_bytes());
            if bytes.len() >= BATCH {
                flush(&mut bytes)?;
            }
        }
        flush(&mut bytes)?;
        budget.check()?;
        out.write_all(&hash.finalize())?;
        Ok(total)
    }

    pub fn decode(
        bytes: &[u8],
        network: Network,
        max_bytes: u64,
        deadline: Instant,
    ) -> io::Result<Self> {
        Self::decode_records(bytes, network, max_bytes, deadline.into(), Retain::All)
    }

    fn decode_records(
        bytes: &[u8],
        network: Network,
        max_bytes: u64,
        budget: SnapshotBudget<'_>,
        retain: Retain,
    ) -> io::Result<Self> {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes || bytes.len() < 84 {
            return Err(invalid("invalid snapshot size"));
        }
        let (payload, expected) = bytes.split_at(bytes.len() - 32);
        if checksum(payload, budget)?.as_slice() != expected {
            return Err(invalid("snapshot checksum mismatch"));
        }
        let mut input = payload;
        if &take::<8>(&mut input)? != MAGIC {
            return Err(invalid("invalid snapshot magic"));
        }
        if u32::from_le_bytes(take(&mut input)?) != VERSION {
            return Err(invalid("unsupported mempool snapshot version"));
        }
        if take::<32>(&mut input)? != network.genesis_block_hash().to_le_bytes() {
            return Err(invalid("mempool snapshot belongs to another network"));
        }
        let count = usize::try_from(u32::from_le_bytes(take(&mut input)?))
            .map_err(|_| invalid("transaction count overflow"))?;
        let delta_count = usize::try_from(u32::from_le_bytes(take(&mut input)?))
            .map_err(|_| invalid("fee delta count overflow"))?;
        if count > bytes.len() / 17 || delta_count > bytes.len() / 40 {
            return Err(invalid("snapshot record count exceeds its bound"));
        }
        let mut transactions = Vec::new();
        let mut ids = hashbrown::HashSet::new();
        for _ in 0..count {
            budget.check()?;
            let saved = decode_saved_transaction(&mut input)?;
            if !ids.insert(saved.txid) {
                return Err(invalid("duplicate snapshot transaction"));
            }
            if !matches!(retain, Retain::Nothing) {
                transactions.push(saved);
            }
        }
        drop(ids);
        let mut deltas = Vec::new();
        let mut ids = hashbrown::HashSet::new();
        for _ in 0..delta_count {
            budget.check()?;
            let (txid, delta) = decode_fee_delta(&mut input)?;
            if !ids.insert(txid) {
                return Err(invalid("duplicate snapshot fee delta"));
            }
            if matches!(retain, Retain::All) {
                deltas.push((txid, delta));
            }
        }
        if !input.is_empty() {
            return Err(invalid("trailing snapshot bytes"));
        }
        budget.check()?;
        transactions.sort_unstable_by_key(|row| row.txid);
        Ok(Self {
            transactions,
            deltas,
        })
    }

    pub fn order(&self) -> io::Result<Vec<usize>> {
        self.order_checked(|| Ok(()))
    }

    fn order_checked(&self, check: impl Fn() -> io::Result<()>) -> io::Result<Vec<usize>> {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;

        let count = self.transactions.len();
        let mut positions = HashMap::with_capacity(count);
        for (index, row) in self.transactions.iter().enumerate() {
            check()?;
            positions.insert(row.txid, index);
        }
        let mut children = vec![Vec::new(); count];
        let mut incoming = vec![0_usize; count];
        let mut ready = BinaryHeap::new();
        for (index, row) in self.transactions.iter().enumerate() {
            check()?;
            for input in &row.tx.inputs {
                if let Some(&parent) = positions.get(&input.previous_output.txid) {
                    children[parent].push(index);
                    incoming[index] += 1;
                }
            }
            if incoming[index] == 0 {
                ready.push(Reverse(index));
            }
        }
        drop(positions);
        let mut order = Vec::with_capacity(count);
        while let Some(Reverse(index)) = ready.pop() {
            check()?;
            order.push(index);
            for &child in &children[index] {
                check()?;
                incoming[child] -= 1;
                if incoming[child] == 0 {
                    ready.push(Reverse(child));
                }
            }
        }
        if order.len() != count {
            return Err(invalid("cyclic snapshot dependencies"));
        }
        Ok(order)
    }
}
fn decode_saved_transaction(input: &mut &[u8]) -> io::Result<SavedTransaction> {
    let time = u64::from_le_bytes(take(input)?);
    let unbroadcast = match take::<1>(input)? {
        [0] => false,
        [1] => true,
        _ => return Err(invalid("invalid initial broadcast flag")),
    };
    let sigop_cost = u32::from_le_bytes(take(input)?);
    if sigop_cost > crate::standardness::MAX_STANDARD_TX_SIGOPS_COST {
        return Err(invalid("snapshot transaction exceeds standard sigop cost"));
    }
    let len = usize::try_from(u32::from_le_bytes(take(input)?))
        .map_err(|_| invalid("transaction size overflow"))?;
    if len == 0 || len > MAX_TX_BYTES {
        return Err(invalid("snapshot transaction exceeds its size bound"));
    }
    let (raw, rest) = input
        .split_at_checked(len)
        .ok_or_else(|| invalid("truncated transaction"))?;
    *input = rest;
    let tx: Tx = deserialize(raw).map_err(|_| invalid("invalid snapshot transaction"))?;
    if consensus_bytes(&tx) != raw {
        return Err(invalid("noncanonical snapshot transaction"));
    }
    let txid = tx.txid();
    Ok(SavedTransaction {
        tx: Arc::new(tx),
        txid,
        time,
        unbroadcast,
        sigop_cost,
    })
}

fn decode_fee_delta(input: &mut &[u8]) -> io::Result<(Txid, i64)> {
    let txid = Txid(Hash256::from_le_bytes(&take(input)?));
    let delta = i64::from_le_bytes(take(input)?);
    Ok((txid, delta))
}

pub struct PreparedSnapshot {
    file: tempfile::NamedTempFile,
    network: Network,
    deadline: Instant,
    max_bytes: u64,
}

impl PreparedSnapshot {
    pub fn publish(self) -> io::Result<()> {
        self.publish_with_sync(crate::fee_history::sync_dir, &|| false)
    }

    fn publish_with_sync(
        self,
        sync: crate::fee_history::SyncDir,
        cancelled: &dyn Fn() -> bool,
    ) -> io::Result<()> {
        let budget = SnapshotBudget {
            deadline: self.deadline,
            cancelled,
        };
        let data_dir = self
            .file
            .path()
            .parent()
            .ok_or_else(|| invalid("missing staging directory"))?
            .to_path_buf();
        let live = data_dir.join(FILE_NAME);
        let validation = read_file(&live, self.max_bytes, budget).and_then(|bytes| {
            bytes
                .map(|bytes| {
                    Snapshot::decode_records(
                        &bytes,
                        self.network,
                        self.max_bytes,
                        budget,
                        Retain::Nothing,
                    )
                })
                .transpose()
        });
        match validation {
            Ok(_) => budget.check()?,
            Err(error)
                if error.kind() == io::ErrorKind::InvalidData
                    && std::fs::symlink_metadata(&live)?.is_file() =>
            {
                budget.check()?;
                let rejected = tempfile::Builder::new()
                    .prefix("mempool-snapshot-rejected-")
                    .tempdir_in(&data_dir)?;
                budget.check()?;
                std::fs::rename(&live, rejected.path().join(FILE_NAME))?;
                let path = rejected.keep();
                tracing::warn!(%error, path = %path.display(), "quarantined rejected mempool snapshot");
            }
            Err(error) => return Err(error),
        }
        self.file.persist(&live).map_err(|error| error.error)?;
        sync(&data_dir)
            .map_err(|error| io::Error::new(error.kind(), PostRenameSyncFailed { live, error }))?;
        Ok(())
    }
}

pub fn prepare(
    data_dir: &Path,
    gateway: &MempoolGateway,
    network: Network,
    max_bytes: u64,
    deadline: Instant,
) -> io::Result<PreparedSnapshot> {
    prepare_with_options(
        data_dir,
        gateway,
        SaveOptions {
            network,
            max_bytes,
            deadline,
            cancelled: &|| false,
        },
    )
}

fn prepare_with_options(
    data_dir: &Path,
    gateway: &MempoolGateway,
    options: SaveOptions<'_>,
) -> io::Result<PreparedSnapshot> {
    let started = Instant::now();
    let SaveOptions {
        network,
        max_bytes,
        deadline,
        cancelled,
    } = options;
    let budget = SnapshotBudget {
        deadline,
        cancelled,
    };
    let snapshot = Snapshot::capture(
        gateway,
        budget,
        max_bytes,
        usize::try_from(u32::MAX).unwrap_or(usize::MAX),
    )?;
    budget.check()?;
    let mut file = tempfile::Builder::new()
        .prefix("mempool-snapshot-")
        .suffix(".tmp")
        .tempfile_in(data_dir)?;
    let bytes = snapshot.write_to(&mut file, network, max_bytes, budget)?;
    budget.check()?;
    file.as_file().sync_all()?;
    budget.check()?;
    log::info!(
        "prepared mempool snapshot transactions={} bytes={bytes} elapsed_ms={}",
        snapshot.transactions.len(),
        started.elapsed().as_millis()
    );
    Ok(PreparedSnapshot {
        file,
        network,
        deadline,
        max_bytes,
    })
}

pub fn save_cancellable(
    data_dir: &Path,
    gateway: &MempoolGateway,
    options: SaveOptions<'_>,
) -> io::Result<()> {
    let cancelled = options.cancelled;
    prepare_with_options(data_dir, gateway, options)?
        .publish_with_sync(crate::fee_history::sync_dir, cancelled)
}

pub fn save(
    data_dir: &Path,
    gateway: &MempoolGateway,
    network: Network,
    max_bytes: u64,
    deadline: Instant,
) -> io::Result<()> {
    prepare(data_dir, gateway, network, max_bytes, deadline)?.publish()
}

pub fn import(
    data_dir: &Path,
    gateway: &MempoolGateway,
    chain: &dyn AdmissionChain,
    options: ImportOptions<'_>,
) -> io::Result<Option<ImportReport>> {
    let ImportOptions {
        network,
        now,
        max_bytes,
        deadline,
        cancelled,
    } = options;
    let budget = SnapshotBudget {
        deadline,
        cancelled,
    };
    let Some(bytes) = read_file(&data_dir.join(FILE_NAME), max_bytes, budget)? else {
        return Ok(None);
    };
    let snapshot =
        Snapshot::decode_records(&bytes, network, max_bytes, budget, Retain::Transactions)?;
    drop(bytes);
    budget.check()?;
    let order = snapshot.order_checked(|| budget.check())?;
    let mut report = ImportReport {
        candidates: order.len(),
        imported: 0,
        skipped: 0,
        limited: 0,
        timed_out: false,
    };
    for index in order {
        budget.check_cancelled()?;
        if Instant::now() >= deadline {
            break;
        }
        let row = &snapshot.transactions[index];
        if !row.eligible_at(now) {
            continue;
        }
        match gateway.submit_import(Arc::clone(&row.tx), row.time, chain, budget) {
            Ok(SubmitOutcome::Committed(_)) => report.imported += 1,
            Err(SubmitError::RetryExhausted) if Instant::now() >= deadline => break,
            Err(SubmitError::RetryExhausted) => report.limited += 1,
            Ok(
                SubmitOutcome::AlreadyKnown
                | SubmitOutcome::AlreadyConfirmed
                | SubmitOutcome::Held { .. },
            )
            | Err(SubmitError::Policy(_) | SubmitError::Consensus) => {}
        }
    }
    budget.check_cancelled()?;
    report.skipped = report.candidates - report.imported;
    report.timed_out = Instant::now() >= deadline;
    Ok(Some(report))
}

pub fn restore(
    data_dir: &Path,
    gateway: &MempoolGateway,
    network: Network,
    chain: &dyn AdmissionChain,
    now: u64,
    max_bytes: u64,
    deadline: Instant,
) -> io::Result<Option<RestoreReport>> {
    {
        let pool = gateway.read();
        if !pool.is_empty() || pool.fee_deltas().len() != 0 {
            return Err(invalid("snapshot restore requires a fresh mempool"));
        }
    }
    let Some(bytes) = read_file(&data_dir.join(FILE_NAME), max_bytes, deadline.into())? else {
        return Ok(None);
    };
    let snapshot = Snapshot::decode(&bytes, network, max_bytes, deadline)?;
    drop(bytes);
    restore_candidates(&snapshot, gateway, chain, now, deadline).map(Some)
}

struct RestoreGraph {
    neighbors: HashMap<Txid, Vec<Txid>>,
    confirmed: hashbrown::HashSet<Txid>,
}

fn build_restore_graph(
    snapshot: &Snapshot,
    positions: &HashMap<Txid, &SavedTransaction>,
    chain: &dyn AdmissionChain,
    deadline: Instant,
) -> io::Result<RestoreGraph> {
    let mut graph = RestoreGraph {
        neighbors: HashMap::new(),
        confirmed: hashbrown::HashSet::new(),
    };
    for row in &snapshot.transactions {
        check_deadline(deadline)?;
        let unavailable = || {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "snapshot admission chain facts unavailable",
            )
        };
        chain.snapshot(&row.tx).ok_or_else(unavailable)?;
        check_deadline(deadline)?;
        if chain.is_confirmed(row.txid).ok_or_else(unavailable)? {
            graph.confirmed.insert(row.txid);
        }
        for input in &row.tx.inputs {
            check_deadline(deadline)?;
            let point = input.previous_output;
            if positions.contains_key(&point.txid) {
                graph
                    .neighbors
                    .entry(row.txid)
                    .or_default()
                    .push(point.txid);
                graph
                    .neighbors
                    .entry(point.txid)
                    .or_default()
                    .push(row.txid);
            }
        }
    }
    Ok(graph)
}

fn collect_saved_family(
    root: Txid,
    graph: &RestoreGraph,
    max_members: usize,
    deadline: Instant,
) -> io::Result<hashbrown::HashSet<Txid>> {
    let mut members = hashbrown::HashSet::new();
    members.insert(root);
    let mut pending = vec![root];
    while let Some(id) = pending.pop() {
        check_deadline(deadline)?;
        for neighbor in graph.neighbors.get(&id).into_iter().flatten() {
            check_deadline(deadline)?;
            if members.insert(*neighbor) {
                if members.len() > max_members {
                    return Ok(members);
                }
                pending.push(*neighbor);
            }
        }
    }
    Ok(members)
}
enum FamilyRestore {
    Accepted(MutationResult),
    Rejected,
    LimitedRetryExhausted,
    LimitedSubsetBudget,
}

fn restore_family(
    family: &[&SavedTransaction],
    gateway: &MempoolGateway,
    chain: &dyn AdmissionChain,
    deadline: Instant,
    package_attempts: &mut u64,
) -> io::Result<FamilyRestore> {
    let mut attempts = 0;
    let times: HashMap<_, _> = family.iter().map(|row| (row.txid, row.time)).collect();
    for count in (1..=family.len()).rev() {
        let mut subset: Vec<_> = (0..count).collect();
        loop {
            check_deadline(deadline)?;
            if attempts == MAX_SUBSET_ATTEMPTS {
                return Ok(FamilyRestore::LimitedSubsetBudget);
            }
            attempts += 1;
            *package_attempts += 1;
            let package: Vec<_> = subset
                .iter()
                .map(|&index| Arc::clone(&family[index].tx))
                .collect();
            match gateway.submit_snapshot_cluster(&package, |tx| times[&tx.txid()], chain) {
                Ok(result) => return Ok(FamilyRestore::Accepted(result)),
                Err(crate::SubmitError::RetryExhausted) => {
                    return Ok(FamilyRestore::LimitedRetryExhausted);
                }
                Err(crate::SubmitError::Policy(_) | crate::SubmitError::Consensus) => {}
            }
            let Some(position) = (0..count)
                .rev()
                .find(|&position| subset[position] < family.len() - count + position)
            else {
                break;
            };
            subset[position] += 1;
            for next in position + 1..count {
                subset[next] = subset[next - 1] + 1;
            }
        }
    }
    Ok(FamilyRestore::Rejected)
}

fn restore_candidates(
    snapshot: &Snapshot,
    gateway: &MempoolGateway,
    chain: &dyn AdmissionChain,
    now: u64,
    deadline: Instant,
) -> io::Result<RestoreReport> {
    let order = snapshot.order()?;
    let topo_order: HashMap<Txid, usize> = order
        .iter()
        .enumerate()
        .map(|(topo, &idx)| (snapshot.transactions[idx].txid, topo))
        .collect();
    let positions: HashMap<_, _> = snapshot
        .transactions
        .iter()
        .map(|row| (row.txid, row))
        .collect();
    let eligible = |row: &SavedTransaction| row.eligible_at(now);
    for (txid, delta) in &snapshot.deltas {
        gateway
            .prioritise(*txid, *delta)
            .map_err(|_| invalid("snapshot fee delta overflow"))?;
    }
    let mut report = RestoreReport {
        candidates: snapshot.transactions.len(),
        restored: 0,
        skipped: snapshot.transactions.len(),
        timed_out: false,
        limited: 0,
        limited_missing_facts: 0,
        limited_cluster_size: 0,
        limited_retry_exhausted: 0,
        limited_subset_budget: 0,
        package_attempts: 0,
    };
    let graph = match build_restore_graph(snapshot, &positions, chain, deadline) {
        Ok(graph) => graph,
        Err(error) => {
            if error.kind() == io::ErrorKind::TimedOut {
                report.timed_out = true;
            } else {
                report.limited = report.candidates;
                report.limited_missing_facts = report.candidates;
            }
            return Ok(report);
        }
    };
    let max_members = usize::try_from(gateway.read().limits.cluster_count).unwrap_or(usize::MAX);
    let mut processed = hashbrown::HashSet::new();
    for index in order {
        if check_deadline(deadline).is_err() {
            report.timed_out = true;
            break;
        }
        let row = &snapshot.transactions[index];
        if processed.contains(&row.txid) {
            continue;
        }
        let Ok(family) = collect_saved_family(row.txid, &graph, max_members, deadline) else {
            report.timed_out = true;
            break;
        };
        let newly_processed = family
            .iter()
            .filter(|&&id| {
                processed.insert(id) && eligible(positions[&id]) && !graph.confirmed.contains(&id)
            })
            .count();
        if family.len() > max_members {
            report.limited += newly_processed;
            report.limited_cluster_size += newly_processed;
            continue;
        }
        let mut candidates: Vec<_> = family
            .iter()
            .filter(|id| eligible(positions[*id]) && !graph.confirmed.contains(*id))
            .map(|id| positions[id])
            .collect();
        candidates.sort_unstable_by_key(|row| topo_order[&row.txid]);
        match restore_family(
            &candidates,
            gateway,
            chain,
            deadline,
            &mut report.package_attempts,
        ) {
            Ok(FamilyRestore::Accepted(result)) => {
                for change in result.changes {
                    let id = Txid(change.txid);
                    if let Some(saved) = positions.get(&id)
                        && saved.unbroadcast
                    {
                        gateway.set_pending_broadcast(saved.tx.wtxid());
                    }
                }
            }
            Ok(FamilyRestore::LimitedRetryExhausted) => {
                report.limited += candidates.len();
                report.limited_retry_exhausted += candidates.len();
            }
            Ok(FamilyRestore::LimitedSubsetBudget) => {
                report.limited += candidates.len();
                report.limited_subset_budget += candidates.len();
            }
            Ok(FamilyRestore::Rejected) => {}
            Err(_) => {
                report.timed_out = true;
                break;
            }
        }
    }
    report.timed_out |= check_deadline(deadline).is_err();
    report.restored = gateway.read().len();
    report.skipped = report.candidates.saturating_sub(report.restored);
    Ok(report)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        AdmissionOrigin, ChainAdmissionSnapshot, LocalOrigin, Mempool, MempoolLimits, PrevoutMeta,
    };
    use bitcoin_rs_consensus::ValidationEngine;
    use bitcoin_rs_consensus::primitives::{
        Amount, LockTime, OutPoint, Script, Sequence, TxIn, TxOut, Witness,
    };
    use parking_lot::{Mutex, RwLock};
    use std::time::Duration;

    type TestResult = Result<(), crate::test_error::TestError>;
    const NOW: u64 = 2_000_000;
    const INTERRUPTED_STAGE: &str = "mempool-snapshot-interrupted.tmp";

    mod restore_model {
        use super::*;

        const LINK_RECORDS: u64 = 8;

        #[expect(
            clippy::expect_used,
            reason = "every generated graph index and output count is bounded by four"
        )]
        fn graph(
            parents: &[Vec<usize>],
            fees: u32,
            nonfinal: u32,
            chain_state: u8,
        ) -> (Snapshot, Coins) {
            let mut rows: Vec<SavedTransaction> = Vec::new();
            let mut coins = Coins {
                outputs: Vec::new(),
                height: 100,
                coinbase: false,
            };
            for (index, inputs) in parents.iter().enumerate() {
                let mut funding = Vec::new();
                if inputs.is_empty() {
                    let point = OutPoint::new(
                        Txid(Hash256::from_le_bytes(
                            &[u8::try_from(index + 40).expect("small graph"); 32],
                        )),
                        0,
                    );
                    coins.outputs.push((point, output(100_000)));
                    funding.push((point, 100_000));
                } else {
                    for &parent in inputs {
                        let slot = parents[..index]
                            .iter()
                            .filter(|edges| edges.contains(&parent))
                            .count();
                        funding.push((
                            OutPoint::new(
                                rows[parent].txid,
                                u32::try_from(slot).expect("small graph"),
                            ),
                            rows[parent].tx.outputs[slot].value.to_sat(),
                        ));
                    }
                }
                let available = funding.iter().map(|(_, value)| value).sum::<u64>()
                    - if fees & (1 << index) == 0 { 0 } else { 2_000 };
                let outputs = parents
                    .iter()
                    .filter(|edges| edges.contains(&index))
                    .count()
                    + 1;
                let outputs = u64::try_from(outputs).expect("small graph");
                let mut tx = spend(funding[0].0, available);
                tx.inputs = funding
                    .iter()
                    .map(|(point, _)| {
                        let mut input = tx.inputs[0].clone();
                        input.previous_output = *point;
                        input
                    })
                    .collect();
                tx.outputs = (0..outputs)
                    .map(|slot| {
                        output(
                            available / outputs + if slot == 0 { available % outputs } else { 0 },
                        )
                    })
                    .collect();
                if nonfinal & (1 << index) != 0 {
                    tx.lock_time = LockTime::from_consensus(150);
                    tx.inputs[0].sequence = Sequence::ZERO;
                }
                rows.push(SavedTransaction {
                    txid: tx.txid(),
                    tx: Arc::new(tx),
                    time: NOW - u64::try_from(index).expect("small graph"),
                    unbroadcast: index % 2 == 0,
                    sigop_cost: 0,
                });
            }
            if (1..=3).contains(&chain_state) {
                let root = &rows[0];
                coins
                    .outputs
                    .retain(|(point, _)| *point != root.tx.inputs[0].previous_output);
                if chain_state == 1 || chain_state == 3 {
                    coins
                        .outputs
                        .extend(root.tx.outputs.iter().enumerate().map(|(slot, out)| {
                            (
                                OutPoint::new(root.txid, u32::try_from(slot).expect("small graph")),
                                out.clone(),
                            )
                        }));
                }
            }
            if chain_state == 3 || chain_state == 4 {
                rows[0].time = NOW - MAX_AGE - 1;
            }
            (
                Snapshot {
                    transactions: rows,
                    deltas: Vec::new(),
                },
                coins,
            )
        }

        fn membership(gateway: &MempoolGateway, ids: &[Txid]) -> u32 {
            let pool = gateway.read();
            ids.iter().enumerate().fold(0, |mask, (index, id)| {
                mask | if pool.contains_txid(id) {
                    1 << index
                } else {
                    0
                }
            })
        }

        #[test]
        fn generated_small_graphs_match_direct_gateway_maximal_subsets() -> TestResult {
            let shapes = [
                vec![vec![], vec![0]],
                vec![vec![], vec![0], vec![1]],
                vec![vec![], vec![0], vec![0]],
                vec![vec![], vec![], vec![0, 1]],
                vec![vec![], vec![0], vec![0], vec![1, 2]],
            ];
            let mut comparisons = 0;
            for (shape, parents) in shapes.iter().enumerate() {
                for fees in 0..1_u32 << parents.len() {
                    for nonfinal in 0..1_u32 << parents.len() {
                        for state in 0..5 {
                            let (mut snapshot, chain) = graph(parents, fees, nonfinal, state);
                            let ids: Vec<_> =
                                snapshot.transactions.iter().map(|row| row.txid).collect();
                            for capacity in
                                [0, crate::entry_memory_usage(&snapshot.transactions[0].tx)]
                            {
                                let mut best = vec![0_u32];
                                for mask in 1..1_u32 << parents.len() {
                                    let control = gateway(
                                        MempoolLimits {
                                            max_total_bytes: capacity,
                                            ..Default::default()
                                        },
                                        None,
                                    );
                                    let package: Vec<_> = snapshot
                                        .transactions
                                        .iter()
                                        .enumerate()
                                        .filter(|(index, _)| mask & (1 << index) != 0)
                                        .filter(|(index, _)| {
                                            !((state == 3 || state == 4) && *index == 0)
                                        })
                                        .map(|(_, row)| Arc::clone(&row.tx))
                                        .collect();
                                    if control
                                        .submit_snapshot_cluster(&package, |_| NOW, &chain)
                                        .is_ok()
                                    {
                                        let admitted = membership(&control, &ids);
                                        match admitted.count_ones().cmp(&best[0].count_ones()) {
                                            std::cmp::Ordering::Greater => best = vec![admitted],
                                            std::cmp::Ordering::Equal => best.push(admitted),
                                            std::cmp::Ordering::Less => {}
                                        }
                                    }
                                }
                                for reversed in [false, true] {
                                    if reversed {
                                        snapshot.transactions.reverse();
                                    }
                                    let target = gateway(
                                        MempoolLimits {
                                            max_total_bytes: capacity,
                                            ..Default::default()
                                        },
                                        None,
                                    );
                                    let report = restore_candidates(
                                        &snapshot,
                                        &target,
                                        &chain,
                                        NOW,
                                        deadline(),
                                    )?;
                                    assert!(!report.timed_out);
                                    assert_eq!(report.limited, 0);
                                    let actual = membership(&target, &ids);
                                    assert!(
                                        best.contains(&actual),
                                        "shape={shape} fees={fees:b} nonfinal={nonfinal:b} state={state} capacity={capacity} reversed={reversed}: actual={actual:b} best={best:?}"
                                    );
                                    comparisons += 1;
                                    if reversed {
                                        snapshot.transactions.reverse();
                                    }
                                }
                            }
                        }
                    }
                }
            }
            eprintln!(
                "compared {comparisons} generated restore outcomes with direct gateway subsets"
            );
            Ok(())
        }

        #[test]
        fn search_limits_do_not_commit_a_parent_before_subset_search_finishes() -> TestResult {
            for (count, nonfinal_children) in [
                (8, true),
                (9, true),
                (25, false),
                (26, false),
                (64, false),
                (65, false),
            ] {
                let funding = OutPoint::new(Txid(Hash256::from_le_bytes(&[32; 32])), 0);
                let chain = Coins {
                    outputs: vec![(funding, output(100_000))],
                    height: 100,
                    coinbase: false,
                };
                let mut point = funding;
                let mut rows = Vec::new();
                for index in 0..count {
                    let mut tx = spend(point, 90_000);
                    if index != 0 && nonfinal_children {
                        tx.lock_time = LockTime::from_consensus(150);
                        tx.inputs[0].sequence = Sequence::ZERO;
                    }
                    point = OutPoint::new(tx.txid(), 0);
                    rows.push(SavedTransaction {
                        txid: tx.txid(),
                        tx: Arc::new(tx),
                        time: NOW,
                        unbroadcast: true,
                        sigop_cost: 0,
                    });
                }
                let control = gateway(MempoolLimits::default(), None);
                admit(&control, &rows[0].tx, &chain)?;
                assert_eq!(control.read().len(), 1, "the parent can enter alone");
                let snapshot = Snapshot {
                    transactions: rows,
                    deltas: Vec::new(),
                };
                let seen = Arc::new(Seen::default());
                let target = gateway(MempoolLimits::default(), Some(Arc::clone(&seen)));
                let report = restore_candidates(&snapshot, &target, &chain, NOW, deadline())?;
                assert!(!report.timed_out);
                if count == 8 {
                    assert_eq!((report.restored, report.limited), (1, 0));
                    assert!(report.package_attempts <= 255);
                    assert_eq!(seen.0.lock().len(), 1);
                } else if matches!(count, 25 | 26 | 64) {
                    assert_eq!(
                        (report.restored, report.limited, report.package_attempts),
                        (count, 0, 1)
                    );
                    assert_eq!(seen.0.lock().len(), 1);
                } else {
                    assert_eq!((report.restored, report.limited), (0, count));
                    assert!(
                        seen.0.lock().is_empty(),
                        "failed searches publish no commits"
                    );
                    assert_eq!(target.read().sequence_number(), 0);
                    assert_eq!(
                        report.package_attempts,
                        if count == 9 {
                            u64::try_from(MAX_SUBSET_ATTEMPTS)?
                        } else {
                            0
                        }
                    );
                    assert_eq!(
                        report.limited_subset_budget,
                        if count == 9 { count } else { 0 }
                    );
                    assert_eq!(
                        report.limited_cluster_size,
                        if count == 65 { count } else { 0 }
                    );
                    assert_eq!(report.limited_missing_facts, 0);
                    assert_eq!(report.limited_retry_exhausted, 0);
                }
            }
            Ok(())
        }

        #[test]
        fn deadline_exhaustion_leaves_the_current_family_uncommitted() -> TestResult {
            let rows = saved_ancestor_chain(3);
            let members: Vec<_> = rows.iter().collect();
            let target = gateway(MempoolLimits::default(), None);
            let (prefix_chain, prefix, _) = family();
            admit(&target, &prefix, &prefix_chain)?;
            let sequence = target.read().sequence_number();
            let chain = AncestorReads {
                calls: std::sync::atomic::AtomicUsize::new(0),
                confirmation_calls: std::sync::atomic::AtomicUsize::new(0),
                entered: None,
                release: Mutex::new(None),
            };
            let mut attempts = 0;
            let error = restore_family(&members, &target, &chain, Instant::now(), &mut attempts)
                .err()
                .ok_or("expired deadline must stop subset search")?;
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert_eq!(attempts, 0);
            assert_eq!(chain.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
            assert_eq!(target.read().len(), 1);
            assert!(target.read().contains_txid(&prefix.txid()));
            assert_eq!(target.read().sequence_number(), sequence);
            Ok(())
        }

        #[test]
        fn eight_member_rejection_exhausts_exactly_all_nonempty_subsets() -> TestResult {
            let snapshot = Snapshot {
                transactions: saved_ancestor_chain(8),
                deltas: Vec::new(),
            };
            let target = gateway(MempoolLimits::default(), None);
            let chain = Coins {
                outputs: Vec::new(),
                height: 100,
                coinbase: false,
            };
            let report = restore_candidates(&snapshot, &target, &chain, NOW, deadline())?;
            assert_eq!(
                (report.restored, report.limited, report.package_attempts),
                (0, 0, 255)
            );
            assert!(!report.timed_out);
            assert_eq!(target.read().sequence_number(), 0);
            Ok(())
        }

        #[test]
        fn subset_selection_respects_an_already_committed_pool_prefix() -> TestResult {
            let (snapshot, mut chain) = graph(&[vec![], vec![0]], 1, 0, 0);
            let funding = OutPoint::new(Txid(Hash256::from_le_bytes(&[61; 32])), 0);
            chain.outputs.push((funding, output(100_000)));
            let prefix = spend(funding, 99_000);
            let ids: Vec<_> = snapshot.transactions.iter().map(|row| row.txid).collect();
            let family: Vec<_> = snapshot.transactions.iter().collect();
            let parent_size = crate::entry_memory_usage(&family[0].tx);
            let child_size = crate::entry_memory_usage(&family[1].tx) + LINK_RECORDS;
            for budget in [parent_size, parent_size + child_size] {
                let capacity = crate::entry_memory_usage(&prefix) + budget;
                let mut best = vec![0_u32];
                for mask in 1..4 {
                    let control = gateway(
                        MempoolLimits {
                            max_total_bytes: capacity,
                            ..Default::default()
                        },
                        None,
                    );
                    admit(&control, &prefix, &chain)?;
                    let package: Vec<_> = family
                        .iter()
                        .enumerate()
                        .filter(|(index, _)| mask & (1 << index) != 0)
                        .map(|(_, row)| Arc::clone(&row.tx))
                        .collect();
                    if control
                        .submit_snapshot_cluster(&package, |_| NOW, &chain)
                        .is_ok()
                    {
                        let admitted = membership(&control, &ids);
                        match admitted.count_ones().cmp(&best[0].count_ones()) {
                            std::cmp::Ordering::Greater => best = vec![admitted],
                            std::cmp::Ordering::Equal => best.push(admitted),
                            std::cmp::Ordering::Less => {}
                        }
                    }
                }
                let target = gateway(
                    MempoolLimits {
                        max_total_bytes: capacity,
                        ..Default::default()
                    },
                    None,
                );
                admit(&target, &prefix, &chain)?;
                let mut attempts = 0;
                assert!(matches!(
                    restore_family(&family, &target, &chain, deadline(), &mut attempts)?,
                    FamilyRestore::Accepted(_)
                ));
                assert!(best.contains(&membership(&target, &ids)));
                assert!(
                    target.read().contains_txid(&prefix.txid()),
                    "restore must not evict its prefix"
                );
            }
            Ok(())
        }
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    struct Coins {
        outputs: Vec<(OutPoint, TxOut)>,
        height: u32,
        coinbase: bool,
    }
    impl AdmissionChain for Coins {
        fn snapshot(&self, _: &Tx) -> Option<ChainAdmissionSnapshot> {
            Some(ChainAdmissionSnapshot {
                prevouts: self.outputs.clone(),
                height: self.height,
                prevout_meta: self
                    .outputs
                    .iter()
                    .map(|(point, _)| {
                        (
                            *point,
                            PrevoutMeta {
                                height: 1,
                                mtp: 0,
                                coinbase: self.coinbase,
                            },
                        )
                    })
                    .collect(),
                ..Default::default()
            })
        }

        fn is_confirmed(&self, txid: Txid) -> Option<bool> {
            Some(self.outputs.iter().any(|(point, _)| point.txid == txid))
        }
    }

    #[derive(Default)]
    struct Seen(Mutex<Vec<crate::MutationEnvelope>>);
    impl crate::MempoolObserver for Seen {
        fn on_mutation(&self, batch: &crate::MutationEnvelope) {
            self.0.lock().push(batch.clone());
        }
    }

    fn gateway(limits: MempoolLimits, seen: Option<Arc<Seen>>) -> MempoolGateway {
        MempoolGateway::new(
            Arc::new(RwLock::new(Mempool::new(limits))),
            seen.map(|observer| {
                let leg: Arc<dyn crate::MempoolObserver> = observer;
                (leg, crate::BodyInterest::Metadata)
            }),
            ValidationEngine::Native,
            None,
        )
    }
    fn output(value: u64) -> TxOut {
        TxOut {
            value: Amount::from_sat(value),
            script_pubkey: Script::from_bytes(
                [vec![0, 32], Sha256::digest([0x51]).to_vec()].concat(),
            ),
        }
    }

    fn spend(point: OutPoint, value: u64) -> Tx {
        Tx {
            version: 2,
            lock_time: LockTime::ZERO,
            inputs: vec![TxIn {
                previous_output: point,
                script_sig: Script::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_stack(vec![vec![0x51]]),
            }],
            outputs: vec![output(value)],
        }
    }

    fn family() -> (Coins, Tx, Tx) {
        let point = OutPoint::new(Txid(Hash256::from_le_bytes(&[7; 32])), 0);
        let parent = spend(point, 99_000);
        let child = spend(OutPoint::new(parent.txid(), 0), 98_000);
        (
            Coins {
                outputs: vec![(point, output(100_000))],
                height: 100,
                coinbase: true,
            },
            parent,
            child,
        )
    }

    fn admit(gateway: &MempoolGateway, tx: &Tx, chain: &dyn AdmissionChain) -> TestResult {
        gateway.submit_transaction(
            Arc::new(tx.clone()),
            AdmissionOrigin::Rpc,
            None,
            NOW - 10,
            chain,
        )?;
        Ok(())
    }

    fn import_options() -> ImportOptions<'static> {
        ImportOptions {
            network: Network::Regtest,
            now: NOW,
            max_bytes: DEFAULT_MAX_BYTES,
            deadline: deadline(),
            cancelled: &|| false,
        }
    }

    // MPL-01, MPL-02, POL-02
    #[test]
    fn live_import_only_publishes_new_members_and_preserves_local_priorities() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, child) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        admit(&source, &child, &chain)?;
        source.prioritise(parent.txid(), 500)?;
        source.prioritise(child.txid(), 750)?;
        source.prioritise(Txid(Hash256::from_le_bytes(&[88; 32])), i64::MAX)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        for resident in [false, true] {
            let seen = Arc::new(Seen::default());
            let target = gateway(MempoolLimits::default(), Some(Arc::clone(&seen)));
            if resident {
                target.submit_transaction(
                    Arc::new(parent.clone()),
                    AdmissionOrigin::Rpc,
                    None,
                    NOW - 20,
                    &chain,
                )?;
                seen.0.lock().clear();
            }
            target.prioritise(parent.txid(), 20)?;
            let history = target.read().estimator_history();
            let before = target.read().sequence_number();
            let expected = if resident { 1 } else { 2 };
            for imported in [expected, 0] {
                let report = import(dir.path(), &target, &chain, import_options())?
                    .ok_or("missing snapshot")?;
                assert_eq!(
                    (report.candidates, report.imported, report.skipped),
                    (2, imported, 2 - imported)
                );
                assert!(!report.timed_out);
                let pool = target.read();
                assert_eq!(pool.sequence_number(), before + u64::try_from(expected)?);
                assert_eq!(pool.fee_deltas().collect::<Vec<_>>(), [(parent.txid(), 20)]);
                let first = pool.entry_by_txid(&parent.txid()).ok_or("missing parent")?;
                assert_eq!(first.time, if resident { NOW - 20 } else { NOW - 10 });
                assert_eq!(first.unbroadcast, resident);
                let second = pool.entry_by_txid(&child.txid()).ok_or("missing child")?;
                assert_eq!((second.time, second.ancestor_fee_delta), (NOW - 10, 20));
                assert!(!second.unbroadcast);
                assert!(pool.estimator_history() == history);
            }
            let batches = seen.0.lock();
            assert_eq!(batches.len(), expected);
            assert!(
                batches
                    .iter()
                    .all(|batch| batch.origin == AdmissionOrigin::Snapshot)
            );
            assert_eq!(
                batches[expected - 1].result.changes[0].txid,
                Hash256::from(child.txid())
            );
        }
        Ok(())
    }

    #[test]
    fn import_and_restore_accept_exactly_fourteen_days_but_not_one_second_more() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let source = gateway(MempoolLimits::default(), None);
        let txid = parent.txid();
        source.submit_transaction(Arc::new(parent), AdmissionOrigin::Rpc, None, NOW, &chain)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let cutoff = NOW + 14 * 86_400;
        for (now, expected) in [(cutoff, true), (cutoff + 1, false)] {
            let live = gateway(MempoolLimits::default(), None);
            let options = ImportOptions {
                now,
                ..import_options()
            };
            let report = import(dir.path(), &live, &chain, options)?.ok_or("missing snapshot")?;
            assert_eq!(report.imported, usize::from(expected));
            assert_eq!(live.read().contains_txid(&txid), expected);

            let restored = gateway(MempoolLimits::default(), None);
            let report = restore(
                dir.path(),
                &restored,
                Network::Regtest,
                &chain,
                now,
                DEFAULT_MAX_BYTES,
                deadline(),
            )?
            .ok_or("missing snapshot")?;
            assert_eq!(report.restored, usize::from(expected));
            assert_eq!(restored.read().contains_txid(&txid), expected);
        }
        Ok(())
    }

    // POL-02, POL-03, POL-04
    #[test]
    fn live_import_rechecks_coins_scripts_fees_and_dates_without_saved_deltas() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let mut bad_witness = parent.clone();
        bad_witness.inputs[0].witness = Witness::from_stack(vec![vec![0]]);
        let zero_fee = spend(parent.inputs[0].previous_output, 100_000);
        let spent = Coins {
            outputs: Vec::new(),
            height: 100,
            coinbase: false,
        };
        let mut confirmed = Coins {
            outputs: chain.outputs.clone(),
            height: 100,
            coinbase: false,
        };
        confirmed
            .outputs
            .push((OutPoint::new(parent.txid(), 0), parent.outputs[0].clone()));
        for (tx, time, live) in [
            (&parent, NOW, &spent),
            (&parent, NOW, &confirmed),
            (&bad_witness, NOW, &chain),
            (&zero_fee, NOW, &chain),
            (&parent, NOW + 1, &chain),
            (&parent, NOW - MAX_AGE - 1, &chain),
        ] {
            let snapshot = Snapshot {
                transactions: vec![SavedTransaction {
                    tx: Arc::new(tx.clone()),
                    txid: tx.txid(),
                    time,
                    unbroadcast: true,
                    sigop_cost: 0,
                }],
                deltas: vec![(tx.txid(), 10_000)],
            };
            std::fs::write(
                dir.path().join(FILE_NAME),
                snapshot.encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?,
            )?;
            let target = gateway(MempoolLimits::default(), None);
            let report =
                import(dir.path(), &target, live, import_options())?.ok_or("missing snapshot")?;
            assert_eq!((report.imported, report.skipped), (0, 1));
            assert!(target.read().is_empty());
            assert_eq!(target.read().fee_deltas().len(), 0);
            assert_eq!(target.read().sequence_number(), 0);
        }
        Ok(())
    }

    // MPL-02, POL-03
    #[test]
    fn live_import_never_replaces_expires_or_trims_residents() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (mut chain, resident, _) = family();
        let other = OutPoint::new(Txid(Hash256::from_le_bytes(&[44; 32])), 0);
        chain.outputs.push((other, output(100_000)));
        let capacity = crate::entry_memory_usage(&resident) * 3 / 2;
        for (point, value, max_total_bytes, resident_time, accepted) in [
            (resident.inputs[0].previous_output, 10_000, 0, NOW, false),
            (other, 10_000, capacity, NOW, false),
            (other, 99_900, capacity, NOW, false),
            (other, 10_000, 0, NOW - MAX_AGE - 100, true),
        ] {
            let target = gateway(
                MempoolLimits {
                    max_total_bytes,
                    ..Default::default()
                },
                None,
            );
            target.submit_transaction(
                Arc::new(resident.clone()),
                AdmissionOrigin::Rpc,
                None,
                resident_time,
                &chain,
            )?;
            let before = target.read().sequence_number();
            let floor = target.read().min_fee_sat_per_kvb(NOW);
            let source = gateway(MempoolLimits::default(), None);
            let tx = spend(point, value);
            admit(&source, &tx, &chain)?;
            save(
                dir.path(),
                &source,
                Network::Regtest,
                DEFAULT_MAX_BYTES,
                deadline(),
            )?;
            let report =
                import(dir.path(), &target, &chain, import_options())?.ok_or("missing snapshot")?;
            assert_eq!(report.imported, usize::from(accepted));
            let pool = target.read();
            assert!(pool.contains_txid(&resident.txid()));
            assert_eq!(pool.contains_txid(&tx.txid()), accepted);
            assert_eq!(pool.sequence_number(), before + u64::from(accepted));
            assert_eq!(pool.min_fee_sat_per_kvb(NOW), floor);
        }
        Ok(())
    }

    // MPL-04
    #[test]
    fn live_import_rejects_invalid_tails_before_admission_and_honors_deadlines() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, child) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        admit(&source, &child, &chain)?;
        let target = gateway(MempoolLimits::default(), None);
        admit(&target, &parent, &chain)?;
        target.prioritise(parent.txid(), 123)?;
        let before = target.read().sequence_number();
        let load = |max_bytes, deadline| {
            import(
                dir.path(),
                &target,
                &chain,
                ImportOptions {
                    max_bytes,
                    deadline,
                    ..import_options()
                },
            )
        };
        assert!(load(DEFAULT_MAX_BYTES, deadline())?.is_none());
        let mut snapshot =
            Snapshot::capture(&source, deadline().into(), DEFAULT_MAX_BYTES, usize::MAX)?;
        snapshot.deltas = vec![(child.txid(), 1), (child.txid(), 2)];
        let path = dir.path().join(FILE_NAME);
        let invalid = snapshot.encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?;
        std::fs::write(&path, &invalid)?;
        assert!(
            matches!(load(DEFAULT_MAX_BYTES, deadline()), Err(error) if error.kind() == io::ErrorKind::InvalidData)
        );
        assert_eq!(std::fs::read(&path)?, invalid);
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        assert!(
            matches!(load(84, deadline()), Err(error) if error.kind() == io::ErrorKind::InvalidData)
        );
        assert!(
            matches!(load(DEFAULT_MAX_BYTES, Instant::now()), Err(error) if error.kind() == io::ErrorKind::TimedOut)
        );
        let guard = target.read();
        let result = load(
            DEFAULT_MAX_BYTES,
            Instant::now() + Duration::from_millis(50),
        );
        drop(guard);
        match result {
            Ok(Some(report)) => assert!(report.timed_out && report.imported == 0),
            Err(error) => assert_eq!(error.kind(), io::ErrorKind::TimedOut),
            Ok(None) => return Err("missing snapshot".into()),
        }
        let pool = target.read();
        assert_eq!(pool.sequence_number(), before);
        assert!(pool.contains_txid(&parent.txid()));
        assert!(!pool.contains_txid(&child.txid()));
        assert_eq!(
            pool.fee_deltas().collect::<Vec<_>>(),
            [(parent.txid(), 123)]
        );
        Ok(())
    }

    #[test]
    fn live_save_preserves_pending_intent_while_sends_are_in_flight() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        source.mark_broadcast(parent.wtxid());
        source.mark_broadcast(parent.wtxid());
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        source.restore_unbroadcast(parent.wtxid());
        source.restore_unbroadcast(parent.wtxid());
        assert!(
            source
                .read()
                .entry_by_txid(&parent.txid())
                .ok_or("missing parent")?
                .unbroadcast
        );
        let restored = gateway(MempoolLimits::default(), None);
        restore(
            dir.path(),
            &restored,
            Network::Regtest,
            &chain,
            NOW,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?
        .ok_or("missing snapshot")?;
        let pending: Vec<_> = restored
            .read()
            .unbroadcast_transactions()
            .map(|(txid, _, _)| txid)
            .collect();
        assert_eq!(pending, [parent.txid()]);
        Ok(())
    }

    #[test]
    fn live_save_after_a_committed_send_or_for_a_peer_entry_restores_no_pending() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let local = gateway(MempoolLimits::default(), None);
        admit(&local, &parent, &chain)?;
        local.mark_broadcast(parent.wtxid());
        local.commit_broadcast(parent.wtxid());
        save(
            dir.path(),
            &local,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let restored = gateway(MempoolLimits::default(), None);
        restore(
            dir.path(),
            &restored,
            Network::Regtest,
            &chain,
            NOW,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?
        .ok_or("missing snapshot")?;
        assert_eq!(restored.read().unbroadcast_transactions().count(), 0);
        let peer_dir = tempfile::tempdir()?;
        let peer_source = gateway(MempoolLimits::default(), None);
        peer_source.submit_transaction(
            Arc::new(parent.clone()),
            AdmissionOrigin::Peer(crate::PeerToken {
                endpoint: None,
                addr: None,
                connection_id: 1,
            }),
            None,
            NOW - 10,
            &chain,
        )?;
        peer_source.mark_broadcast(parent.wtxid());
        peer_source.mark_broadcast(parent.wtxid());
        save(
            peer_dir.path(),
            &peer_source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let peer_restored = gateway(MempoolLimits::default(), None);
        restore(
            peer_dir.path(),
            &peer_restored,
            Network::Regtest,
            &chain,
            NOW,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?
        .ok_or("missing snapshot")?;
        assert_eq!(peer_restored.read().unbroadcast_transactions().count(), 0);
        Ok(())
    }

    struct ExpireCommittedTarget {
        gateway: std::sync::OnceLock<Arc<MempoolGateway>>,
        target: Txid,
        fired: std::sync::atomic::AtomicBool,
    }

    impl crate::MempoolObserver for ExpireCommittedTarget {
        fn on_mutation(&self, batch: &crate::MutationEnvelope) {
            if !batch
                .result
                .changes
                .iter()
                .any(|change| Txid(change.txid) == self.target)
            {
                return;
            }
            if self.fired.swap(true, std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            if let Some(gateway) = self.gateway.get() {
                let _ = gateway.expire(
                    AdmissionOrigin::Rpc,
                    NOW + crate::policy::MEMPOOL_EXPIRY_SECS + 1,
                );
            }
        }
    }

    #[test]
    fn import_counts_a_commit_removed_by_a_separate_mutation() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let observer = Arc::new(ExpireCommittedTarget {
            gateway: std::sync::OnceLock::new(),
            target: parent.txid(),
            fired: std::sync::atomic::AtomicBool::new(false),
        });
        let leg: Arc<dyn crate::MempoolObserver> = observer.clone();
        let target = Arc::new(MempoolGateway::new(
            Arc::new(RwLock::new(Mempool::new(MempoolLimits::default()))),
            Some((leg, crate::BodyInterest::Metadata)),
            ValidationEngine::Native,
            None,
        ));
        observer.gateway.set(Arc::clone(&target)).ok();
        let report =
            import(dir.path(), &target, &chain, import_options())?.ok_or("missing snapshot")?;
        assert!(observer.fired.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(
            (report.candidates, report.imported, report.skipped),
            (1, 1, 0)
        );
        assert!(!target.read().contains_txid(&parent.txid()));
        Ok(())
    }

    // MPL-04
    #[test]
    fn live_import_reports_unavailable_facts_and_closed_admission_without_mutation() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let target = Arc::new(gateway(MempoolLimits::default(), None));
        let load = |live: &dyn AdmissionChain| {
            import(dir.path(), &target, live, import_options())?
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        };
        let unavailable = load(&UnreadableConfirmation)?;
        assert_eq!((unavailable.imported, unavailable.limited), (0, 1));
        let change = target.begin_chain_change()?;
        let closed = load(&chain)?;
        assert_eq!((closed.imported, closed.limited), (0, 1));
        assert_eq!(target.read().sequence_number(), 0);
        change.finish()?;
        let open = load(&chain)?;
        assert_eq!((open.imported, open.limited), (1, 0));
        assert!(target.read().contains_txid(&parent.txid()));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn live_import_and_save_refuse_a_symlink_at_the_fixed_name() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let path = dir.path().join(FILE_NAME);
        let other = dir.path().join("operator-snapshot");
        std::fs::rename(&path, &other)?;
        let original = std::fs::read(&other)?;
        std::os::unix::fs::symlink(&other, &path)?;
        let target = gateway(MempoolLimits::default(), None);
        assert!(matches!(
            import(dir.path(), &target, &chain, import_options()),
            Err(error) if error.kind() == io::ErrorKind::InvalidData
        ));
        assert!(target.read().is_empty());
        assert!(
            save(
                dir.path(),
                &target,
                Network::Regtest,
                DEFAULT_MAX_BYTES,
                deadline()
            )
            .is_err()
        );
        assert_eq!(std::fs::read_link(path)?, other);
        assert_eq!(std::fs::read(other)?, original);
        Ok(())
    }

    #[test]
    fn live_import_cancellation_keeps_only_the_committed_prefix() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, child) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        admit(&source, &child, &chain)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let target = gateway(MempoolLimits::default(), None);
        let cancelled = || target.read().contains_txid(&parent.txid());
        let result = import(
            dir.path(),
            &target,
            &chain,
            ImportOptions {
                cancelled: &cancelled,
                ..import_options()
            },
        );
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Interrupted));
        assert!(target.read().contains_txid(&parent.txid()));
        assert!(!target.read().contains_txid(&child.txid()));
        Ok(())
    }

    // MPL-04
    #[test]
    fn cancelling_a_contended_import_keeps_the_prefix_and_releases_the_waiter() -> TestResult {
        use bitcoin_rs_consensus::latch::LatchWriter;

        let dir = tempfile::tempdir()?;
        let (chain, parent, child) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        admit(&source, &child, &chain)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let target = gateway(MempoolLimits::default(), None);
        admit(&target, &parent, &chain)?;
        let guard = target.read();
        let sequence = guard.sequence_number();
        let stop = LatchWriter::new();
        let cancellation = stop.reader();
        let (finished, result) = std::sync::mpsc::sync_channel(1);
        std::thread::scope(|scope| -> TestResult {
            scope.spawn(|| {
                let outcome = import(
                    dir.path(),
                    &target,
                    &chain,
                    ImportOptions {
                        cancelled: &|| cancellation.is_triggered(),
                        ..import_options()
                    },
                );
                let _ = finished.send(outcome);
            });
            let bound = Instant::now() + Duration::from_secs(2);
            while target.pool.try_read().is_some() {
                assert!(
                    Instant::now() < bound,
                    "import did not reach the write lock"
                );
                std::thread::yield_now();
            }
            stop.trigger();
            let outcome = result.recv_timeout(Duration::from_secs(2));
            drop(guard);
            assert!(matches!(outcome?, Err(error) if error.kind() == io::ErrorKind::Interrupted));
            Ok(())
        })?;
        let pool = target.read();
        assert_eq!(pool.sequence_number(), sequence);
        assert!(pool.contains_txid(&parent.txid()));
        assert!(!pool.contains_txid(&child.txid()));
        Ok(())
    }

    #[test]
    fn save_polls_cancellation_without_holding_the_pool_lock() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        source.prioritise(parent.txid(), 500)?;
        let polled = std::cell::Cell::new(false);
        save_cancellable(
            dir.path(),
            &source,
            SaveOptions {
                network: Network::Regtest,
                max_bytes: DEFAULT_MAX_BYTES,
                deadline: deadline(),
                cancelled: &|| {
                    assert!(source.pool.try_write().is_some());
                    polled.set(true);
                    false
                },
            },
        )?;
        assert!(polled.get());
        Ok(())
    }

    #[test]
    fn cancellation_during_staging_preserves_the_previous_snapshot() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, child) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let live = dir.path().join(FILE_NAME);
        let original = std::fs::read(&live)?;
        admit(&source, &child, &chain)?;
        let result = save_cancellable(
            dir.path(),
            &source,
            SaveOptions {
                network: Network::Regtest,
                max_bytes: DEFAULT_MAX_BYTES,
                deadline: deadline(),
                cancelled: &|| {
                    dir.path()
                        .read_dir()
                        .is_ok_and(|entries| entries.count() > 1)
                },
            },
        );
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Interrupted));
        assert_eq!(std::fs::read(&live)?, original);
        assert_eq!(dir.path().read_dir()?.count(), 1);

        let prepared = prepare(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let result = prepared.publish_with_sync(crate::fee_history::sync_dir, &|| true);
        assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::Interrupted));
        assert_eq!(std::fs::read(live)?, original);
        assert_eq!(dir.path().read_dir()?.count(), 1);
        Ok(())
    }

    #[test]
    fn failed_directory_sync_fails_snapshot_publication() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, child) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        admit(&source, &child, &chain)?;
        let prepared = prepare(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let error = prepared
            .publish_with_sync(
                |_| Err(io::Error::other("directory sync unavailable")),
                &|| false,
            )
            .err()
            .ok_or("a failed directory sync must fail publication")?;
        assert_eq!(error.kind(), io::ErrorKind::Other);
        let cause = std::error::Error::source(&error)
            .ok_or("the publication error keeps the failed sync as its cause")?;
        assert_eq!(cause.to_string(), "directory sync unavailable");
        assert_ne!(
            error.to_string(),
            cause.to_string(),
            "the publication error adds post-rename context around the sync cause"
        );
        Ok(())
    }

    // MPL-02, POL-05
    #[test]
    fn restart_restores_complete_clusters_up_to_the_live_count_limit() -> TestResult {
        for count in [26_u32, 64] {
            let dir = tempfile::tempdir()?;
            let (chain, parent, _) = family();
            let source = gateway(MempoolLimits::default(), None);
            let mut point = parent.inputs[0].previous_output;
            let mut ids = Vec::new();
            for n in 1..=count {
                let tx = spend(point, 100_000 - u64::from(n) * 1_000);
                admit(&source, &tx, &chain)?;
                ids.push(tx.txid());
                point = OutPoint::new(tx.txid(), 0);
            }
            save(
                dir.path(),
                &source,
                Network::Regtest,
                DEFAULT_MAX_BYTES,
                deadline(),
            )?;
            for limit in [count - 1, count] {
                let seen = Arc::new(Seen::default());
                let target = gateway(
                    MempoolLimits {
                        cluster_count: limit,
                        ..Default::default()
                    },
                    Some(Arc::clone(&seen)),
                );
                let report = restore(
                    dir.path(),
                    &target,
                    Network::Regtest,
                    &chain,
                    NOW,
                    DEFAULT_MAX_BYTES,
                    deadline(),
                )?
                .ok_or("missing snapshot")?;
                let batches = seen.0.lock();
                if limit < count {
                    assert_eq!((report.limited, report.package_attempts), (ids.len(), 0));
                    assert_eq!(
                        (
                            report.limited_cluster_size,
                            report.limited_missing_facts,
                            report.limited_subset_budget,
                            report.limited_retry_exhausted
                        ),
                        (ids.len(), 0, 0, 0)
                    );
                    assert!(target.read().is_empty() && batches.is_empty());
                    continue;
                }
                assert_eq!(
                    (report.restored, report.limited, report.package_attempts),
                    (ids.len(), 0, 1)
                );
                assert_eq!(batches.len(), 1);
                assert!(
                    batches[0]
                        .result
                        .changes
                        .iter()
                        .map(|change| Txid(change.txid))
                        .eq(ids.iter().copied())
                );
                let pool = target.read();
                for id in &ids {
                    let entry = pool.entry_by_txid(id).ok_or("missing cluster member")?;
                    assert_eq!(entry.time, NOW - 10);
                    assert!(entry.unbroadcast);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn restores_dependencies_priorities_and_gateway_publication() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, child) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        admit(&source, &child, &chain)?;
        source.mark_broadcast(parent.wtxid());
        source.commit_broadcast(parent.wtxid());
        source.prioritise(parent.txid(), 500)?;
        let absent = Txid(Hash256::from_le_bytes(&[8; 32]));
        source.prioritise(absent, i64::MIN)?;
        let before_history = source.read().estimator_history();
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let seen = Arc::new(Seen::default());
        let restored = gateway(MempoolLimits::default(), Some(Arc::clone(&seen)));
        crate::fee_history::save(dir.path(), &before_history);
        crate::fee_history::load(dir.path(), &restored.pool);
        let report = restore(
            dir.path(),
            &restored,
            Network::Regtest,
            &chain,
            NOW,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?
        .ok_or("missing snapshot")?;
        assert_eq!(
            (
                report.candidates,
                report.restored,
                report.skipped,
                report.timed_out
            ),
            (2, 2, 0, false)
        );
        let pool = restored.read();
        let entry = pool.entry_by_txid(&child.txid()).ok_or("missing child")?;
        assert!(entry.unbroadcast);
        assert!(
            !pool
                .entry_by_txid(&parent.txid())
                .ok_or("missing parent")?
                .unbroadcast
        );
        assert_eq!(
            (
                entry.ancestor_fee,
                entry.ancestor_fee_delta,
                entry.time,
                entry.height
            ),
            (2_000, 500, NOW - 10, 100)
        );
        assert_eq!(
            pool.entry_by_txid(&parent.txid())
                .ok_or("missing parent")?
                .fee_delta,
            500
        );
        assert!(
            pool.prioritised_transactions()
                .iter()
                .any(|row| row.txid == absent && row.fee_delta == i64::MIN)
        );
        assert!(
            pool.estimator_history() == before_history,
            "snapshot restore must not rewrite estimator state"
        );
        assert_eq!(
            Sha256::digest(std::fs::read(dir.path().join("fee-estimator-history.dat"))?),
            Sha256::digest(&before_history)
        );
        drop(pool);
        let batches = seen.0.lock();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].result.changes.len(), 2);
        assert_eq!(
            batches[0].result.changes[0].txid,
            Hash256::from(parent.txid())
        );
        assert_eq!(
            batches[0].result.changes[1].txid,
            Hash256::from(child.txid())
        );
        assert!(
            batches
                .iter()
                .all(|batch| batch.origin == AdmissionOrigin::Snapshot)
        );
        assert_eq!(restored.orphan_count(), 0);
        assert_eq!(restored.recent_rejects_count(), 0);
        Ok(())
    }

    #[test]
    fn rechecks_spent_coins_maturity_fee_floor_capacity_and_expiry() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, child) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        admit(&source, &child, &chain)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        for (chain, limits, now) in [
            (
                Coins {
                    outputs: vec![],
                    height: 100,
                    coinbase: false,
                },
                MempoolLimits::default(),
                NOW,
            ),
            (
                Coins {
                    outputs: chain.outputs.clone(),
                    height: 1,
                    coinbase: true,
                },
                MempoolLimits::default(),
                NOW,
            ),
            (
                Coins {
                    outputs: chain.outputs.clone(),
                    height: 100,
                    coinbase: true,
                },
                MempoolLimits {
                    min_relay_fee_sat_per_kvb: 1_000_000,
                    ..Default::default()
                },
                NOW,
            ),
            (
                Coins {
                    outputs: chain.outputs.clone(),
                    height: 100,
                    coinbase: true,
                },
                MempoolLimits {
                    max_total_bytes: 1,
                    ..Default::default()
                },
                NOW,
            ),
            (
                Coins {
                    outputs: chain.outputs,
                    height: 100,
                    coinbase: true,
                },
                MempoolLimits::default(),
                NOW + MAX_AGE + 1,
            ),
        ] {
            let pool = gateway(limits, None);
            let report = restore(
                dir.path(),
                &pool,
                Network::Regtest,
                &chain,
                now,
                DEFAULT_MAX_BYTES,
                deadline(),
            )?
            .ok_or("missing snapshot")?;
            assert_eq!(report.restored, 0);
            assert!(pool.read().is_empty());
            assert_eq!(pool.read().unbroadcast_transactions().count(), 0);
            assert_eq!(pool.orphan_count(), 0);
        }
        let confirmed = Coins {
            outputs: vec![(OutPoint::new(parent.txid(), 0), parent.outputs[0].clone())],
            height: 101,
            coinbase: false,
        };
        let pool = gateway(MempoolLimits::default(), None);
        let report = restore(
            dir.path(),
            &pool,
            Network::Regtest,
            &confirmed,
            NOW,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?
        .ok_or("missing snapshot")?;
        assert_eq!(report.restored, 1);
        assert!(pool.read().contains_txid(&child.txid()));
        Ok(())
    }

    #[test]
    fn restores_cpfp_and_ephemeral_dust_through_atomic_package_admission() -> TestResult {
        for ephemeral in [false, true] {
            let dir = tempfile::tempdir()?;
            let (chain, mut parent, _) = family();
            parent.version = 3;
            parent.outputs[0].value = Amount::from_sat(100_000);
            if ephemeral {
                parent.outputs.push(output(0));
            }
            let mut child = spend(OutPoint::new(parent.txid(), 0), 98_000);
            child.version = 3;
            if ephemeral {
                let mut input = child.inputs[0].clone();
                input.previous_output.vout = 1;
                child.inputs.push(input);
            }
            let source = gateway(MempoolLimits::default(), None);
            source.submit_local_package(
                vec![child.clone(), parent.clone()],
                LocalOrigin::Rpc,
                None,
                NOW - 10,
                &chain,
            )?;
            let mut snapshot =
                Snapshot::capture(&source, deadline().into(), DEFAULT_MAX_BYTES, usize::MAX)?;
            for row in &mut snapshot.transactions {
                row.time = if row.txid == parent.txid() {
                    NOW - 100
                } else {
                    NOW - 10
                };
                row.unbroadcast = row.txid == child.txid();
            }
            std::fs::write(
                dir.path().join(FILE_NAME),
                snapshot.encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?,
            )?;
            let seen = Arc::new(Seen::default());
            let target = gateway(MempoolLimits::default(), Some(Arc::clone(&seen)));
            let report = restore(
                dir.path(),
                &target,
                Network::Regtest,
                &chain,
                NOW,
                DEFAULT_MAX_BYTES,
                deadline(),
            )?
            .ok_or("missing snapshot")?;
            assert_eq!(report.restored, 2);
            assert_eq!(
                target
                    .read()
                    .unbroadcast_transactions()
                    .map(|(txid, _, _)| txid)
                    .collect::<Vec<_>>(),
                vec![child.txid()]
            );
            assert_eq!(
                target
                    .read()
                    .entry_by_txid(&parent.txid())
                    .ok_or("parent")?
                    .time,
                NOW - 100
            );
            assert_eq!(
                target
                    .read()
                    .entry_by_txid(&child.txid())
                    .ok_or("child")?
                    .time,
                NOW - 10
            );
            let batches = seen.0.lock();
            assert_eq!(batches.len(), 1);
            assert_eq!(batches[0].result.changes.len(), 2);
        }
        Ok(())
    }

    fn reseal(bytes: &mut [u8]) {
        let end = bytes.len() - 32;
        let digest = Sha256::digest(&bytes[..end]);
        bytes[end..].copy_from_slice(&digest);
    }

    #[test]
    fn restores_valid_subset_when_a_descendant_becomes_nonfinal() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (mut chain, mut a, _) = family();
        a.outputs[0].value = Amount::from_sat(100_000);
        let funding_b = OutPoint::new(Txid(Hash256::from_le_bytes(&[9; 32])), 0);
        chain.outputs.push((funding_b, output(100_000)));
        let mut b = spend(funding_b, 50_000);
        b.outputs.push(output(50_000));
        let mut c = spend(OutPoint::new(a.txid(), 0), 150_000);
        let mut second = c.inputs[0].clone();
        second.previous_output = OutPoint::new(b.txid(), 0);
        c.inputs.push(second);
        let fee = a.vsize() + c.vsize();
        c.outputs[0].value = Amount::from_sat(150_000 - fee);
        let d = spend(OutPoint::new(b.txid(), 1), 49_000);
        let source = gateway(MempoolLimits::default(), None);
        source.submit_local_package(
            vec![b.clone(), d.clone()],
            LocalOrigin::Rpc,
            None,
            NOW - 20,
            &chain,
        )?;
        source.submit_local_package(
            vec![a.clone(), c.clone()],
            LocalOrigin::Rpc,
            None,
            NOW - 10,
            &chain,
        )?;
        let mut nonfinal = spend(OutPoint::new(d.txid(), 0), 48_000);
        nonfinal.lock_time = LockTime::from_consensus(150);
        nonfinal.inputs[0].sequence = Sequence::ZERO;
        chain.height = 200;
        admit(&source, &nonfinal, &chain)?;
        chain.height = 100;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let seen = Arc::new(Seen::default());
        let target = gateway(MempoolLimits::default(), Some(Arc::clone(&seen)));
        let report = restore(
            dir.path(),
            &target,
            Network::Regtest,
            &chain,
            NOW,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?
        .ok_or("snapshot")?;
        assert_eq!((report.restored, report.timed_out), (4, false));
        assert_eq!((report.candidates, report.skipped), (5, 1));
        assert!(!target.read().contains_txid(&nonfinal.txid()));
        for tx in [&a, &b, &c, &d] {
            assert!(target.read().contains_txid(&tx.txid()));
        }
        let batches = seen.0.lock();
        assert_eq!(batches.len(), 1);
        assert_eq!(batches[0].result.changes.len(), 4);
        assert!(
            batches[0]
                .result
                .changes
                .iter()
                .any(|row| row.txid == Hash256::from(d.txid()))
        );
        assert!(
            batches[0]
                .result
                .changes
                .iter()
                .any(|row| row.txid == Hash256::from(c.txid()))
        );
        Ok(())
    }

    #[test]
    fn capacity_limits_save_whole_families_and_all_priorities() -> TestResult {
        let (mut chain, parent, child) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        admit(&source, &child, &chain)?;
        let point = OutPoint::new(Txid(Hash256::from_le_bytes(&[9; 32])), 0);
        chain.outputs.push((point, output(100_000)));
        let independent = spend(point, 99_000);
        admit(&source, &independent, &chain)?;
        let absent = Txid(Hash256::from_le_bytes(&[10; 32]));
        source.prioritise(absent, 50)?;
        let family_bytes =
            84 + 40 + u64::try_from(parent.total_size())? + u64::try_from(child.total_size())? + 34;
        for (bytes, count) in [(family_bytes, usize::MAX), (DEFAULT_MAX_BYTES, 2)] {
            let snapshot = Snapshot::capture(&source, deadline().into(), bytes, count)?;
            assert_eq!(snapshot.transactions.len(), 2);
            assert!(
                snapshot
                    .transactions
                    .iter()
                    .any(|row| row.txid == parent.txid())
            );
            assert!(
                snapshot
                    .transactions
                    .iter()
                    .any(|row| row.txid == child.txid())
            );
            assert_eq!(snapshot.deltas, vec![(absent, 50)]);
            let dir = tempfile::tempdir()?;
            let encoded = snapshot.encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?;
            assert!(u64::try_from(encoded.len())? <= bytes);
            std::fs::write(dir.path().join(FILE_NAME), encoded)?;
        }
        assert_eq!(
            Snapshot::capture(&source, deadline().into(), family_bytes - 1, usize::MAX)?
                .transactions,
            []
        );
        assert_eq!(
            Snapshot::capture(&source, deadline().into(), DEFAULT_MAX_BYTES, 1)?.transactions,
            []
        );
        let dir = tempfile::tempdir()?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            family_bytes,
            deadline(),
        )?;
        let target = gateway(MempoolLimits::default(), None);
        assert_eq!(
            restore(
                dir.path(),
                &target,
                Network::Regtest,
                &chain,
                NOW,
                family_bytes,
                deadline()
            )?
            .ok_or("snapshot")?
            .candidates,
            2
        );
        let full_bytes = family_bytes + u64::try_from(independent.total_size())? + 17;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            full_bytes,
            deadline(),
        )?;
        let target = gateway(MempoolLimits::default(), None);
        let report = restore(
            dir.path(),
            &target,
            Network::Regtest,
            &chain,
            NOW,
            full_bytes,
            deadline(),
        )?
        .ok_or("snapshot")?;
        assert_eq!((report.candidates, report.restored), (3, 3));
        Ok(())
    }

    #[test]
    fn byte_budget_allows_more_than_one_hundred_thousand_records() -> TestResult {
        let (_, parent, _) = family();
        let transactions = (0..100_001)
            .map(|index| {
                let mut tx = parent.clone();
                tx.inputs[0].previous_output.vout = index;
                let txid = tx.txid();
                SavedTransaction {
                    tx: Arc::new(tx),
                    txid,
                    time: NOW,
                    unbroadcast: false,
                    sigop_cost: 0,
                }
            })
            .collect();
        let snapshot = Snapshot {
            transactions,
            deltas: Vec::new(),
        };
        let encoded = snapshot.encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?;
        assert_eq!(
            Snapshot::decode(&encoded, Network::Regtest, DEFAULT_MAX_BYTES, deadline())?
                .transactions
                .len(),
            100_001
        );
        Ok(())
    }

    #[test]
    fn restore_rejects_preexisting_absent_transaction_priorities() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let source = gateway(MempoolLimits::default(), None);
        source.prioritise(parent.txid(), 1)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let target = gateway(MempoolLimits::default(), None);
        target.prioritise(parent.txid(), i64::MAX)?;
        assert!(
            restore(
                dir.path(),
                &target,
                Network::Regtest,
                &chain,
                NOW,
                DEFAULT_MAX_BYTES,
                deadline()
            )
            .is_err()
        );
        assert_eq!(
            target.read().prioritised_transactions()[0].fee_delta,
            i64::MAX
        );
        Ok(())
    }

    #[test]
    fn rejects_bad_artifacts_without_mutation_or_overwriting_operator_data() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        let valid = Snapshot::capture(&source, deadline().into(), DEFAULT_MAX_BYTES, usize::MAX)?
            .encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?;
        let mut version = valid.clone();
        version[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        reseal(&mut version);
        let mut network = valid.clone();
        network[12] ^= 1;
        reseal(&mut network);
        let mut count = valid.clone();
        count[44..48].copy_from_slice(&u32::MAX.to_le_bytes());
        reseal(&mut count);
        let mut length = valid.clone();
        length[61..65].copy_from_slice(&u32::MAX.to_le_bytes());
        reseal(&mut length);
        let mut checksum = valid.clone();
        checksum[65] ^= 1;
        let mut trailing = valid.clone();
        trailing.insert(trailing.len() - 32, 0);
        reseal(&mut trailing);
        let row = saved_ancestor_chain(1).remove(0);
        let duplicate_tx = Snapshot {
            transactions: vec![row.clone(), row.clone()],
            deltas: Vec::new(),
        };
        let duplicate_delta = Snapshot {
            transactions: Vec::new(),
            deltas: vec![(row.txid, 10), (row.txid, -10)],
        };
        for bytes in [
            duplicate_tx.encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?,
            duplicate_delta.encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?,
            version,
            network,
            count,
            length,
            checksum,
            trailing,
            valid[..valid.len() - 1].to_vec(),
        ] {
            std::fs::write(dir.path().join(FILE_NAME), &bytes)?;
            let pool = gateway(MempoolLimits::default(), None);
            assert!(
                restore(
                    dir.path(),
                    &pool,
                    Network::Regtest,
                    &chain,
                    NOW,
                    DEFAULT_MAX_BYTES,
                    deadline()
                )
                .is_err()
            );
            assert!(pool.read().is_empty());
            save(
                dir.path(),
                &source,
                Network::Regtest,
                DEFAULT_MAX_BYTES,
                deadline(),
            )?;
            assert_eq!(std::fs::read(dir.path().join(FILE_NAME))?, valid);
            assert!(
                std::fs::read_dir(dir.path())?
                    .filter_map(Result::ok)
                    .any(|entry| {
                        entry
                            .file_name()
                            .to_string_lossy()
                            .starts_with("mempool-snapshot-rejected-")
                            && std::fs::read(entry.path().join(FILE_NAME))
                                .is_ok_and(|saved| saved == bytes)
                    })
            );
        }
        Ok(())
    }

    #[test]
    fn interrupted_or_failed_save_preserves_the_complete_live_snapshot() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let before = std::fs::read(dir.path().join(FILE_NAME))?;
        let guard = source.pool.write();
        assert!(
            save(
                dir.path(),
                &source,
                Network::Regtest,
                DEFAULT_MAX_BYTES,
                Instant::now() + Duration::from_millis(2)
            )
            .is_err()
        );
        drop(guard);
        assert_eq!(std::fs::read(dir.path().join(FILE_NAME))?, before);
        std::fs::write(dir.path().join(INTERRUPTED_STAGE), b"interrupted write")?;
        let target = gateway(MempoolLimits::default(), None);
        assert_eq!(
            restore(
                dir.path(),
                &target,
                Network::Regtest,
                &chain,
                NOW,
                DEFAULT_MAX_BYTES,
                deadline()
            )?
            .ok_or("missing")?
            .restored,
            1
        );
        std::fs::remove_file(dir.path().join(INTERRUPTED_STAGE))?;
        std::fs::create_dir(dir.path().join(INTERRUPTED_STAGE))?;
        let marker = dir.path().join(INTERRUPTED_STAGE).join("operator-data");
        std::fs::write(&marker, b"preserve")?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        assert_eq!(std::fs::read(dir.path().join(FILE_NAME))?, before);
        assert_eq!(std::fs::read(marker)?, b"preserve");
        assert!(
            save(
                dir.path(),
                &source,
                Network::Regtest,
                DEFAULT_MAX_BYTES,
                Instant::now()
            )
            .is_err()
        );
        assert_eq!(std::fs::read(dir.path().join(FILE_NAME))?, before);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn failed_atomic_replacement_keeps_the_previous_snapshot() -> TestResult {
        use std::os::windows::fs::OpenOptionsExt as _;
        let dir = tempfile::tempdir()?;
        let (chain, parent, child) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let path = dir.path().join(FILE_NAME);
        let before = std::fs::read(&path)?;
        let guard = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&path)?;
        admit(&source, &child, &chain)?;
        assert!(
            save(
                dir.path(),
                &source,
                Network::Regtest,
                DEFAULT_MAX_BYTES,
                deadline()
            )
            .is_err()
        );
        drop(guard);
        assert_eq!(std::fs::read(&path)?, before);
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn missing_oversized_and_non_file_snapshots_fail_safely() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, _, _) = family();
        let pool = gateway(MempoolLimits::default(), None);
        assert!(
            restore(
                dir.path(),
                &pool,
                Network::Regtest,
                &chain,
                NOW,
                DEFAULT_MAX_BYTES,
                deadline()
            )?
            .is_none()
        );
        let path = dir.path().join(FILE_NAME);
        let file = std::fs::File::create(&path)?;
        file.set_len(DEFAULT_MAX_BYTES + 1)?;
        drop(file);
        assert!(
            restore(
                dir.path(),
                &pool,
                Network::Regtest,
                &chain,
                NOW,
                DEFAULT_MAX_BYTES,
                deadline()
            )
            .is_err()
        );
        save(
            dir.path(),
            &pool,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let rejected = std::fs::read_dir(dir.path())?
            .filter_map(Result::ok)
            .find(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .ok_or("quarantine")?;
        assert_eq!(
            std::fs::metadata(rejected.path().join(FILE_NAME))?.len(),
            DEFAULT_MAX_BYTES + 1
        );
        std::fs::remove_file(&path)?;
        std::fs::create_dir(&path)?;
        std::fs::write(path.join("operator-data"), b"preserve")?;
        assert!(
            restore(
                dir.path(),
                &pool,
                Network::Regtest,
                &chain,
                NOW,
                DEFAULT_MAX_BYTES,
                deadline()
            )
            .is_err()
        );
        assert!(
            save(
                dir.path(),
                &pool,
                Network::Regtest,
                DEFAULT_MAX_BYTES,
                deadline()
            )
            .is_err()
        );
        assert_eq!(std::fs::read(path.join("operator-data"))?, b"preserve");
        Ok(())
    }

    #[test]
    fn revalidates_witness_standardness_finality_and_only_saves_live_rbf_members() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, child) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        admit(&source, &child, &chain)?;
        let mut replacement = parent.clone();
        replacement.outputs[0].value = Amount::from_sat(90_000);
        admit(&source, &replacement, &chain)?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let target = gateway(MempoolLimits::default(), None);
        let report = restore(
            dir.path(),
            &target,
            Network::Regtest,
            &chain,
            NOW,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?
        .ok_or("missing")?;
        assert_eq!((report.candidates, report.restored), (1, 1));
        assert!(target.read().contains_txid(&replacement.txid()));
        assert!(!target.read().contains_txid(&parent.txid()));
        assert!(!target.read().contains_txid(&child.txid()));

        let mut invalid_witness = parent.clone();
        invalid_witness.inputs[0].witness = Witness::from_stack(vec![vec![0x00]]);
        let mut nonstandard = parent.clone();
        nonstandard.outputs[0].script_pubkey = Script::from_bytes(vec![0x51]);
        let mut nonfinal = parent;
        nonfinal.lock_time = LockTime::from_consensus(200);
        nonfinal.inputs[0].sequence = Sequence::from_consensus(0xffff_fffe);
        for tx in [invalid_witness, nonstandard, nonfinal] {
            let snapshot = Snapshot {
                transactions: vec![SavedTransaction {
                    txid: tx.txid(),
                    tx: Arc::new(tx),
                    time: NOW - 10,
                    unbroadcast: false,
                    sigop_cost: 0,
                }],
                deltas: vec![],
            };
            std::fs::write(
                dir.path().join(FILE_NAME),
                snapshot.encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?,
            )?;
            let target = gateway(MempoolLimits::default(), None);
            let report = restore(
                dir.path(),
                &target,
                Network::Regtest,
                &chain,
                NOW,
                DEFAULT_MAX_BYTES,
                deadline(),
            )?
            .ok_or("missing")?;
            assert_eq!((report.restored, report.skipped), (0, 1));
            assert_eq!(target.read().sequence_number(), 0);
        }
        Ok(())
    }

    #[test]
    fn concurrent_admission_and_save_capture_a_coherent_candidate_set() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, child) = family();
        let source = Arc::new(gateway(MempoolLimits::default(), None));
        admit(&source, &parent, &chain)?;
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let writer = {
            let source = Arc::clone(&source);
            let barrier = Arc::clone(&barrier);
            let data_dir = dir.path().to_path_buf();
            std::thread::spawn(move || {
                barrier.wait();
                source
                    .submit_transaction(
                        Arc::new(child),
                        AdmissionOrigin::Rpc,
                        None,
                        NOW - 10,
                        &chain,
                    )
                    .map_err(io::Error::other)?;
                save(
                    &data_dir,
                    &source,
                    Network::Regtest,
                    DEFAULT_MAX_BYTES,
                    deadline(),
                )
            })
        };
        barrier.wait();
        let first = save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        );
        let second = writer.join().map_err(|_| "admission thread panicked")?;
        assert!(first.is_ok() || second.is_ok());
        for result in [first, second] {
            #[cfg(windows)]
            if let Err(error) = result {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            }
            #[cfg(not(windows))]
            result?;
        }
        let (chain, _, _) = family();
        let target = gateway(MempoolLimits::default(), None);
        let report = restore(
            dir.path(),
            &target,
            Network::Regtest,
            &chain,
            NOW,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?
        .ok_or("missing")?;
        assert!((1..=2).contains(&report.candidates));
        assert_eq!(report.restored, report.candidates);
        assert!(target.read().contains_txid(&parent.txid()));
        Ok(())
    }

    #[test]
    fn restores_multi_generational_cpfp_package() -> TestResult {
        let dir = tempfile::tempdir()?;
        let point = OutPoint::new(Txid(Hash256::from_le_bytes(&[12; 32])), 0);
        let grandparent = spend(point, 100_000);
        let parent = spend(OutPoint::new(grandparent.txid(), 0), 100_000);
        let child = spend(OutPoint::new(parent.txid(), 0), 90_000);
        let chain = Coins {
            outputs: vec![(point, output(100_000))],
            height: 100,
            coinbase: true,
        };
        let snapshot = Snapshot {
            transactions: vec![
                SavedTransaction {
                    tx: Arc::new(grandparent.clone()),
                    txid: grandparent.txid(),
                    time: NOW - 30,
                    unbroadcast: false,
                    sigop_cost: 0,
                },
                SavedTransaction {
                    tx: Arc::new(parent.clone()),
                    txid: parent.txid(),
                    time: NOW - 20,
                    unbroadcast: false,
                    sigop_cost: 0,
                },
                SavedTransaction {
                    tx: Arc::new(child.clone()),
                    txid: child.txid(),
                    time: NOW - 10,
                    unbroadcast: true,
                    sigop_cost: 0,
                },
            ],
            deltas: vec![],
        };
        std::fs::write(
            dir.path().join(FILE_NAME),
            snapshot.encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?,
        )?;
        let target = gateway(MempoolLimits::default(), None);
        let report = restore(
            dir.path(),
            &target,
            Network::Regtest,
            &chain,
            NOW,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?
        .ok_or("missing snapshot")?;
        assert_eq!(
            (report.candidates, report.restored, report.skipped),
            (3, 3, 0)
        );
        assert!(target.read().contains_txid(&grandparent.txid()));
        assert!(target.read().contains_txid(&parent.txid()));
        assert!(target.read().contains_txid(&child.txid()));
        assert_eq!(
            target
                .read()
                .unbroadcast_transactions()
                .map(|(txid, _, _)| txid)
                .collect::<Vec<_>>(),
            vec![child.txid()]
        );
        Ok(())
    }

    #[test]
    fn snapshot_decode_rejects_excessive_sigop_cost() -> TestResult {
        let (_, parent, _) = family();
        let snapshot = Snapshot {
            transactions: vec![SavedTransaction {
                tx: Arc::new(parent.clone()),
                txid: parent.txid(),
                time: NOW,
                unbroadcast: false,
                sigop_cost: crate::standardness::MAX_STANDARD_TX_SIGOPS_COST + 1,
            }],
            deltas: Vec::new(),
        };
        let encoded = snapshot.encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?;
        assert!(
            Snapshot::decode(&encoded, Network::Regtest, DEFAULT_MAX_BYTES, deadline()).is_err()
        );
        Ok(())
    }

    #[test]
    fn restores_cpfp_after_saved_ancestors_confirm_and_are_fully_spent() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (original_chain, grandparent, parent) = family();
        let low_fee = spend(OutPoint::new(parent.txid(), 0), 98_000);
        let paying_child = spend(OutPoint::new(low_fee.txid(), 0), 90_000);
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &grandparent, &original_chain)?;
        admit(&source, &parent, &original_chain)?;
        source.submit_local_package(
            vec![low_fee.clone(), paying_child.clone()],
            LocalOrigin::Rpc,
            None,
            NOW - 10,
            &original_chain,
        )?;
        save(
            dir.path(),
            &source,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;

        let changed_chain = Coins {
            outputs: vec![(OutPoint::new(parent.txid(), 0), parent.outputs[0].clone())],
            height: 102,
            coinbase: false,
        };
        let control = gateway(MempoolLimits::default(), None);
        control.submit_local_package(
            vec![low_fee.clone(), paying_child.clone()],
            LocalOrigin::Rpc,
            None,
            NOW,
            &changed_chain,
        )?;
        assert_eq!(control.read().len(), 2, "independent gateway control");
        let target = gateway(MempoolLimits::default(), None);
        let report = restore(
            dir.path(),
            &target,
            Network::Regtest,
            &changed_chain,
            NOW,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?
        .ok_or("missing snapshot")?;
        assert_eq!(
            (report.candidates, report.restored, report.skipped),
            (4, 2, 2)
        );
        assert!(target.read().contains_txid(&low_fee.txid()));
        assert!(target.read().contains_txid(&paying_child.txid()));
        assert!(!target.read().contains_txid(&grandparent.txid()));
        assert!(!target.read().contains_txid(&parent.txid()));
        Ok(())
    }

    #[test]
    fn restores_parent_paying_for_a_low_fee_child_before_standalone_admission() -> TestResult {
        for with_sibling in [false, true] {
            let dir = tempfile::tempdir()?;
            let (chain, mut parent, _) = family();
            parent.outputs = vec![output(49_000), output(49_000)];
            let child = spend(OutPoint::new(parent.txid(), 0), 49_000);
            let sibling = spend(OutPoint::new(parent.txid(), 1), 48_000);
            let source = gateway(MempoolLimits::default(), None);
            source.submit_local_package(
                vec![parent.clone(), child.clone()],
                LocalOrigin::Rpc,
                None,
                NOW - 20,
                &chain,
            )?;
            if with_sibling {
                admit(&source, &sibling, &chain)?;
            }
            let expected = if with_sibling { 3 } else { 2 };
            assert_eq!(source.read().len(), expected, "normal gateway control");
            save(
                dir.path(),
                &source,
                Network::Regtest,
                DEFAULT_MAX_BYTES,
                deadline(),
            )?;
            let target = gateway(MempoolLimits::default(), None);
            let report = restore(
                dir.path(),
                &target,
                Network::Regtest,
                &chain,
                NOW,
                DEFAULT_MAX_BYTES,
                deadline(),
            )?
            .ok_or("missing snapshot")?;
            assert!(!report.timed_out);
            assert_eq!(
                report.restored, expected,
                "a resident parent's fee cannot be reused later"
            );
            assert!(target.read().contains_txid(&parent.txid()));
            assert!(target.read().contains_txid(&child.txid()));
        }
        Ok(())
    }

    #[test]
    fn restore_timeout_preserves_all_priorities_through_the_next_save() -> TestResult {
        let dir = tempfile::tempdir()?;
        let (chain, parent, _) = family();
        let source = gateway(MempoolLimits::default(), None);
        admit(&source, &parent, &chain)?;
        source.prioritise(parent.txid(), 500)?;
        source.prioritise(Txid(Hash256::from_le_bytes(&[8; 32])), i64::MIN)?;
        source.prioritise(Txid(Hash256::from_le_bytes(&[9; 32])), i64::MAX)?;
        let snapshot =
            Snapshot::capture(&source, deadline().into(), DEFAULT_MAX_BYTES, usize::MAX)?;
        let bytes = snapshot.encode(Network::Regtest, DEFAULT_MAX_BYTES, deadline())?;
        let decoded = Snapshot::decode(&bytes, Network::Regtest, DEFAULT_MAX_BYTES, deadline())?;
        let target = gateway(MempoolLimits::default(), None);
        let report = restore_candidates(&decoded, &target, &chain, NOW, Instant::now())?;
        assert!(report.timed_out);
        assert_eq!(report.restored, 0);
        let expected: std::collections::BTreeMap<_, _> = source.read().fee_deltas().collect();
        assert_eq!(
            target
                .read()
                .fee_deltas()
                .collect::<std::collections::BTreeMap<_, _>>(),
            expected
        );
        save(
            dir.path(),
            &target,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        let next = gateway(MempoolLimits::default(), None);
        restore(
            dir.path(),
            &next,
            Network::Regtest,
            &chain,
            NOW,
            DEFAULT_MAX_BYTES,
            deadline(),
        )?;
        assert_eq!(
            next.read()
                .fee_deltas()
                .collect::<std::collections::BTreeMap<_, _>>(),
            expected
        );
        assert!(next.read().is_empty());
        Ok(())
    }

    const HANG_GUARD: Duration = Duration::from_secs(30);
    const DEADLINE_ATTEMPTS: usize = 8;

    enum ReadSignal {
        Entered,
        Returned,
    }

    struct AncestorReads {
        calls: std::sync::atomic::AtomicUsize,
        confirmation_calls: std::sync::atomic::AtomicUsize,
        entered: Option<std::sync::mpsc::Sender<ReadSignal>>,
        release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
    }

    impl AdmissionChain for AncestorReads {
        fn is_confirmed(&self, _txid: Txid) -> Option<bool> {
            self.confirmation_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(false)
        }
        fn snapshot(&self, _: &Tx) -> Option<ChainAdmissionSnapshot> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(entered) = &self.entered {
                let _ = entered.send(ReadSignal::Entered);
            }
            let guard = self.release.lock();
            if let Some(release) = guard.as_ref() {
                let _ = release.recv_timeout(HANG_GUARD);
            }
            Some(ChainAdmissionSnapshot::default())
        }
    }

    fn saved_ancestor_chain(count: usize) -> Vec<SavedTransaction> {
        let mut point = OutPoint::new(Txid(Hash256::from_le_bytes(&[31; 32])), 0);
        let mut rows = Vec::new();
        for _ in 0..count {
            let tx = Arc::new(spend(point, 100_000));
            point = OutPoint::new(tx.txid(), 0);
            rows.push(SavedTransaction {
                txid: tx.txid(),
                tx,
                time: NOW,
                unbroadcast: false,
                sigop_cost: 0,
            });
        }
        rows
    }

    #[test]
    fn snapshot_batches_preserve_records_and_propagate_short_writes() -> TestResult {
        struct Output(Vec<u8>);

        impl Write for Output {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                assert!(bytes.len() <= 512 * 1024);
                let n = bytes.len().min(4096);
                self.0.extend_from_slice(&bytes[..n]);
                Ok(n)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut transactions = saved_ancestor_chain(8192);
        transactions.sort_unstable_by_key(|row| row.txid);
        transactions[0].unbroadcast = true;
        let snapshot = Snapshot {
            deltas: vec![(transactions[0].txid, -12)],
            transactions,
        };
        let mut output = Output(Vec::new());
        let size = snapshot.write_to(
            &mut output,
            Network::Regtest,
            DEFAULT_MAX_BYTES,
            deadline().into(),
        )?;
        assert!(size > 512 * 1024);
        assert_eq!(usize::try_from(size).ok(), Some(output.0.len()));
        assert_eq!(
            Snapshot::decode(&output.0, Network::Regtest, size, deadline())?,
            snapshot
        );
        assert_eq!(
            snapshot.encode(Network::Regtest, size, deadline())?,
            output.0
        );
        assert!(
            snapshot
                .encode(Network::Regtest, size - 1, deadline())
                .is_err()
        );
        let mut limited = vec![0; 512 * 1024];
        let result = snapshot.write_to(
            &mut limited.as_mut_slice(),
            Network::Regtest,
            size,
            deadline().into(),
        );
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::WriteZero));
        assert_eq!(limited, output.0[..limited.len()]);
        Ok(())
    }

    #[test]
    fn family_collection_stops_at_the_configured_cluster_boundary() -> TestResult {
        let limit = 41;
        for count in [limit, limit + 1, limit * 4] {
            let rows = saved_ancestor_chain(count);
            let mut graph = RestoreGraph {
                neighbors: HashMap::new(),
                confirmed: hashbrown::HashSet::new(),
            };
            for pair in rows.windows(2) {
                graph
                    .neighbors
                    .entry(pair[0].txid)
                    .or_default()
                    .push(pair[1].txid);
                graph
                    .neighbors
                    .entry(pair[1].txid)
                    .or_default()
                    .push(pair[0].txid);
            }
            let family = collect_saved_family(rows[0].txid, &graph, limit, deadline())?;
            assert_eq!(family.len(), count.min(limit + 1));
            assert_eq!(family.len() <= limit, count == limit);
        }
        Ok(())
    }

    #[test]
    fn graph_build_stops_when_a_chain_read_exhausts_the_deadline() -> TestResult {
        let snapshot = Snapshot {
            transactions: saved_ancestor_chain(100),
            deltas: Vec::new(),
        };
        let positions = snapshot
            .transactions
            .iter()
            .map(|row| (row.txid, row))
            .collect();
        for _ in 0..DEADLINE_ATTEMPTS {
            let (signal_tx, signal_rx) = std::sync::mpsc::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let chain = AncestorReads {
                calls: std::sync::atomic::AtomicUsize::new(0),
                confirmation_calls: std::sync::atomic::AtomicUsize::new(0),
                entered: Some(signal_tx.clone()),
                release: Mutex::new(Some(release_rx)),
            };
            let expiry = std::sync::OnceLock::<Instant>::new();
            let (entered, error) = std::thread::scope(
                |scope| -> Result<(bool, io::Error), crate::test_error::TestError> {
                    let runner = scope.spawn(|| {
                        let expires = Instant::now() + Duration::from_millis(100);
                        let _ = expiry.set(expires);
                        let result = build_restore_graph(&snapshot, &positions, &chain, expires);
                        let _ = signal_tx.send(ReadSignal::Returned);
                        result
                    });
                    let entered =
                        matches!(signal_rx.recv_timeout(HANG_GUARD)?, ReadSignal::Entered);
                    if entered {
                        let expires = *expiry
                            .get()
                            .ok_or("runner shares its expiry before signaling entry")?;
                        std::thread::sleep(expires.saturating_duration_since(Instant::now()));
                    }
                    let _ = release_tx.send(());
                    match runner.join().map_err(|_| "runner thread panicked")? {
                        Ok(_) => Err("deadline must stop graph construction".into()),
                        Err(error) => Ok((entered, error)),
                    }
                },
            )?;
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            let calls = chain.calls.load(std::sync::atomic::Ordering::Relaxed);
            if entered {
                assert_eq!(calls, 1);
                assert_eq!(
                    chain
                        .confirmation_calls
                        .load(std::sync::atomic::Ordering::Relaxed),
                    0
                );
                return Ok(());
            }
            assert_eq!(
                calls, 0,
                "a deadline that expires before the first read leaves no read to measure"
            );
        }
        Err("the deadline expired before the first chain read in every attempt".into())
    }

    struct UnreadableConfirmation;

    impl AdmissionChain for UnreadableConfirmation {
        fn is_confirmed(&self, _txid: Txid) -> Option<bool> {
            None
        }

        fn snapshot(&self, _: &Tx) -> Option<ChainAdmissionSnapshot> {
            Some(ChainAdmissionSnapshot::default())
        }
    }

    // MPL-04
    #[test]
    fn graph_build_reports_unavailable_confirmation_as_would_block() -> TestResult {
        let snapshot = Snapshot {
            transactions: saved_ancestor_chain(1),
            deltas: Vec::new(),
        };
        let positions = snapshot
            .transactions
            .iter()
            .map(|row| (row.txid, row))
            .collect();
        let error = build_restore_graph(&snapshot, &positions, &UnreadableConfirmation, deadline())
            .err()
            .ok_or("unreadable confirmation must stop graph construction")?;
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        Ok(())
    }

    #[test]
    fn graph_build_with_time_left_reads_snapshot_and_confirmation_once_each() -> TestResult {
        let snapshot = Snapshot {
            transactions: saved_ancestor_chain(1),
            deltas: Vec::new(),
        };
        let positions = snapshot
            .transactions
            .iter()
            .map(|row| (row.txid, row))
            .collect();
        let chain = AncestorReads {
            calls: std::sync::atomic::AtomicUsize::new(0),
            confirmation_calls: std::sync::atomic::AtomicUsize::new(0),
            entered: None,
            release: Mutex::new(None),
        };
        build_restore_graph(&snapshot, &positions, &chain, deadline())?;
        assert_eq!(chain.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(
            chain
                .confirmation_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        Ok(())
    }

    #[test]
    fn restore_report_attributes_unreadable_confirmation_to_missing_facts() -> TestResult {
        let snapshot = Snapshot {
            transactions: saved_ancestor_chain(3),
            deltas: Vec::new(),
        };
        let target = gateway(MempoolLimits::default(), None);
        let report =
            restore_candidates(&snapshot, &target, &UnreadableConfirmation, NOW, deadline())?;
        assert_eq!(report.package_attempts, 0);
        assert_eq!((report.limited, report.limited_missing_facts), (3, 3));
        assert_eq!(
            (
                report.limited_cluster_size,
                report.limited_retry_exhausted,
                report.limited_subset_budget,
                report.restored
            ),
            (0, 0, 0, 0)
        );
        Ok(())
    }

    struct FactsUnavailableAfterGraphReads {
        graph_reads: usize,
        snapshot_calls: std::sync::atomic::AtomicUsize,
        confirmation_calls: std::sync::atomic::AtomicUsize,
        coins: Coins,
    }

    impl AdmissionChain for FactsUnavailableAfterGraphReads {
        fn snapshot(&self, tx: &Tx) -> Option<ChainAdmissionSnapshot> {
            let call = self
                .snapshot_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                + 1;
            if call <= self.graph_reads {
                self.coins.snapshot(tx)
            } else {
                None
            }
        }

        fn is_confirmed(&self, txid: Txid) -> Option<bool> {
            self.confirmation_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.coins.is_confirmed(txid)
        }
    }

    #[test]
    fn restore_report_attributes_post_graph_fact_loss_to_retry_exhaustion() -> TestResult {
        let funding = OutPoint::new(Txid(Hash256::from_le_bytes(&[32; 32])), 0);
        let mut point = funding;
        let mut transactions = Vec::new();
        for _ in 0..3 {
            let tx = Arc::new(spend(point, 90_000));
            point = OutPoint::new(tx.txid(), 0);
            transactions.push(SavedTransaction {
                txid: tx.txid(),
                tx,
                time: NOW,
                unbroadcast: false,
                sigop_cost: 0,
            });
        }
        let snapshot = Snapshot {
            transactions,
            deltas: Vec::new(),
        };
        let coins = Coins {
            outputs: vec![(funding, output(100_000))],
            height: 100,
            coinbase: false,
        };
        let control = gateway(MempoolLimits::default(), None);
        let report = restore_candidates(&snapshot, &control, &coins, NOW, deadline())?;
        assert_eq!(report.restored, 3);
        assert_eq!(report.package_attempts, 1);
        assert!(!report.timed_out);
        assert_eq!(
            (
                report.limited,
                report.limited_missing_facts,
                report.limited_cluster_size,
                report.limited_retry_exhausted,
                report.limited_subset_budget
            ),
            (0, 0, 0, 0, 0)
        );
        assert_eq!(control.read().len(), 3);
        let target = gateway(MempoolLimits::default(), None);
        let chain = FactsUnavailableAfterGraphReads {
            graph_reads: 3,
            snapshot_calls: std::sync::atomic::AtomicUsize::new(0),
            confirmation_calls: std::sync::atomic::AtomicUsize::new(0),
            coins,
        };
        let report = restore_candidates(&snapshot, &target, &chain, NOW, deadline())?;
        assert_eq!(report.limited, 3);
        assert_eq!(report.limited_retry_exhausted, 3);
        assert_eq!(
            (
                report.limited_missing_facts,
                report.limited_cluster_size,
                report.limited_subset_budget
            ),
            (0, 0, 0)
        );
        assert_eq!(report.package_attempts, 1);
        assert_eq!(report.restored, 0);
        assert!(!report.timed_out);
        assert!(target.read().is_empty());
        assert_eq!(target.read().sequence_number(), 0);
        assert_eq!(
            chain
                .snapshot_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            3 + crate::admission::MAX_ADMISSION_RETRIES
        );
        assert_eq!(
            chain
                .confirmation_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            3
        );
        Ok(())
    }

    #[test]
    fn restore_report_limits_a_65_member_family_but_restores_64_at_the_cluster_limit() -> TestResult
    {
        for count in [64, 65] {
            let funding = OutPoint::new(Txid(Hash256::from_le_bytes(&[32; 32])), 0);
            let mut point = funding;
            let mut transactions = Vec::new();
            for _ in 0..count {
                let tx = Arc::new(spend(point, 90_000));
                point = OutPoint::new(tx.txid(), 0);
                transactions.push(SavedTransaction {
                    txid: tx.txid(),
                    tx,
                    time: NOW,
                    unbroadcast: false,
                    sigop_cost: 0,
                });
            }
            let snapshot = Snapshot {
                transactions,
                deltas: Vec::new(),
            };
            let chain = Coins {
                outputs: vec![(funding, output(100_000))],
                height: 100,
                coinbase: false,
            };
            let target = gateway(MempoolLimits::default(), None);
            let report = restore_candidates(&snapshot, &target, &chain, NOW, deadline())?;
            assert!(!report.timed_out);
            if count == 64 {
                assert_eq!(report.restored, 64);
                assert_eq!(report.package_attempts, 1);
                assert_eq!(
                    (
                        report.limited,
                        report.limited_missing_facts,
                        report.limited_cluster_size,
                        report.limited_retry_exhausted,
                        report.limited_subset_budget
                    ),
                    (0, 0, 0, 0, 0)
                );
                assert_eq!(target.read().len(), 64);
            } else {
                assert_eq!(report.candidates, 65);
                assert_eq!(report.restored, 0);
                assert_eq!(report.package_attempts, 0);
                assert_eq!(report.limited, 65);
                assert_eq!(report.limited_cluster_size, 65);
                assert_eq!(
                    (
                        report.limited_missing_facts,
                        report.limited_retry_exhausted,
                        report.limited_subset_budget
                    ),
                    (0, 0, 0)
                );
                assert!(target.read().is_empty());
                assert_eq!(target.read().sequence_number(), 0);
            }
        }
        Ok(())
    }

    struct SnapshotReturnsAfterDeadline {
        snapshot_calls: std::sync::atomic::AtomicUsize,
        confirmation_calls: std::sync::atomic::AtomicUsize,
    }

    impl AdmissionChain for SnapshotReturnsAfterDeadline {
        fn snapshot(&self, _: &Tx) -> Option<ChainAdmissionSnapshot> {
            self.snapshot_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(1000));
            Some(ChainAdmissionSnapshot::default())
        }

        fn is_confirmed(&self, _txid: Txid) -> Option<bool> {
            self.confirmation_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Some(false)
        }
    }

    #[test]
    fn restore_report_times_out_without_confirmation_when_snapshot_returns_after_deadline()
    -> TestResult {
        let snapshot = Snapshot {
            transactions: saved_ancestor_chain(1),
            deltas: vec![],
        };
        let target = gateway(MempoolLimits::default(), None);
        let chain = SnapshotReturnsAfterDeadline {
            snapshot_calls: std::sync::atomic::AtomicUsize::new(0),
            confirmation_calls: std::sync::atomic::AtomicUsize::new(0),
        };
        let expires = Instant::now() + Duration::from_millis(500);
        let report = restore_candidates(&snapshot, &target, &chain, NOW, expires)?;
        assert!(report.timed_out);
        assert_eq!(report.candidates, 1);
        assert_eq!(report.restored, 0);
        assert_eq!(report.package_attempts, 0);
        assert_eq!(report.limited, 0);
        assert_eq!(
            (
                report.limited_missing_facts,
                report.limited_cluster_size,
                report.limited_retry_exhausted,
                report.limited_subset_budget
            ),
            (0, 0, 0, 0)
        );
        assert_eq!(
            chain
                .snapshot_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(
            chain
                .confirmation_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        Ok(())
    }
}
