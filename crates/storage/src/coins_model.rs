use thiserror::Error;

#[cfg(kani)]
mod proofs;

pub(crate) const KEYS: usize = 3;
pub(crate) const OUTPUTS: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Record {
    pub(crate) tag: u8,
    pub(crate) unspent: u8,
}

impl Record {
    #[must_use]
    pub(crate) const fn is_well_formed(self) -> bool {
        self.unspent != 0 && self.unspent < (1 << OUTPUTS)
    }

    #[must_use]
    pub(crate) const fn has(self, output: u8) -> bool {
        output < OUTPUTS && self.unspent & (1 << output) != 0
    }

    #[must_use]
    pub(crate) const fn spend(self, output: u8) -> Option<Self> {
        let unspent = self.unspent & !(1 << output);
        if unspent == 0 {
            None
        } else {
            Some(Self {
                tag: self.tag,
                unspent,
            })
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Clean,
    Dirty { fresh: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) record: Option<Record>,
    pub(crate) state: State,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Write {
    Connect,
    Bip30Overwrite,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Row {
    Put(Record),
    Delete,
}

pub(crate) type Coins = [Option<Record>; KEYS];
pub(crate) type Batch = [Option<Row>; KEYS];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CoinView {
    pub(crate) engine: Coins,
    pub(crate) entries: [Option<Entry>; KEYS],
}

impl CoinView {
    #[must_use]
    pub(crate) const fn new(engine: Coins) -> Self {
        Self {
            engine,
            entries: [None; KEYS],
        }
    }

    #[must_use]
    pub(crate) fn read(&self, key: usize) -> Option<Record> {
        match self.entries[key] {
            Some(entry) => entry.record,
            None => self.engine[key],
        }
    }

    #[must_use]
    pub(crate) fn published(&self, key: usize) -> Option<Record> {
        match self.entries[key] {
            Some(Entry {
                record,
                state: State::Clean,
            }) => record,
            _ => self.engine[key],
        }
    }

    pub(crate) fn fill(&mut self, key: usize) {
        if self.entries[key].is_none() {
            self.entries[key] = self.engine[key].map(|record| Entry {
                record: Some(record),
                state: State::Clean,
            });
        }
    }

    pub(crate) fn evict(&mut self, key: usize) {
        if matches!(
            self.entries[key],
            Some(Entry {
                state: State::Clean,
                ..
            })
        ) {
            self.entries[key] = None;
        }
    }

    pub(crate) fn write(&mut self, key: usize, next: Option<Record>, write: Write) {
        let fresh = match (next, self.entries[key]) {
            (
                None,
                Some(Entry {
                    state: State::Dirty { fresh: true },
                    ..
                }),
            ) => {
                self.entries[key] = None;
                return;
            }
            (None, _) => false,
            (Some(_), _) if write == Write::Bip30Overwrite => false,
            (Some(_), None) => self.engine[key].is_none(),
            (
                Some(_),
                Some(Entry {
                    record: Some(_),
                    state: State::Dirty { fresh },
                }),
            ) => fresh,
            (Some(_), Some(_)) => false,
        };
        self.entries[key] = Some(Entry {
            record: next,
            state: State::Dirty { fresh },
        });
    }

    pub(crate) fn commit(&mut self) -> Batch {
        let mut batch = [None; KEYS];
        for (slot, entry) in batch.iter_mut().zip(&mut self.entries) {
            if let Some(Entry {
                record,
                state: State::Dirty { .. },
            }) = *entry
            {
                *slot = Some(record.map_or(Row::Delete, Row::Put));
                *entry = record.map(|record| Entry {
                    record: Some(record),
                    state: State::Clean,
                });
            }
        }
        for (row, coin) in batch.iter().zip(&mut self.engine) {
            match *row {
                Some(Row::Put(record)) => *coin = Some(record),
                Some(Row::Delete) => *coin = None,
                None => {}
            }
        }
        batch
    }

    pub(crate) fn crash(&mut self) {
        self.entries = [None; KEYS];
    }

    #[must_use]
    pub(crate) fn is_consistent(&self) -> bool {
        (0..KEYS).all(|key| match self.entries[key] {
            None => true,
            Some(Entry {
                record,
                state: State::Clean,
            }) => record.is_some() && record == self.engine[key],
            Some(Entry {
                record,
                state: State::Dirty { fresh: true },
            }) => record.is_some() && self.engine[key].is_none(),
            Some(Entry {
                state: State::Dirty { fresh: false },
                ..
            }) => true,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    Create { key: usize, record: Record },
    Spend { key: usize, output: u8 },
    Bip30Overwrite { key: usize, record: Record },
}

pub(crate) type Undo = Vec<(usize, Option<Record>)>;

#[derive(Debug, Error, PartialEq, Eq)]
pub(crate) enum ModelError {
    #[error("output {output} of key {key} is not unspent")]
    MissingCoin { key: usize, output: u8 },
    #[error("key {key} already holds an unspent coin")]
    DuplicateCoin { key: usize },
    #[error("record {record:?} has no unspent output")]
    EmptyRecord { record: Record },
    #[error("no durable block is above genesis")]
    NoBlockToDisconnect,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Node {
    pub(crate) view: CoinView,
    pub(crate) head: usize,
    pub(crate) tip: usize,
    durable_undo: Vec<Undo>,
    staged_undo: Vec<Undo>,
}

impl Node {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            view: CoinView::new([None; KEYS]),
            head: 0,
            tip: 0,
            durable_undo: Vec::new(),
            staged_undo: Vec::new(),
        }
    }

    pub(crate) fn connect(&mut self, block: &[Op]) -> Result<(), ModelError> {
        let mut view = self.view;
        let mut undo = Undo::with_capacity(block.len());
        for op in block {
            match *op {
                Op::Create { key, record } => {
                    if !record.is_well_formed() {
                        return Err(ModelError::EmptyRecord { record });
                    }
                    if view.read(key).is_some() {
                        return Err(ModelError::DuplicateCoin { key });
                    }
                    undo.push((key, None));
                    view.write(key, Some(record), Write::Connect);
                }
                Op::Spend { key, output } => {
                    let prior = view
                        .read(key)
                        .filter(|record| record.has(output))
                        .ok_or(ModelError::MissingCoin { key, output })?;
                    undo.push((key, Some(prior)));
                    view.write(key, prior.spend(output), Write::Connect);
                }
                Op::Bip30Overwrite { key, record } => {
                    if !record.is_well_formed() {
                        return Err(ModelError::EmptyRecord { record });
                    }
                    undo.push((key, None));
                    view.write(key, Some(record), Write::Bip30Overwrite);
                }
            }
        }
        self.view = view;
        self.staged_undo.push(undo);
        self.tip += 1;
        Ok(())
    }

    pub(crate) fn close_epoch(&mut self) -> Batch {
        let batch = self.view.commit();
        self.durable_undo.append(&mut self.staged_undo);
        self.head = self.tip;
        batch
    }

    pub(crate) fn crash(&mut self) {
        self.view.crash();
        self.staged_undo.clear();
        self.tip = self.head;
    }

    pub(crate) fn crash_in_commit(&mut self, batch_lands: bool) {
        if batch_lands {
            self.close_epoch();
        }
        self.crash();
    }

    pub(crate) fn disconnect(&mut self) -> Result<Batch, ModelError> {
        let mut batch = self.close_epoch();
        let undo = self
            .durable_undo
            .pop()
            .ok_or(ModelError::NoBlockToDisconnect)?;
        for &(key, prior) in undo.iter().rev() {
            self.view.write(key, prior, Write::Connect);
        }
        self.tip -= 1;
        for (row, undo_row) in batch.iter_mut().zip(self.close_epoch()) {
            if undo_row.is_some() {
                *row = undo_row;
            }
        }
        Ok(batch)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Batch, CoinView, Coins, Entry, KEYS, ModelError, Node, OUTPUTS, Op, Record, Row, State,
        Undo, Write,
    };

    #[derive(Debug)]
    struct WriteThrough {
        states: Vec<Coins>,
        undo: Vec<Undo>,
    }

    impl WriteThrough {
        fn new() -> Self {
            Self {
                states: vec![[None; KEYS]],
                undo: Vec::new(),
            }
        }

        fn tip_state(&self) -> Coins {
            self.states[self.states.len() - 1]
        }

        fn connect(&mut self, block: &[Op]) {
            let mut coins = self.tip_state();
            let mut undo = Undo::new();
            for op in block {
                match *op {
                    Op::Create { key, record } | Op::Bip30Overwrite { key, record } => {
                        undo.push((key, None));
                        coins[key] = Some(record);
                    }
                    Op::Spend { key, output } => {
                        undo.push((key, coins[key]));
                        coins[key] = coins[key].and_then(|record| spend_output(record, output));
                    }
                }
            }
            self.states.push(coins);
            self.undo.push(undo);
        }

        fn truncate(&mut self, head: usize) {
            self.states.truncate(head + 1);
            self.undo.truncate(head);
        }

        fn disconnect(&mut self) {
            let (Some(mut coins), Some(undo)) = (self.states.pop(), self.undo.pop()) else {
                panic!("the write-through chain has a block above genesis");
            };
            for &(key, prior) in undo.iter().rev() {
                coins[key] = prior;
            }
            let last = self.states.len() - 1;
            self.states[last] = coins;
        }
    }

    #[derive(Clone, Debug)]
    enum Step {
        Connect(Vec<(u8, u8, u8, u8)>),
        CloseEpoch,
        Crash,
        CrashInCommit(bool),
        Evict(u8),
        Fill(u8),
        Disconnect,
    }

    fn record(tag: u8, mask: u8) -> Record {
        Record {
            tag,
            unspent: mask % ((1 << OUTPUTS) - 1) + 1,
        }
    }

    fn key(selector: u8) -> usize {
        usize::from(selector) % KEYS
    }

    fn spend_output(record: Record, output: u8) -> Option<Record> {
        let unspent = record.unspent - (1 << output);
        (unspent != 0).then_some(Record {
            tag: record.tag,
            unspent,
        })
    }

    fn block(choices: &[(u8, u8, u8, u8)], mut coins: Coins) -> Vec<Op> {
        let mut ops = Vec::with_capacity(choices.len());
        for &(kind, a, tag, mask) in choices {
            let op = match kind % 3 {
                0 => {
                    let absent: Vec<usize> = (0..KEYS).filter(|&k| coins[k].is_none()).collect();
                    if absent.is_empty() {
                        continue;
                    }
                    Op::Create {
                        key: absent[usize::from(a) % absent.len()],
                        record: record(tag, mask),
                    }
                }
                1 => {
                    let live: Vec<(usize, u8)> = (0..KEYS)
                        .flat_map(|k| (0..OUTPUTS).map(move |o| (k, o)))
                        .filter(|&(k, o)| coins[k].is_some_and(|r| r.has(o)))
                        .collect();
                    if live.is_empty() {
                        continue;
                    }
                    let (key, output) = live[usize::from(a) % live.len()];
                    Op::Spend { key, output }
                }
                _ => Op::Bip30Overwrite {
                    key: key(a),
                    record: record(tag, mask),
                },
            };
            match op {
                Op::Create { key, record } | Op::Bip30Overwrite { key, record } => {
                    coins[key] = Some(record);
                }
                Op::Spend { key, output } => {
                    coins[key] = coins[key].and_then(|record| spend_output(record, output));
                }
            }
            ops.push(op);
        }
        ops
    }

    fn assert_matches_write_through(node: &Node, oracle: &WriteThrough) {
        assert_eq!(node.tip + 1, oracle.states.len());
        assert!(node.head <= node.tip);
        let durable = oracle.states[node.head];
        let tip = oracle.tip_state();
        assert_eq!(node.view.engine, durable);
        assert!(node.view.is_consistent(), "{:?}", node.view);
        for key in 0..KEYS {
            assert_eq!(node.view.read(key), tip[key]);
            assert_eq!(node.view.published(key), durable[key]);
            if let Some(Entry {
                state: State::Dirty { fresh: true },
                ..
            }) = node.view.entries[key]
            {
                assert_eq!(durable[key], None);
            }
        }
    }

    fn run(steps: &[Step]) {
        let mut node = Node::new();
        let mut oracle = WriteThrough::new();
        for step in steps {
            match step {
                Step::Connect(choices) => {
                    let ops = block(choices, oracle.tip_state());
                    assert_eq!(node.connect(&ops), Ok(()));
                    oracle.connect(&ops);
                }
                Step::CloseEpoch => {
                    node.close_epoch();
                }
                Step::Crash => {
                    let head = node.head;
                    node.crash();
                    assert_eq!(node.head, head);
                    oracle.truncate(node.head);
                }
                Step::CrashInCommit(lands) => {
                    let (old, new) = (node.head, node.tip);
                    node.crash_in_commit(*lands);
                    assert_eq!(node.head, if *lands { new } else { old });
                    assert_eq!(node.tip, node.head);
                    oracle.truncate(node.head);
                }
                Step::Evict(selector) => node.view.evict(key(*selector)),
                Step::Fill(selector) => node.view.fill(key(*selector)),
                Step::Disconnect => {
                    if node.tip == 0 {
                        assert_eq!(node.disconnect(), Err(ModelError::NoBlockToDisconnect));
                        continue;
                    }
                    let tip = node.tip;
                    assert!(node.disconnect().is_ok());
                    assert_eq!((node.head, node.tip), (tip - 1, tip - 1));
                    oracle.disconnect();
                }
            }
            assert_matches_write_through(&node, &oracle);
        }
    }

    fn step() -> impl Strategy<Value = Step> {
        prop_oneof![
            6 => prop::collection::vec(any::<(u8, u8, u8, u8)>(), 0..5).prop_map(Step::Connect),
            2 => Just(Step::CloseEpoch),
            1 => Just(Step::Crash),
            1 => any::<bool>().prop_map(Step::CrashInCommit),
            1 => any::<u8>().prop_map(Step::Evict),
            1 => any::<u8>().prop_map(Step::Fill),
            1 => Just(Step::Disconnect),
        ]
    }

    proptest! {
        #![proptest_config(proptest::test_runner::Config {
            failure_persistence: Some(std::boxed::Box::new(
                proptest::test_runner::FileFailurePersistence::Direct(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../testdata/storage/regressions/coins_model.txt"
                )),
            )),
            ..(ProptestConfig {
                cases: std::env::var("PROPTEST_CASES")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(2048),
                ..ProptestConfig::default()
            })
        })]

        // RCV-03
        #[test]
        fn write_back_engine_equals_write_through_at_every_durable_head(
            steps in prop::collection::vec(step(), 0..48)
        ) {
            run(&steps);
        }
    }

    fn rows(batch: Batch) -> Vec<(usize, Row)> {
        (0..KEYS)
            .filter_map(|key| batch[key].map(|row| (key, row)))
            .collect()
    }

    #[test]
    fn a_rejected_block_changes_nothing() {
        let coin = Record {
            tag: 3,
            unspent: 0b01,
        };
        let valid = Record {
            tag: 4,
            unspent: 0b11,
        };
        let empty = Record { tag: 5, unspent: 0 };
        let mut node = Node::new();
        assert_eq!(
            node.connect(&[Op::Create {
                key: 0,
                record: coin
            }]),
            Ok(())
        );
        assert_eq!(rows(node.close_epoch()), vec![(0, Row::Put(coin))]);
        let before = node.clone();
        let rejected = [
            (
                Op::Spend { key: 1, output: 0 },
                ModelError::MissingCoin { key: 1, output: 0 },
            ),
            (
                Op::Create {
                    key: 2,
                    record: valid,
                },
                ModelError::DuplicateCoin { key: 2 },
            ),
            (
                Op::Create {
                    key: 1,
                    record: empty,
                },
                ModelError::EmptyRecord { record: empty },
            ),
            (
                Op::Bip30Overwrite {
                    key: 1,
                    record: empty,
                },
                ModelError::EmptyRecord { record: empty },
            ),
        ];
        for (op, error) in rejected {
            let block = [
                Op::Create {
                    key: 2,
                    record: valid,
                },
                Op::Spend { key: 0, output: 0 },
                op,
            ];
            assert_eq!(node.connect(&block), Err(error));
            assert_eq!(node, before);
        }
    }

    // RCV-03
    #[test]
    fn disconnecting_a_bip30_overwrite_restores_no_coin() {
        let first = Record {
            tag: 1,
            unspent: 0b01,
        };
        let duplicate = Record {
            tag: 2,
            unspent: 0b01,
        };
        let mut node = Node::new();
        assert_eq!(
            node.connect(&[Op::Create {
                key: 0,
                record: first
            }]),
            Ok(())
        );
        assert_eq!(rows(node.close_epoch()), vec![(0, Row::Put(first))]);
        assert_eq!(
            node.connect(&[Op::Create {
                key: 1,
                record: first
            }]),
            Ok(())
        );
        assert_eq!(
            node.connect(&[Op::Bip30Overwrite {
                key: 0,
                record: duplicate
            }]),
            Ok(())
        );
        assert_eq!(
            node.disconnect().map(rows),
            Ok(vec![(0, Row::Delete), (1, Row::Put(first))])
        );
        assert_eq!(node.view.read(0), None);
        assert_eq!(node.view.engine, [None, Some(first), None]);
    }

    // RCV-03
    #[test]
    fn a_coin_created_and_spent_inside_one_epoch_never_reaches_the_engine() {
        let coin = Record {
            tag: 7,
            unspent: 0b11,
        };
        let mut node = Node::new();
        assert_eq!(
            node.connect(&[Op::Create {
                key: 0,
                record: coin
            }]),
            Ok(())
        );
        assert_eq!(
            node.connect(&[
                Op::Spend { key: 0, output: 0 },
                Op::Spend { key: 0, output: 1 },
            ]),
            Ok(())
        );
        assert_eq!(rows(node.close_epoch()), Vec::new());
        assert_eq!(node.view.engine, [None; KEYS]);
    }

    // RCV-03
    #[test]
    fn a_coin_recreated_over_a_durable_spent_coin_is_deleted_by_the_epoch() {
        let first = Record {
            tag: 1,
            unspent: 0b01,
        };
        let second = Record {
            tag: 2,
            unspent: 0b01,
        };
        let mut node = Node::new();
        assert_eq!(
            node.connect(&[Op::Create {
                key: 0,
                record: first
            }]),
            Ok(())
        );
        assert_eq!(rows(node.close_epoch()), vec![(0, Row::Put(first))]);
        assert_eq!(node.connect(&[Op::Spend { key: 0, output: 0 }]), Ok(()));
        assert_eq!(
            node.connect(&[Op::Create {
                key: 0,
                record: second
            }]),
            Ok(())
        );
        assert_eq!(node.connect(&[Op::Spend { key: 0, output: 0 }]), Ok(()));
        assert_eq!(rows(node.close_epoch()), vec![(0, Row::Delete)]);
        assert_eq!(node.view.engine, [None; KEYS]);
    }

    // RCV-03
    #[test]
    fn a_bip30_overwrite_of_an_uncached_coin_is_written_and_its_spend_deletes_the_row() {
        let first = Record {
            tag: 1,
            unspent: 0b01,
        };
        let duplicate = Record {
            tag: 2,
            unspent: 0b01,
        };
        let mut view = CoinView::new([Some(first), None, None]);
        view.write(0, Some(duplicate), Write::Bip30Overwrite);
        view.write(0, None, Write::Connect);
        assert_eq!(rows(view.commit()), vec![(0, Row::Delete)]);
        assert_eq!(view.engine, [None; KEYS]);
    }

    // RCV-03
    #[test]
    fn disconnect_merges_the_forced_epoch_batch_with_the_disconnect_batch() {
        let first = Record {
            tag: 1,
            unspent: 0b01,
        };
        let second = Record {
            tag: 2,
            unspent: 0b10,
        };
        let mut node = Node::new();
        assert_eq!(
            node.connect(&[Op::Create {
                key: 0,
                record: first
            }]),
            Ok(())
        );
        assert_eq!(
            node.connect(&[Op::Create {
                key: 1,
                record: second
            }]),
            Ok(())
        );
        assert_eq!(
            node.disconnect().map(rows),
            Ok(vec![(0, Row::Put(first)), (1, Row::Delete)])
        );
        assert_eq!(node.view.engine, [Some(first), None, None]);
        assert_eq!((node.head, node.tip), (1, 1));
    }

    mod production {
        use std::sync::Arc;

        use bitcoin_rs_consensus::primitives::Hash256;
        use bytes::Bytes;

        use super::super::{Batch, Coins, KEYS, Node, OUTPUTS, Op, Record, Row, Undo};
        use super::{Step, WriteThrough, block, key};
        use crate::durable_head::DurableHead;
        use crate::utxo::record::{OwnedUtxoOut, UtxoRecord};
        use crate::{
            AcceptedPrefix, CoinKey, CoinStore, ColumnFamily, CommitAuthority, KvStore,
            MemoryKvStore, PriorCoin,
        };

        fn coin_key(key: usize) -> CoinKey {
            CoinKey([u8::try_from(key).unwrap_or(u8::MAX); 32])
        }

        fn encode(key: usize, record: Record) -> Bytes {
            let outputs: Vec<OwnedUtxoOut> = (0..OUTPUTS)
                .filter(|&output| record.has(output))
                .map(|output| {
                    OwnedUtxoOut::new(
                        u32::from(output),
                        u64::from(record.tag),
                        vec![0x51],
                        false,
                        1,
                    )
                })
                .collect();
            let txid = Hash256::from_le_bytes(coin_key(key).as_bytes());
            let encoded = UtxoRecord::from_owned_outputs(txid, &outputs)
                .unwrap_or_else(|error| panic!("model record encodes: {error:?}"));
            Bytes::copy_from_slice(encoded.bytes())
        }

        fn decode(key: &CoinKey, bytes: Option<&[u8]>) -> Option<Record> {
            let record = UtxoRecord::from_encoded(key, bytes?.into())
                .unwrap_or_else(|error| panic!("production record decodes: {error:?}"));
            let mut decoded = Record { tag: 0, unspent: 0 };
            for output in record.outputs() {
                decoded.tag = u8::try_from(output.value).unwrap_or(u8::MAX);
                decoded.unspent |= 1 << output.vout;
            }
            Some(decoded)
        }

        struct Production {
            store: Arc<MemoryKvStore>,
            authority: CommitAuthority,
            head: Option<DurableHead>,
        }

        impl Production {
            fn new() -> Self {
                let store = Arc::new(MemoryKvStore::new());
                let authority = Self::authority(&store);
                Self {
                    store,
                    authority,
                    head: None,
                }
            }

            fn authority(store: &Arc<MemoryKvStore>) -> CommitAuthority {
                let engine: Arc<dyn KvStore> = Arc::<MemoryKvStore>::clone(store);
                let coins = Arc::new(CoinStore::open(Arc::clone(&engine), 1 << 20));
                CommitAuthority::new(engine, coins)
            }

            fn coins(&self) -> &CoinStore {
                self.authority.coins()
            }

            fn read(&self, key: usize) -> Option<Record> {
                let key = coin_key(key);
                let value = self
                    .coins()
                    .get(&key)
                    .unwrap_or_else(|error| panic!("view read: {error}"));
                decode(&key, value.as_deref())
            }

            fn connect(&self, block: &[Op]) {
                for op in block {
                    match *op {
                        Op::Create { key, record } => {
                            let prior = match self.read(key) {
                                Some(_) => PriorCoin::Present,
                                None => PriorCoin::Absent,
                            };
                            self.coins()
                                .stage(coin_key(key), Some(encode(key, record)), prior);
                        }
                        Op::Spend { key, output } => {
                            let next = self
                                .read(key)
                                .and_then(|record| record.spend(output))
                                .map(|record| encode(key, record));
                            self.coins().stage(coin_key(key), next, PriorCoin::Present);
                        }
                        Op::Bip30Overwrite { key, record } => {
                            let prior = match self.read(key) {
                                Some(_) => PriorCoin::Present,
                                None => PriorCoin::Absent,
                            };
                            self.coins()
                                .stage(coin_key(key), Some(encode(key, record)), prior);
                        }
                    }
                }
            }

            fn close(&mut self, height: usize) {
                let next = DurableHead {
                    commit_id: self.head.map_or(1, |head| head.commit_id + 1),
                    height: u32::try_from(height).unwrap_or(u32::MAX),
                    tip: Hash256::from_le_bytes(&[u8::try_from(height).unwrap_or(u8::MAX); 32]),
                    chain_tx_count: 0,
                    body_extent: None,
                    undo_extent: None,
                };
                self.authority
                    .commit_prefix(AcceptedPrefix {
                        expected_head: self.head,
                        next_head: next,
                        undo_rows: Vec::new(),
                        body_rows: Vec::new(),
                        attestation: None,
                    })
                    .unwrap_or_else(|error| panic!("epoch commit: {error}"));
                self.head = Some(next);
            }

            fn crash(&mut self) {
                self.authority = Self::authority(&self.store);
            }

            fn restore(&self, undo: &Undo) {
                for &(key, prior) in undo.iter().rev() {
                    let read = match self.read(key) {
                        Some(_) => PriorCoin::Present,
                        None => PriorCoin::Absent,
                    };
                    self.coins().stage(
                        coin_key(key),
                        prior.map(|record| encode(key, record)),
                        read,
                    );
                }
            }

            fn disconnect(&mut self, tip: usize, undo: &Undo, model_batch: Batch) {
                let before: Coins = std::array::from_fn(|key| self.engine_row(key));
                self.close(tip);
                let closed: Coins = std::array::from_fn(|key| self.engine_row(key));
                self.restore(undo);
                self.close(tip - 1);
                for (key, model_row) in model_batch.into_iter().enumerate() {
                    let persisted = self.engine_row(key);
                    if model_row.is_some() || before[key] != closed[key] || closed[key] != persisted
                    {
                        assert_eq!(
                            model_row,
                            Some(persisted.map_or(Row::Delete, Row::Put)),
                            "merged disconnect row of {key}"
                        );
                    }
                }
            }

            fn engine_row(&self, key: usize) -> Option<Record> {
                let key = coin_key(key);
                let row = self
                    .store
                    .get(ColumnFamily::Coins, key.as_bytes())
                    .unwrap_or_else(|error| panic!("engine read: {error}"));
                decode(&key, row.as_deref())
            }

            fn assert_matches(&self, node: &Node) {
                for key in 0..KEYS {
                    assert_eq!(self.read(key), node.view.read(key), "view read of {key}");
                    let committed_key = coin_key(key);
                    let committed = self
                        .coins()
                        .get_committed(&committed_key)
                        .unwrap_or_else(|error| panic!("committed read: {error}"));
                    assert_eq!(
                        decode(&committed_key, committed.as_deref()),
                        node.view.published(key),
                        "committed read of {key}"
                    );
                    assert_eq!(
                        self.engine_row(key),
                        node.view.engine[key],
                        "engine row of {key}"
                    );
                }
            }
        }

        fn run(steps: &[Step]) {
            let mut node = Node::new();
            let mut oracle = WriteThrough::new();
            let mut production = Production::new();
            for step in steps {
                match step {
                    Step::Connect(choices) => {
                        let ops = block(choices, oracle.tip_state());
                        production.connect(&ops);
                        assert_eq!(node.connect(&ops), Ok(()));
                        oracle.connect(&ops);
                    }
                    Step::CloseEpoch => {
                        production.close(node.tip);
                        node.close_epoch();
                    }
                    Step::Crash => {
                        production.crash();
                        node.crash();
                        oracle.truncate(node.head);
                    }
                    Step::CrashInCommit(lands) => {
                        if *lands {
                            production.close(node.tip);
                        }
                        production.crash();
                        node.crash_in_commit(*lands);
                        oracle.truncate(node.head);
                    }
                    Step::Evict(selector) => node.view.evict(key(*selector)),
                    Step::Fill(selector) => {
                        let fill = key(*selector);
                        production
                            .coins()
                            .get_committed(&coin_key(fill))
                            .unwrap_or_else(|error| panic!("fill read: {error}"));
                        node.view.fill(fill);
                    }
                    Step::Disconnect => {
                        if node.tip == 0 {
                            continue;
                        }
                        let tip = node.tip;
                        let Some(undo) = oracle.undo.last() else {
                            panic!("non-genesis tip has no undo");
                        };
                        let batch = node
                            .disconnect()
                            .unwrap_or_else(|error| panic!("model disconnect: {error}"));
                        production.disconnect(tip, undo, batch);
                        oracle.disconnect();
                    }
                }
                production.assert_matches(&node);
            }
        }

        proptest::proptest! {
            #![proptest_config(proptest::test_runner::Config {
                failure_persistence: Some(std::boxed::Box::new(
                    proptest::test_runner::FileFailurePersistence::Direct(concat!(
                        env!("CARGO_MANIFEST_DIR"),
                        "/../../testdata/storage/regressions/coins_model_production.txt"
                    )),
                )),
                ..(proptest::prelude::ProptestConfig {
                    cases: std::env::var("PROPTEST_CASES")
                        .ok()
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(2048),
                    ..proptest::prelude::ProptestConfig::default()
                })
            })]

            // WIN-04, WIN-05, RCV-03
            #[test]
            fn the_production_coin_view_follows_the_model_on_random_traces(
                steps in proptest::collection::vec(super::step(), 0..48)
            ) {
                run(&steps);
            }
        }
    }
}
