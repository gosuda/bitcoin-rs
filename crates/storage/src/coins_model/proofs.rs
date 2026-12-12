use super::{CoinView, Entry, KEYS, Record, Row, State, Write};

fn any_record() -> Record {
    let record = Record {
        tag: kani::any(),
        unspent: kani::any(),
    };
    kani::assume(record.is_well_formed());
    record
}

fn any_coin() -> Option<Record> {
    if kani::any() {
        Some(any_record())
    } else {
        None
    }
}

fn any_entry() -> Option<Entry> {
    let selector: u8 = kani::any();
    kani::assume(selector < 4);
    let record = any_coin();
    match selector {
        0 => None,
        1 => Some(Entry {
            record,
            state: State::Clean,
        }),
        2 => Some(Entry {
            record,
            state: State::Dirty { fresh: false },
        }),
        _ => Some(Entry {
            record,
            state: State::Dirty { fresh: true },
        }),
    }
}

fn any_consistent_view() -> CoinView {
    let mut view = CoinView::new([any_coin(), any_coin(), any_coin()]);
    view.entries = [any_entry(), any_entry(), any_entry()];
    kani::assume(view.is_consistent());
    view
}

fn any_key() -> usize {
    let key: usize = kani::any();
    kani::assume(key < KEYS);
    key
}

fn any_valid_write(view: &CoinView, key: usize) -> (Option<Record>, Write) {
    let write = if kani::any() {
        Write::Connect
    } else {
        Write::Bip30Overwrite
    };
    let next = match (view.read(key), write) {
        (_, Write::Bip30Overwrite) | (None, Write::Connect) => Some(any_record()),
        (Some(record), Write::Connect) => {
            let output: u8 = kani::any();
            kani::assume(record.has(output));
            record.spend(output)
        }
    };
    (next, write)
}

// RCV-03
#[kani::proof]
#[kani::unwind(4)]
fn a_creation_over_a_confirmed_miss_is_fresh() {
    let mut view = any_consistent_view();
    let key = any_key();
    kani::assume(view.entries[key].is_none() && view.engine[key].is_none());
    let record = any_record();
    view.write(key, Some(record), Write::Connect);
    assert_eq!(
        view.entries[key],
        Some(Entry {
            record: Some(record),
            state: State::Dirty { fresh: true },
        })
    );
}

// RCV-03
#[kani::proof]
#[kani::unwind(4)]
fn a_creation_over_an_existing_entry_is_not_fresh() {
    let mut view = any_consistent_view();
    let key = any_key();
    kani::assume(view.entries[key].is_some() && view.read(key).is_none());
    let record = any_record();
    view.write(key, Some(record), Write::Connect);
    assert_eq!(
        view.entries[key],
        Some(Entry {
            record: Some(record),
            state: State::Dirty { fresh: false },
        })
    );
}

// RCV-03
#[kani::proof]
#[kani::unwind(4)]
fn spending_a_fresh_entry_removes_it_without_a_row() {
    let mut view = any_consistent_view();
    let key = any_key();
    kani::assume(matches!(
        view.entries[key],
        Some(Entry {
            state: State::Dirty { fresh: true },
            ..
        })
    ));
    let engine = view.engine;
    view.write(key, None, Write::Connect);
    assert_eq!(view.entries[key], None);
    assert_eq!(view.engine, engine);
    assert_eq!(view.read(key), None);
    let batch = view.commit();
    assert_eq!(batch[key], None);
    assert_eq!(view.engine[key], None);
}

// RCV-03
#[kani::proof]
#[kani::unwind(4)]
fn spending_a_non_fresh_coin_leaves_a_dirty_tombstone() {
    let mut view = any_consistent_view();
    let key = any_key();
    kani::assume(view.read(key).is_some());
    kani::assume(!matches!(
        view.entries[key],
        Some(Entry {
            state: State::Dirty { fresh: true },
            ..
        })
    ));
    view.write(key, None, Write::Connect);
    assert_eq!(
        view.entries[key],
        Some(Entry {
            record: None,
            state: State::Dirty { fresh: false },
        })
    );
}

// RCV-03
#[kani::proof]
#[kani::unwind(4)]
fn a_bip30_overwrite_is_never_fresh() {
    let mut view = any_consistent_view();
    let key = any_key();
    let record = any_record();
    view.write(key, Some(record), Write::Bip30Overwrite);
    assert_eq!(
        view.entries[key],
        Some(Entry {
            record: Some(record),
            state: State::Dirty { fresh: false },
        })
    );
}

// RCV-03
#[kani::proof]
#[kani::unwind(4)]
fn an_epoch_commit_writes_the_view_and_leaves_no_dirty_entry() {
    let mut view = any_consistent_view();
    let before: [Option<Record>; KEYS] = [view.read(0), view.read(1), view.read(2)];
    let staged = view.entries;
    let batch = view.commit();
    for (entry, row) in staged.into_iter().zip(batch) {
        let expected = match entry {
            Some(Entry {
                record,
                state: State::Dirty { .. },
            }) => Some(record.map_or(Row::Delete, Row::Put)),
            _ => None,
        };
        assert_eq!(row, expected);
    }
    assert!(view.is_consistent());
    assert_eq!(view.engine, before);
    for key in 0..KEYS {
        assert!(!matches!(
            view.entries[key],
            Some(Entry {
                state: State::Dirty { .. },
                ..
            })
        ));
    }
}

// RCV-03
#[kani::proof]
#[kani::unwind(4)]
fn a_valid_write_keeps_the_view_consistent_and_the_engine_unchanged() {
    let mut view = any_consistent_view();
    let key = any_key();
    let (next, write) = any_valid_write(&view, key);
    let engine = view.engine;
    let before: [Option<Record>; KEYS] = [view.read(0), view.read(1), view.read(2)];
    view.write(key, next, write);
    assert!(view.is_consistent());
    assert_eq!(view.engine, engine);
    for other in 0..KEYS {
        let expected = if other == key { next } else { before[other] };
        assert_eq!(view.read(other), expected);
    }
}

// RCV-03
#[kani::proof]
#[kani::unwind(4)]
fn a_fill_keeps_the_view_consistent_and_every_read_unchanged() {
    let mut view = any_consistent_view();
    let key = any_key();
    let engine = view.engine;
    let reads: [Option<Record>; KEYS] = [view.read(0), view.read(1), view.read(2)];
    view.fill(key);
    assert!(view.is_consistent());
    assert_eq!(view.engine, engine);
    for other in 0..KEYS {
        assert_eq!(view.read(other), reads[other]);
    }
}

// RCV-03
#[kani::proof]
#[kani::unwind(4)]
fn an_evict_keeps_the_view_consistent_and_every_read_unchanged() {
    let mut view = any_consistent_view();
    let key = any_key();
    let engine = view.engine;
    let reads: [Option<Record>; KEYS] = [view.read(0), view.read(1), view.read(2)];
    view.evict(key);
    assert!(view.is_consistent());
    assert_eq!(view.engine, engine);
    for other in 0..KEYS {
        assert_eq!(view.read(other), reads[other]);
    }
}
