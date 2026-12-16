#![cfg(feature = "mdbx")]

#[path = "test_support_error.rs"]
mod error;

use bitcoin_rs_storage::{
    BoundedReadError, ColumnFamily, KvPair, KvStore, MAX_KEY_SIZE, MdbxStore, RocksDbStore,
    StorageError,
};
use error::TestResult;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

struct TrackingAllocator;

thread_local! {
    static LARGE_ALLOCATIONS: Cell<Option<usize>> = const { Cell::new(None) };
}

fn record(size: usize) {
    if size >= 1024 * 1024 {
        let _ = LARGE_ALLOCATIONS.try_with(|count| {
            if let Some(n) = count.get() {
                count.set(Some(n + 1));
            }
        });
    }
}

// SAFETY: every allocation operation delegates unchanged to System.
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: the caller supplies the layout required by System.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller supplies a live allocation and its layout.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(size);
        // SAFETY: the caller supplies the allocation and valid new size.
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: TrackingAllocator = TrackingAllocator;

// API-02
#[test]
fn bounded_read_rejects_before_value_allocation() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = MdbxStore::open(dir.path())?;
    let cf = ColumnFamily::TxConfirmed;
    let value = vec![0x5a; 2 * 1024 * 1024];
    store.put(cf, b"large", &value)?;
    store.put(cf, b"empty", b"")?;
    assert_eq!(store.get_bounded(cf, b"missing", 0)?, None);
    assert_eq!(store.get_bounded(cf, b"empty", 0)?, Some(vec![]));
    assert_eq!(
        store.get_bounded(cf, b"large", value.len())?,
        Some(value.clone())
    );
    for limit in [0, value.len() - 1] {
        LARGE_ALLOCATIONS.with(|count| count.set(Some(0)));
        let result = store.get_bounded(cf, b"large", limit);
        let Some(allocations) = LARGE_ALLOCATIONS.with(|count| count.replace(None)) else {
            return Err(
                StorageError::InvalidOperation("allocation measurement was not active").into(),
            );
        };
        assert!(matches!(
            result,
            Err(BoundedReadError::Limit { size, limit: actual })
                if size == value.len() && actual == limit
        ));
        assert_eq!(
            allocations, 0,
            "rejected value was allocated before checking its bound"
        );
    }
    Ok(())
}

// BUD-01
#[test]
fn bounded_snapshot_locator_and_prefix_reads_reject_before_rust_copy() -> TestResult {
    let dir = tempfile::tempdir()?;
    let rocks = RocksDbStore::open(dir.path().join("rocks"))?;
    let mdbx = MdbxStore::open(dir.path().join("mdbx"))?;
    let cf = ColumnFamily::TxConfirmed;
    let key = b"\x54large";
    let value = vec![0x5a; 2 * 1024 * 1024];
    let stores: [&dyn KvStore; 2] = [&rocks, &mdbx];
    for store in stores {
        store.put(cf, key, &value)?;
        let snapshot = store.snapshot()?;
        for limit in [0, value.len() - 1] {
            for read in 0..5 {
                LARGE_ALLOCATIONS.with(|count| count.set(Some(0)));
                let (result, expected_size) = match read {
                    0 => (
                        snapshot.get_bounded(cf, key, limit).map(|_| ()),
                        value.len(),
                    ),
                    1 => (
                        snapshot
                            .get_many_sorted_bounded(cf, &[key], limit)
                            .map(|_| ()),
                        value.len(),
                    ),
                    2 => (
                        snapshot
                            .first_prefix_from_bounded(cf, b"\x54", key, limit)
                            .map(|_| ()),
                        value.len() + key.len(),
                    ),
                    3 => (
                        snapshot
                            .last_prefix_from_bounded(cf, b"\x54", key, limit)
                            .map(|_| ()),
                        value.len() + key.len(),
                    ),
                    _ => (
                        snapshot.visit_prefix_bounded(cf, b"\x54", limit, &mut |_, _| {
                            panic!("oversized row reached the visitor")
                        }),
                        value.len() + key.len(),
                    ),
                };
                let allocations = LARGE_ALLOCATIONS.with(|count| count.replace(None));
                assert_eq!(
                    result,
                    Err(BoundedReadError::Limit {
                        size: expected_size,
                        limit
                    })
                );
                assert_eq!(allocations, Some(0), "read {read} copied a row it refused");
            }
        }
    }
    Ok(())
}

// BUD-01
#[test]
fn mdbx_bounded_visit_continues_after_a_maximum_length_key() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = MdbxStore::open(dir.path())?;
    let cf = ColumnFamily::TxConfirmed;
    let key = [b'p'; MAX_KEY_SIZE];
    let data: &[(&[u8], &[u8])] = &[
        (b"p", b"first"),
        (&key, b"x"),
        (b"pz", b"y"),
        (b"q", b"outside"),
    ];
    for &(key, value) in data {
        store.put(cf, key, value)?;
    }
    let snapshot = store.snapshot()?;
    store.put(cf, b"pz", b"new")?;
    let mut visited = 0;
    assert_eq!(
        snapshot.visit_prefix_bounded(cf, b"p", MAX_KEY_SIZE, &mut |_, _| visited += 1),
        Err(BoundedReadError::Limit {
            size: MAX_KEY_SIZE + 1,
            limit: MAX_KEY_SIZE,
        })
    );
    assert_eq!(visited, 1);
    for prefix in [b"p".as_slice(), &key, b"", b"z"] {
        let mut rows = Vec::new();
        snapshot.visit_prefix_bounded(cf, prefix, MAX_KEY_SIZE + 1, &mut |key, value| {
            rows.push((key.to_vec(), value.to_vec()));
        })?;
        assert!(
            rows.iter()
                .map(|(k, v)| (k.as_slice(), v.as_slice()))
                .eq(data
                    .iter()
                    .copied()
                    .filter(|(key, _)| key.starts_with(prefix)))
        );
    }
    Ok(())
}

// BUD-01
#[test]
fn mdbx_bounded_prefix_seeks_return_the_cursor_contract_rows() -> TestResult {
    fn row(key: &[u8], value: &[u8]) -> Option<KvPair> {
        Some((key.to_vec(), value.to_vec()))
    }

    let dir = tempfile::tempdir()?;
    let store = MdbxStore::open(dir.path())?;
    let cf = ColumnFamily::TxConfirmed;
    for (key, value) in [
        (b"p:1".as_slice(), b"large".as_slice()),
        (b"p:2", b"x"),
        (b"p:2x", b"y"),
        (b"q:0", b"z"),
    ] {
        store.put(cf, key, value)?;
    }
    let snapshot = store.snapshot()?;
    let first = |prefix: &[u8], start: &[u8], limit: usize| {
        snapshot.first_prefix_from_bounded(cf, prefix, start, limit)
    };
    let last = |prefix: &[u8], start: &[u8], limit: usize| {
        snapshot.last_prefix_from_bounded(cf, prefix, start, limit)
    };

    assert_eq!(first(b"p:", b"o", 8), Ok(row(b"p:1", b"large")));
    assert_eq!(first(b"p:", b"p:2", 4), Ok(row(b"p:2", b"x")));
    assert_eq!(first(b"p:", b"p:2j", 5), Ok(row(b"p:2x", b"y")));
    assert_eq!(first(b"p:", b"q:0", 8), Ok(None));
    assert_eq!(first(b"r:", b"", 8), Ok(None));

    assert_eq!(last(b"p:", b"o", 8), Ok(None));
    assert_eq!(last(b"p:", b"p:2", 4), Ok(row(b"p:2", b"x")));
    assert_eq!(last(b"p:", b"p:2j", 4), Ok(row(b"p:2", b"x")));
    assert_eq!(last(b"p:", b"z", 5), Ok(row(b"p:2x", b"y")));
    assert_eq!(last(b"r:", b"z", 8), Ok(None));
    Ok(())
}
