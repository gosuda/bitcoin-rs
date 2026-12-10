//! A witness counts operations only on the thread that arms it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

type Counter = Cell<(Option<usize>, usize)>;

thread_local! {
    static ALLOCATIONS: Counter = const { Cell::new((None, 0)) };
    static DEALLOCATIONS: Counter = const { Cell::new((None, 0)) };
}

fn record(size: usize) {
    let _ = ALLOCATIONS.try_with(|allocations| {
        let (minimum, count) = allocations.get();
        if minimum.is_some_and(|minimum| size >= minimum) {
            allocations.set((minimum, count.saturating_add(1)));
        }
    });
}

struct TrackingAllocator;

// SAFETY: All allocation operations forward the caller's arguments unchanged to System.
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: The caller supplies the layout required by System.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record(layout.size());
        // SAFETY: The caller supplies the layout required by System.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: The caller supplies a live System allocation and its layout.
        unsafe { System.dealloc(ptr, layout) };
        let _ = DEALLOCATIONS.try_with(|deallocations| {
            let (size, count) = deallocations.get();
            if size == Some(layout.size()) {
                deallocations.set((size, count.saturating_add(1)));
            }
        });
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        record(size);
        // SAFETY: The caller supplies a live System allocation, its layout and a valid new size.
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static ALLOCATOR: TrackingAllocator = TrackingAllocator;

struct Disarm<'a>(&'a Counter);

impl Drop for Disarm<'_> {
    fn drop(&mut self) {
        self.0.set((None, 0));
    }
}

pub(crate) fn count_at_least<T>(minimum: usize, run: impl FnOnce() -> T) -> (T, usize) {
    ALLOCATIONS.with(|allocations| {
        assert!(allocations.get().0.is_none(), "nested allocation witness");
        let _disarm = Disarm(allocations);
        allocations.set((Some(minimum), 0));
        let result = run();
        (result, allocations.get().1)
    })
}

pub(crate) fn count_deallocations<T>(size: usize, run: impl FnOnce() -> T) -> (T, usize) {
    DEALLOCATIONS.with(|deallocations| {
        assert!(
            deallocations.get().0.is_none(),
            "nested deallocation witness"
        );
        let _disarm = Disarm(deallocations);
        deallocations.set((Some(size), 0));
        let result = run();
        (result, deallocations.get().1)
    })
}

pub(crate) fn observed_deallocations() -> usize {
    DEALLOCATIONS.with(|deallocations| deallocations.get().1)
}

#[test]
fn allocation_witness_excludes_rayon_worker_allocations() -> Result<(), rayon::ThreadPoolBuildError>
{
    const MINIMUM: usize = 1 << 20;
    let pool = rayon::ThreadPoolBuilder::new().num_threads(1).build()?;
    let ((_allocation, worker_allocations), caller_allocations) = count_at_least(MINIMUM, || {
        pool.install(|| count_at_least(MINIMUM, || std::hint::black_box(vec![0_u8; MINIMUM])))
    });
    assert!(worker_allocations > 0);
    assert_eq!(caller_allocations, 0);
    Ok(())
}
