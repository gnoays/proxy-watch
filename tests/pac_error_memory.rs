#![cfg(pac_quickjs)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use proxy_watch::pac::{PacEvaluator, PacPolicy, PacScript, QuickJsEvaluator};
use proxy_watch::{Error, Url};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grew(by: usize) {
    PEAK.fetch_max(LIVE.fetch_add(by, Relaxed) + by, Relaxed);
}

// SAFETY: every call is forwarded to `System` with the caller's arguments unchanged, and the
// counting around it touches atomics only, so it neither allocates nor unwinds.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grew(layout.size());
        // SAFETY: the caller meets `GlobalAlloc::alloc`'s contract for `layout`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        // SAFETY: the caller meets `GlobalAlloc::dealloc`'s contract; `ptr` came from `System`
        // through this allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        grew(new_size);
        LIVE.fetch_sub(layout.size(), Relaxed);
        // SAFETY: the caller meets `GlobalAlloc::realloc`'s contract; `ptr` came from `System`
        // through this allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

#[test]
fn a_huge_invalid_return_costs_a_small_multiple_of_its_length() {
    const LEN: usize = 24 << 20;
    let script = PacScript::new(format!(
        "function FindProxyForURL(url, host) {{ return '@'.repeat({LEN}); }}"
    ));
    let evaluator = QuickJsEvaluator::new(PacPolicy::new().with_timeout(None));
    let url = Url::parse("http://example.com/").unwrap();

    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);
    let result = evaluator.evaluate(&script, &url, "example.com");
    let peak = PEAK.load(Relaxed) - before;

    assert!(
        matches!(result, Err(Error::PacInvalidResult { .. })),
        "{result:?}"
    );
    assert!(
        peak < 3 * LEN,
        "{} MiB for a {} MiB return",
        peak >> 20,
        LEN >> 20
    );
}
