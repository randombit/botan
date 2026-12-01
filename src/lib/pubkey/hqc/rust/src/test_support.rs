//! Hash, secure-memory and declassification callbacks for the crate's own tests.
//!
//! The tests drive the crate through the same C-signature callbacks Botan
//! uses, implemented here with the `sha3` crate (a dev-dependency only) and
//! the Rust system allocator. A [`TestCtx`] can be attached as the `ctx`
//! pointer to count invocations, track live allocations and inject failures.

use crate::callbacks::{
    CallbackProvider, HqcAllocCallbacks, HqcBuffer, HqcCallbacks, HqcCtCallbacks, HqcHashCallbacks, HqcXof,
    HQC_CALLBACKS_VERSION,
};
use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};
use sha3::digest::{ExtendableOutput, FixedOutput, Update, XofReader};
use sha3::{Sha3_256, Sha3_512, Shake256};
use std::alloc::{alloc_zeroed, dealloc, GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::HashMap;
use std::sync::Mutex;

/// Alignment of test allocations, matching what Botan's allocator delivers.
const ALLOC_ALIGN: usize = 16;

/// Optional per-test state reachable through the `ctx` pointer.
#[derive(Default)]
pub struct TestCtx {
    pub xofs_created: AtomicUsize,
    pub xofs_freed: AtomicUsize,
    pub squeezes: AtomicUsize,
    /// If set, the squeeze with this index (0-based) fails.
    pub fail_squeeze_at: Option<usize>,

    pub allocs: AtomicUsize,
    pub frees: AtomicUsize,
    pub bytes_live: AtomicUsize,
    /// Frees whose pointer was unknown or whose length did not match the allocation.
    pub bad_frees: AtomicUsize,
    /// If set, the allocation with this index (0-based) fails.
    pub fail_alloc_at: Option<usize>,

    /// Number of values the crate declassified.
    pub declassified: AtomicUsize,
    /// Declassifications that did not concern exactly one `u32`.
    pub bad_declassifications: AtomicUsize,
    live: Mutex<HashMap<usize, usize>>,
}

impl TestCtx {
    pub fn as_ptr(&self) -> *mut c_void {
        (self as *const TestCtx).cast_mut().cast()
    }

    /// True if every allocation was returned with its exact length.
    pub fn all_memory_returned(&self) -> bool {
        self.bytes_live.load(Ordering::SeqCst) == 0
            && self.bad_frees.load(Ordering::SeqCst) == 0
            && self.allocs.load(Ordering::SeqCst) == self.frees.load(Ordering::SeqCst)
    }
}

fn ctx<'a>(ptr: *mut c_void) -> Option<&'a TestCtx> {
    // SAFETY: tests only ever pass null or a pointer to a live `TestCtx`.
    unsafe { ptr.cast::<TestCtx>().as_ref() }
}

unsafe fn parts<'a>(parts: *const HqcBuffer, n_parts: usize) -> &'a [HqcBuffer] {
    if n_parts == 0 {
        return &[];
    }
    unsafe { core::slice::from_raw_parts(parts, n_parts) }
}

unsafe fn absorb<H: Update>(h: &mut H, bufs: &[HqcBuffer]) {
    for b in bufs {
        if b.len > 0 {
            h.update(unsafe { core::slice::from_raw_parts(b.data, b.len) });
        }
    }
}

unsafe extern "C" fn sha3_256_cb(_ctx: *mut c_void, p: *const HqcBuffer, n: usize, out: *mut u8) -> i32 {
    let mut h = Sha3_256::default();
    unsafe { absorb(&mut h, parts(p, n)) };
    let digest = h.finalize_fixed();
    unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), out, 32) };
    0
}

unsafe extern "C" fn sha3_512_cb(_ctx: *mut c_void, p: *const HqcBuffer, n: usize, out: *mut u8) -> i32 {
    let mut h = Sha3_512::default();
    unsafe { absorb(&mut h, parts(p, n)) };
    let digest = h.finalize_fixed();
    unsafe { core::ptr::copy_nonoverlapping(digest.as_ptr(), out, 64) };
    0
}

type ReaderBox = Box<dyn XofReader>;

unsafe extern "C" fn shake256_init_cb(c: *mut c_void, p: *const HqcBuffer, n: usize, out: *mut *mut HqcXof) -> i32 {
    let mut h = Shake256::default();
    unsafe { absorb(&mut h, parts(p, n)) };
    let reader: ReaderBox = Box::new(h.finalize_xof());
    if let Some(t) = ctx(c) {
        t.xofs_created.fetch_add(1, Ordering::SeqCst);
    }
    unsafe { *out = Box::into_raw(Box::new(reader)).cast::<HqcXof>() };
    0
}

unsafe extern "C" fn shake256_squeeze_cb(c: *mut c_void, xof: *mut HqcXof, out: *mut u8, out_len: usize) -> i32 {
    if let Some(t) = ctx(c) {
        let idx = t.squeezes.fetch_add(1, Ordering::SeqCst);
        if t.fail_squeeze_at == Some(idx) {
            return -1;
        }
    }
    let reader = unsafe { &mut *xof.cast::<ReaderBox>() };
    reader.read(unsafe { core::slice::from_raw_parts_mut(out, out_len) });
    0
}

unsafe extern "C" fn shake256_free_cb(c: *mut c_void, xof: *mut HqcXof) {
    if let Some(t) = ctx(c) {
        t.xofs_freed.fetch_add(1, Ordering::SeqCst);
    }
    drop(unsafe { Box::from_raw(xof.cast::<ReaderBox>()) });
}

fn layout(len: usize) -> Layout {
    Layout::from_size_align(len, ALLOC_ALIGN).expect("valid layout")
}

unsafe extern "C" fn secure_alloc_cb(c: *mut c_void, len: usize) -> *mut c_void {
    if len == 0 {
        return core::ptr::null_mut();
    }
    if let Some(t) = ctx(c) {
        let idx = t.allocs.fetch_add(1, Ordering::SeqCst);
        if t.fail_alloc_at == Some(idx) {
            // Keep allocs == frees bookkeeping consistent for a failed request
            t.allocs.fetch_sub(1, Ordering::SeqCst);
            return core::ptr::null_mut();
        }
    }
    // SAFETY: `len > 0`, so the layout is non-zero-sized.
    let p = unsafe { alloc_zeroed(layout(len)) };
    if p.is_null() {
        return core::ptr::null_mut();
    }
    if let Some(t) = ctx(c) {
        t.bytes_live.fetch_add(len, Ordering::SeqCst);
        t.live.lock().unwrap().insert(p as usize, len);
    }
    p.cast()
}

unsafe extern "C" fn secure_free_cb(c: *mut c_void, ptr: *mut c_void, len: usize) {
    if ptr.is_null() {
        return;
    }
    if let Some(t) = ctx(c) {
        t.frees.fetch_add(1, Ordering::SeqCst);
        match t.live.lock().unwrap().remove(&(ptr as usize)) {
            Some(l) if l == len => {
                t.bytes_live.fetch_sub(len, Ordering::SeqCst);
            }
            _ => {
                // Unknown pointer or wrong length: record, and do not touch the memory.
                t.bad_frees.fetch_add(1, Ordering::SeqCst);
                return;
            }
        }
    }
    // Scrub as a real provider would, then release.
    // SAFETY: `ptr` came from `secure_alloc_cb` with the same `len`.
    unsafe {
        core::ptr::write_bytes(ptr.cast::<u8>(), 0, len);
        dealloc(ptr.cast::<u8>(), layout(len));
    }
}

/// Stands in for a constant-time checker: counts the calls and leaves the
/// value alone.
unsafe extern "C" fn declassify_cb(c: *mut c_void, ptr: *mut c_void, len: usize) {
    if let Some(t) = ctx(c) {
        t.declassified.fetch_add(1, Ordering::SeqCst);
        if ptr.is_null() || len != core::mem::size_of::<u32>() {
            t.bad_declassifications.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// The callback struct as Botan would fill it, with an optional context.
pub fn callbacks_with(ctx: *mut c_void) -> HqcCallbacks {
    HqcCallbacks {
        version: HQC_CALLBACKS_VERSION,
        hash: HqcHashCallbacks {
            ctx,
            sha3_256: Some(sha3_256_cb),
            sha3_512: Some(sha3_512_cb),
            shake256_init: Some(shake256_init_cb),
            shake256_squeeze: Some(shake256_squeeze_cb),
            shake256_free: Some(shake256_free_cb),
        },
        alloc: HqcAllocCallbacks {
            ctx,
            secure_alloc: Some(secure_alloc_cb),
            secure_free: Some(secure_free_cb),
        },
        ct: HqcCtCallbacks {
            ctx,
            declassify: Some(declassify_cb),
        },
    }
}

/// The callback struct without a context.
pub fn callbacks() -> HqcCallbacks {
    callbacks_with(core::ptr::null_mut())
}

/// Longest needle [`ReleaseInspection`] can search for.
const MAX_NEEDLE: usize = 64;
/// Number of block sizes [`ReleaseInspection`] can watch.
const MAX_WATCH: usize = 4;

/// What the inspecting allocator saw on the current thread.
#[derive(Clone, Copy)]
struct Inspection {
    needle: [u8; MAX_NEEDLE],
    needle_len: usize,
    needle_hits: usize,
    watch: [usize; MAX_WATCH],
    watch_len: usize,
    watch_seen: [usize; MAX_WATCH],
    watch_dirty: [usize; MAX_WATCH],
}

impl Inspection {
    const IDLE: Self = Self {
        needle: [0; MAX_NEEDLE],
        needle_len: 0,
        needle_hits: 0,
        watch: [0; MAX_WATCH],
        watch_len: 0,
        watch_seen: [0; MAX_WATCH],
        watch_dirty: [0; MAX_WATCH],
    };
}

thread_local! {
    // Const-initialised and without a destructor, so the allocator can reach
    // it at any point of a thread's life without allocating.
    static INSPECTION: Cell<Inspection> = const { Cell::new(Inspection::IDLE) };
    // Kept apart from the state so that a release on an unarmed thread reads
    // this one flag and nothing else.
    static ARMED: Cell<bool> = const { Cell::new(false) };
}

/// The test binary's global allocator: the system allocator, which in
/// addition looks at every block at the moment it is released.
///
/// While a [`ReleaseInspection`] is armed on the releasing thread, it counts
/// the blocks that still contain the registered needle, and for the watched
/// block sizes whether the block is entirely zero. This is the release-time
/// observation the audit used to show residual secrets. Unarmed threads only
/// pay for reading one thread-local flag per release.
pub struct InspectingAllocator;

// SAFETY: every request is forwarded unchanged to `System`; the inspection
// only reads the block that is about to be released, which the caller still
// owns for the duration of `dealloc`, and does not allocate.
unsafe impl GlobalAlloc for InspectingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // A moving realloc releases the old block without passing through
        // `dealloc`, so it is inspected here.
        unsafe {
            inspect_release(ptr, layout.size());
            System.realloc(ptr, layout, new_size)
        }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe {
            inspect_release(ptr, layout.size());
            System.dealloc(ptr, layout);
        }
    }
}

unsafe fn inspect_release(ptr: *mut u8, len: usize) {
    if !ARMED.try_with(Cell::get).unwrap_or(false) {
        return;
    }
    let _ = INSPECTION.try_with(|cell| {
        let mut s = cell.get();
        // SAFETY: the block is live and `len` bytes long until it is released.
        let block = unsafe { core::slice::from_raw_parts(ptr, len) };

        let needle = &s.needle[..s.needle_len];
        if !needle.is_empty() && block.windows(needle.len()).any(|w| w == needle) {
            s.needle_hits += 1;
        }
        for i in 0..s.watch_len {
            if s.watch[i] == len {
                s.watch_seen[i] += 1;
                if block.iter().any(|&b| b != 0) {
                    s.watch_dirty[i] += 1;
                }
            }
        }
        cell.set(s);
    });
}

/// What was observed for one watched block size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchedSize {
    /// Blocks of this size released while armed.
    pub released: usize,
    /// Those of them that were not entirely zero.
    pub dirty: usize,
}

/// Arms the release-time inspection for the current thread until dropped.
///
/// Everything the test wants to keep out of the picture (its own copies of
/// the needle, in particular) has to stay alive until after the drop.
pub struct ReleaseInspection {
    _not_send: core::marker::PhantomData<*const ()>,
}

impl ReleaseInspection {
    /// Starts counting released blocks that contain `needle` (if not empty),
    /// and released blocks of the sizes in `watch_bytes` that are not zero.
    pub fn arm(needle: &[u8], watch_bytes: &[usize]) -> Self {
        assert!(needle.len() <= MAX_NEEDLE && watch_bytes.len() <= MAX_WATCH);
        let mut s = Inspection::IDLE;
        s.needle[..needle.len()].copy_from_slice(needle);
        s.needle_len = needle.len();
        s.watch[..watch_bytes.len()].copy_from_slice(watch_bytes);
        s.watch_len = watch_bytes.len();
        assert!(!ARMED.get(), "inspection already armed on this thread");
        INSPECTION.set(s);
        ARMED.set(true);
        Self {
            _not_send: core::marker::PhantomData,
        }
    }

    /// Released blocks that contained the needle so far.
    pub fn needle_hits(&self) -> usize {
        INSPECTION.with(|cell| cell.get().needle_hits)
    }

    /// The observation for the `index`-th watched size, in `arm` order.
    pub fn watched(&self, index: usize) -> WatchedSize {
        INSPECTION.with(|cell| {
            let s = cell.get();
            assert!(index < s.watch_len);
            WatchedSize {
                released: s.watch_seen[index],
                dirty: s.watch_dirty[index],
            }
        })
    }
}

impl Drop for ReleaseInspection {
    fn drop(&mut self) {
        ARMED.set(false);
        INSPECTION.set(Inspection::IDLE);
    }
}

/// A provider over `cb`, for tests of the Rust-level API.
pub fn provider(cb: &HqcCallbacks) -> CallbackProvider<'_> {
    unsafe { CallbackProvider::new(cb) }.expect("test callbacks are valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::HashProvider;
    use crate::secmem::{zeroize_slice, SecretVec, SecureBuffer};
    use hex_literal::hex;

    /// SHA3-256("abc") and SHA3-512("abc") from FIPS 202 examples; SHAKE256("abc")
    /// prefix from the same source.
    #[test]
    fn test_callbacks_compute_the_standard_functions() {
        let cb = callbacks();
        let h = provider(&cb);

        let mut out32 = [0u8; 32];
        h.sha3_256(&[b"a", b"bc"], &mut out32).unwrap();
        assert_eq!(out32, hex!("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"));

        let mut out64 = [0u8; 64];
        h.sha3_512(&[b"abc"], &mut out64).unwrap();
        assert_eq!(
            out64[..16],
            hex!("b751850b1a57168a5693cd924b6b096e")
        );

        let mut xof = h.shake256(&[b"ab", b"c"]).unwrap();
        let mut a = [0u8; 5];
        let mut b = [0u8; 11];
        xof.squeeze(&mut a).unwrap();
        xof.squeeze(&mut b).unwrap();
        let mut joined = [0u8; 16];
        joined[..5].copy_from_slice(&a);
        joined[5..].copy_from_slice(&b);
        assert_eq!(joined, hex!("483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739")[..16]);
    }

    #[test]
    fn every_xof_is_released_and_failures_propagate() {
        let mut t = TestCtx::default();
        t.fail_squeeze_at = Some(3);
        let cb = callbacks_with(t.as_ptr());
        let h = provider(&cb);

        {
            let mut xof = h.shake256(&[b"x"]).unwrap();
            let mut buf = [0u8; 300];
            xof.squeeze(&mut buf).unwrap(); // squeezes 0 (direct, 300 >= buffer)
            xof.squeeze(&mut buf[..3]).unwrap(); // squeeze 1 (refill)
            xof.squeeze(&mut buf[..200]).unwrap(); // rest of buffer + squeeze 2
            assert!(xof.squeeze(&mut buf[..3]).is_ok()); // served from buffer
            let mut big = [0u8; 400];
            assert!(xof.squeeze(&mut big).is_err()); // squeeze 3 fails
        }
        assert_eq!(t.xofs_created.load(Ordering::SeqCst), 1);
        assert_eq!(t.xofs_freed.load(Ordering::SeqCst), 1);
    }

    /// Buffered squeezing must not change the output stream.
    #[test]
    fn buffered_squeeze_matches_one_shot() {
        let cb = callbacks();
        let h = provider(&cb);

        let mut one_shot = vec![0u8; 1000];
        h.shake256(&[b"seed"]).unwrap().squeeze(&mut one_shot).unwrap();

        let mut pieces = Vec::new();
        let mut xof = h.shake256(&[b"seed"]).unwrap();
        for len in [3usize, 3, 32, 136, 1, 200, 500, 125] {
            let mut chunk = vec![0u8; len];
            xof.squeeze(&mut chunk).unwrap();
            pieces.extend_from_slice(&chunk);
        }
        assert_eq!(pieces, one_shot);
    }

    #[test]
    fn secure_buffers_are_zeroed_typed_and_returned_with_their_length() {
        let t = TestCtx::default();
        let cb = callbacks_with(t.as_ptr());
        let h = provider(&cb);

        {
            let mut words = SecureBuffer::<u64>::zeroed(&h, 7).unwrap();
            assert!(words.iter().all(|&w| w == 0));
            words[3] = 0x0123_4567_89ab_cdef;
            let bytes = SecureBuffer::<u8>::from_slice(&h, b"secret").unwrap();
            assert_eq!(&*bytes, b"secret");
            let empty = SecureBuffer::<u32>::zeroed(&h, 0).unwrap();
            assert!(empty.is_empty());
            assert_eq!(t.bytes_live.load(Ordering::SeqCst), 7 * 8 + 6);

            // Every supported element type gets memory aligned for it
            let indices = SecureBuffer::<u32>::zeroed(&h, 3).unwrap();
            assert!(indices.iter().all(|&i| i == 0));
            assert_eq!(words.as_ptr() as usize % core::mem::align_of::<u64>(), 0);
            assert_eq!(indices.as_ptr() as usize % core::mem::align_of::<u32>(), 0);
            assert_eq!(bytes.as_ptr() as usize % core::mem::align_of::<u8>(), 0);
        }
        assert!(t.all_memory_returned());
        assert_eq!(t.allocs.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn allocation_failure_is_an_error_not_a_panic() {
        let mut t = TestCtx::default();
        t.fail_alloc_at = Some(1);
        let cb = callbacks_with(t.as_ptr());
        let h = provider(&cb);

        let first = SecureBuffer::<u8>::zeroed(&h, 16).unwrap();
        assert!(matches!(SecureBuffer::<u8>::zeroed(&h, 16), Err(crate::error::HqcError::Alloc)));
        drop(first);
        assert!(t.all_memory_returned());
    }

    #[test]
    fn secret_vec_and_zeroize_slice_clear_memory() {
        let mut arr = [0xAAu8; 40];
        zeroize_slice(&mut arr);
        assert!(arr.iter().all(|&b| b == 0));

        let mut v = SecretVec::<u16>::zeroed(5);
        v[2] = 7;
        assert_eq!(v[2], 7);
        let w = SecretVec::from_vec(vec![1u64, 2, 3]);
        assert_eq!(&*w, &[1, 2, 3]);
    }

    /// The inspection must see a secret that is released without erasure,
    /// otherwise its "nothing found" results would mean nothing.
    #[test]
    fn release_inspection_detects_unerased_blocks() {
        let needle = *b"release-inspection-needle-0123456789";
        const WATCHED: usize = 4096;

        let plain = {
            let mut v = vec![0u8; WATCHED];
            v[100..100 + needle.len()].copy_from_slice(&needle);
            v
        };
        let erased = {
            let mut v = SecretVec::<u8>::zeroed(WATCHED);
            v[100..100 + needle.len()].copy_from_slice(&needle);
            v
        };

        let inspection = ReleaseInspection::arm(&needle, &[WATCHED]);
        drop(erased);
        assert_eq!(inspection.needle_hits(), 0);
        assert_eq!(inspection.watched(0), WatchedSize { released: 1, dirty: 0 });

        // The marker is never read again, so an optimiser may drop the store
        // into memory that is about to be freed. `black_box` makes the
        // contents count as observed, so the block really holds the marker
        // when it is released.
        drop(std::hint::black_box(plain));
        assert_eq!(inspection.needle_hits(), 1);
        assert_eq!(inspection.watched(0), WatchedSize { released: 2, dirty: 1 });
    }
}
