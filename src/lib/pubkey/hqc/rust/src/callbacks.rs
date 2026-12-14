//! Hash, secure-memory and constant-time-checker callbacks supplied by the
//! caller.
//!
//! [`Callbacks`] combines [`HashProvider`], [`SecureAllocator`] and
//! [`Declassifier`]. The
//! [`CallbackProvider`] implementation forwards these traits to the C function
//! pointers of `hqc_callbacks_t`, declared in `include/hqc_c_api.h`.
//! Botan supplies its hash objects, its secure allocator and, in builds with
//! Valgrind support, `CT::unpoison` through this interface;
//! the crate's tests supply their own C-signature callbacks through the same path.

use crate::error::{HqcError, Result};
use crate::hash::{HashProvider, Xof};
use crate::secmem::{zeroize_slice, SecureAllocator};
use core::ffi::c_void;
use core::ptr::NonNull;

/// The version of `hqc_callbacks_t` this crate understands.
pub const HQC_CALLBACKS_VERSION: u32 = 3;

/// `hqc_buffer_t`: one input part of a hash computation.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct HqcBuffer {
    pub data: *const u8,
    pub len: usize,
}

/// `hqc_xof_t`: an opaque SHAKE256 state owned by the callback provider.
#[repr(C)]
pub struct HqcXof {
    _private: [u8; 0],
}

pub type Sha3Fn =
    Option<unsafe extern "C" fn(ctx: *mut c_void, parts: *const HqcBuffer, n_parts: usize, out: *mut u8) -> i32>;

pub type XofInitFn = Option<
    unsafe extern "C" fn(ctx: *mut c_void, parts: *const HqcBuffer, n_parts: usize, out_xof: *mut *mut HqcXof) -> i32,
>;

pub type XofSqueezeFn =
    Option<unsafe extern "C" fn(ctx: *mut c_void, xof: *mut HqcXof, out: *mut u8, out_len: usize) -> i32>;

pub type XofFreeFn = Option<unsafe extern "C" fn(ctx: *mut c_void, xof: *mut HqcXof)>;

pub type SecureAllocFn = Option<unsafe extern "C" fn(ctx: *mut c_void, len: usize) -> *mut c_void>;

pub type SecureFreeFn = Option<unsafe extern "C" fn(ctx: *mut c_void, ptr: *mut c_void, len: usize)>;

pub type DeclassifyFn = Option<unsafe extern "C" fn(ctx: *mut c_void, ptr: *mut c_void, len: usize)>;

/// `hqc_hash_callbacks_t`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HqcHashCallbacks {
    pub ctx: *mut c_void,
    pub sha3_256: Sha3Fn,
    pub sha3_512: Sha3Fn,
    pub shake256_init: XofInitFn,
    pub shake256_squeeze: XofSqueezeFn,
    pub shake256_free: XofFreeFn,
}

/// `hqc_alloc_callbacks_t`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HqcAllocCallbacks {
    pub ctx: *mut c_void,
    pub secure_alloc: SecureAllocFn,
    pub secure_free: SecureFreeFn,
}

/// `hqc_ct_callbacks_t`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HqcCtCallbacks {
    pub ctx: *mut c_void,
    /// The only optional callback: null means that no constant-time checker
    /// is present.
    pub declassify: DeclassifyFn,
}

/// `hqc_callbacks_t`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct HqcCallbacks {
    pub version: u32,
    pub hash: HqcHashCallbacks,
    pub alloc: HqcAllocCallbacks,
    pub ct: HqcCtCallbacks,
}

/// Tells a constant-time checker that a value is public.
///
/// Botan's tests run under Valgrind with the secret inputs marked as
/// undefined, so that every branch and every memory address depending on
/// them is reported. A value derived from secrets that is nevertheless safe
/// to reveal has to be marked as public explicitly, or the checker reports
/// its use. Declassifying changes no result and is a no-op without a checker.
///
/// Each call is a claim that needs a justification at the call site: it
/// removes that value, and everything computed from it, from the checker's
/// view.
pub trait Declassifier {
    /// Returns `value`, marked as public for the checker.
    fn declassify_u32(&self, value: u32) -> u32;
}

/// Everything the caller supplies: hashing, secret memory and the hook for
/// a constant-time checker.
pub trait Callbacks: HashProvider + SecureAllocator + Declassifier {}

impl<T: HashProvider + SecureAllocator + Declassifier> Callbacks for T {}

/// Number of bytes squeezed from the provider at once.
///
/// The fixed-weight sampler asks for three bytes per rejection-sampling step;
/// buffering one SHAKE256 block avoids a callback invocation for each of them.
/// The output stream is unchanged by the buffering.
const XOF_BUFFER_BYTES: usize = 136;

/// A [`Callbacks`] implementation forwarding to C callbacks.
pub struct CallbackProvider<'a> {
    hash: &'a HqcHashCallbacks,
    alloc: &'a HqcAllocCallbacks,
    ct: &'a HqcCtCallbacks,
}

impl<'a> CallbackProvider<'a> {
    /// Validates `callbacks` and wraps it.
    ///
    /// # Errors
    /// [`HqcError::BadCallbacks`] if `callbacks` is null, its version is not
    /// [`HQC_CALLBACKS_VERSION`], or any function pointer other than
    /// `ct.declassify` is null.
    ///
    /// # Safety
    /// If non-null, `callbacks` must point to a valid `hqc_callbacks_t` whose
    /// function pointers stay valid for the lifetime `'a`, and the callbacks
    /// must behave as documented in `hqc_c_api.h`.
    pub unsafe fn new(callbacks: *const HqcCallbacks) -> Result<Self> {
        if callbacks.is_null() {
            return Err(HqcError::BadCallbacks);
        }
        let cb: &'a HqcCallbacks = unsafe { &*callbacks };
        if cb.version != HQC_CALLBACKS_VERSION {
            return Err(HqcError::BadCallbacks);
        }
        let h = &cb.hash;
        let a = &cb.alloc;
        if h.sha3_256.is_none()
            || h.sha3_512.is_none()
            || h.shake256_init.is_none()
            || h.shake256_squeeze.is_none()
            || h.shake256_free.is_none()
            || a.secure_alloc.is_none()
            || a.secure_free.is_none()
        {
            return Err(HqcError::BadCallbacks);
        }
        // `ct.declassify` is optional: null means there is no checker.
        Ok(Self { hash: h, alloc: a, ct: &cb.ct })
    }

    fn fixed_output(&self, f: Sha3Fn, parts: &[&[u8]], out: &mut [u8]) -> Result<()> {
        let bufs = to_buffers(parts);
        // SAFETY: `f` was checked to be non-null in `new`; the buffers point
        // into `parts`, which outlive the call.
        let rc = unsafe { f.unwrap()(self.hash.ctx, bufs.as_ptr(), bufs.len(), out.as_mut_ptr()) };
        if rc == 0 { Ok(()) } else { Err(HqcError::HashCallback) }
    }
}

fn to_buffers(parts: &[&[u8]]) -> Vec<HqcBuffer> {
    parts
        .iter()
        .map(|p| HqcBuffer {
            data: p.as_ptr(),
            len: p.len(),
        })
        .collect()
}

impl HashProvider for CallbackProvider<'_> {
    fn sha3_256(&self, parts: &[&[u8]], out: &mut [u8; 32]) -> Result<()> {
        self.fixed_output(self.hash.sha3_256, parts, out)
    }

    fn sha3_512(&self, parts: &[&[u8]], out: &mut [u8; 64]) -> Result<()> {
        self.fixed_output(self.hash.sha3_512, parts, out)
    }

    fn shake256<'s>(&'s self, parts: &[&[u8]]) -> Result<Box<dyn Xof + 's>> {
        let bufs = to_buffers(parts);
        let mut handle: *mut HqcXof = core::ptr::null_mut();
        // SAFETY: checked non-null in `new`; buffers outlive the call.
        let rc = unsafe { self.hash.shake256_init.unwrap()(self.hash.ctx, bufs.as_ptr(), bufs.len(), &mut handle) };
        if rc != 0 || handle.is_null() {
            return Err(HqcError::HashCallback);
        }
        Ok(Box::new(CallbackXof {
            cb: self.hash,
            handle,
            buf: [0u8; XOF_BUFFER_BYTES],
            pos: XOF_BUFFER_BYTES,
        }))
    }
}

impl Declassifier for CallbackProvider<'_> {
    fn declassify_u32(&self, value: u32) -> u32 {
        let Some(declassify) = self.ct.declassify else {
            return value;
        };
        let mut slot = value;
        let ptr: *mut u32 = &mut slot;
        // SAFETY: `ptr` points to a live `u32` for the duration of the call,
        // and the callback neither reads nor modifies it (`hqc_c_api.h`).
        // The checker tracks the status of the memory, so the value is read
        // back from there: the pointer is mutable and the read volatile, so
        // that the compiler cannot go on using the unmarked `value`.
        unsafe {
            declassify(self.ct.ctx, ptr.cast::<c_void>(), core::mem::size_of::<u32>());
            core::ptr::read_volatile(ptr)
        }
    }
}

// SAFETY: the memory comes from the C callbacks, whose contract in
// `hqc_c_api.h` is the one `SecureAllocator` requires: `secure_alloc` returns
// `len` bytes aligned for any integer type up to 8 bytes, which belong to the
// crate alone and stay allocated until the crate passes them to
// `secure_free` with the same `len`. That the callbacks keep this contract is
// what the caller of the unsafe `CallbackProvider::new` has promised; a null
// return is turned into an error here.
unsafe impl SecureAllocator for CallbackProvider<'_> {
    fn secure_alloc(&self, bytes: usize) -> Result<NonNull<u8>> {
        // SAFETY: checked non-null in `new`.
        let p = unsafe { self.alloc.secure_alloc.unwrap()(self.alloc.ctx, bytes) };
        NonNull::new(p.cast::<u8>()).ok_or(HqcError::Alloc)
    }

    unsafe fn secure_free(&self, ptr: NonNull<u8>, bytes: usize) {
        // SAFETY: checked non-null in `new`; the caller guarantees `ptr`.
        unsafe { self.alloc.secure_free.unwrap()(self.alloc.ctx, ptr.as_ptr().cast::<c_void>(), bytes) };
    }
}

/// A SHAKE256 state held by the callback provider, released on drop.
struct CallbackXof<'a> {
    cb: &'a HqcHashCallbacks,
    handle: *mut HqcXof,
    buf: [u8; XOF_BUFFER_BYTES],
    /// Index of the first unconsumed byte in `buf`; `buf.len()` when empty.
    pos: usize,
}

impl CallbackXof<'_> {
    fn squeeze_raw(&mut self, out: &mut [u8]) -> Result<()> {
        // SAFETY: checked non-null in `CallbackProvider::new`; `handle` is a
        // live state created by the same provider.
        let rc = unsafe { self.cb.shake256_squeeze.unwrap()(self.cb.ctx, self.handle, out.as_mut_ptr(), out.len()) };
        if rc == 0 { Ok(()) } else { Err(HqcError::HashCallback) }
    }
}

impl Xof for CallbackXof<'_> {
    fn squeeze(&mut self, out: &mut [u8]) -> Result<()> {
        // First hand out what is left in the buffer, then squeeze the rest:
        // either directly into `out` if it is at least a buffer's worth, or
        // by refilling the buffer. The byte stream is the same as squeezing
        // `out.len()` bytes directly.
        let buffered = XOF_BUFFER_BYTES - self.pos;
        let from_buf = buffered.min(out.len());
        out[..from_buf].copy_from_slice(&self.buf[self.pos..self.pos + from_buf]);
        self.pos += from_buf;

        let rest = &mut out[from_buf..];
        if rest.is_empty() {
            return Ok(());
        }
        if rest.len() >= XOF_BUFFER_BYTES {
            return self.squeeze_raw(rest);
        }
        let mut fresh = [0u8; XOF_BUFFER_BYTES];
        self.squeeze_raw(&mut fresh)?;
        self.buf = fresh;
        zeroize_slice(&mut fresh);
        rest.copy_from_slice(&self.buf[..rest.len()]);
        self.pos = rest.len();
        Ok(())
    }
}

impl Drop for CallbackXof<'_> {
    fn drop(&mut self) {
        // The buffer holds not yet consumed XOF output (secret seed expansion).
        zeroize_slice(&mut self.buf);
        // SAFETY: as in `squeeze_raw`; the handle is released exactly once.
        unsafe { self.cb.shake256_free.unwrap()(self.cb.ctx, self.handle) };
    }
}
