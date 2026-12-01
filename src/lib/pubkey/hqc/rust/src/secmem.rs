//! Secret memory: volatile zeroization and buffers served by the caller's
//! secure allocator.
//!
//! Two kinds of secret storage exist in this crate:
//!
//! * [`SecureBuffer`]: memory obtained from the caller through the
//!   `secure_alloc`/`secure_free` callbacks of `hqc_callbacks_t`. Botan serves
//!   these from its mlock'ed pool (for requests up to 256 bytes) or from
//!   `calloc`, and scrubs them on release. The crate does **not** zeroize such
//!   buffers itself; the provider is responsible. Used for key material and
//!   per-message secrets.
//! * [`SecretVec`]: a `Vec` on the Rust heap that is zeroized with volatile
//!   writes when dropped. Used for arithmetic and decoder temporaries.
//!
//! Functions that produce a secret heap value return it as a [`SecretVec`]
//! (or a [`SecureBuffer`]), so that erasure does not depend on the caller.
//!
//! # Unsafe assumptions
//!
//! [`SecureBuffer`] is a safe type built on raw provider memory. Its `unsafe`
//! blocks rely on exactly two contracts, both enforced by the compiler:
//!
//! * The element type implements [`SecretElement`], a sealed trait for types
//!   of which every bit pattern is a valid value. This is what makes it sound
//!   to zero-fill the memory bytewise and then view it as `[T]`.
//! * The memory comes from a [`SecureAllocator`], an `unsafe trait` whose
//!   implementations guarantee that a returned block is valid for the
//!   requested size, suitably aligned, exclusively the caller's and alive
//!   until it is freed. Only code that writes `unsafe impl` can provide one.
//!
//! On top of these, the type itself ensures the rest: the size in bytes is
//! computed with overflow checking and the same value is passed to
//! `secure_free`; the pointer is never exposed, and the type is neither
//! `Clone` nor `Copy`, so the block has one owner and is freed once; access
//! goes through `&self` / `&mut self`, so the usual borrow rules prevent
//! aliasing; and the borrow of the allocator keeps it alive for as long as
//! the buffer exists.
//!
//! [`SecretVec`] and [`zeroize_slice`] need neither contract. They initialise
//! and erase with `T::default()`, which is a valid value by definition, on
//! memory owned by a `Vec` or borrowed as a slice.
//!
//! The larger stack-resident secret arrays (the sampler's index tables, the
//! Reed-Muller decoder's work buffers, the XOF output buffer) are cleared
//! with [`zeroize_slice`] before they go out of scope.
//!
//! # Limits
//!
//! Erasure covers the buffers this crate allocates or declares. It does not
//! cover, and the language gives no means to cover:
//!
//! * values in registers and in stack slots the compiler spills them to;
//! * copies the compiler makes on its own, such as a moved array or a
//!   temporary of an inlined call;
//! * secret scalars passed and returned by value, for example single field
//!   elements in the Reed-Solomon and FFT arithmetic (`gf_mul` and its
//!   callers) or the words assembled while packing bytes;
//! * the four-entry lookup table and the two-byte result inside
//!   `gf_carryless_mul`, which hold multiples of one secret field element
//!   and are overwritten by the next multiplication. Clearing them would put
//!   volatile writes on the hottest path of the decoder.
//!
//! These hold at most a few words at a time and are overwritten by later
//! stack use, but nothing guarantees when.
//!
//! Erasure on a panic relies on unwinding: the C API catches panics, and the
//! destructors run on the way. A build with `panic = "abort"` terminates the
//! process instead, without erasing.
//!
//! The ciphertext recomputed during decapsulation is not treated as secret
//! and stays in ordinary memory, like the received one.
//!
//! The release-time behaviour of the heap buffers is tested in
//! `kem/tests_release.rs` for every parameter set, including failure paths.
//! Those tests look for the message as a contiguous byte string in every
//! released block, and check the two working buffers of the polynomial
//! multiplication for being zero. They do not recognise the message in an
//! encoded form, and they cannot see the stack, so the erasure of the
//! Reed-Muller decoder's buffers is established by inspection of the code
//! only.

use crate::error::{HqcError, Result};
use core::ops::{Deref, DerefMut};
use core::ptr::NonNull;
use core::sync::atomic::{compiler_fence, Ordering};

/// Overwrites `s` with zeros using volatile writes, so the optimizer cannot
/// elide the stores even if the memory is never read again.
pub fn zeroize_slice<T: Copy + Default>(s: &mut [T]) {
    for x in s.iter_mut() {
        // SAFETY: `x` is a valid, aligned, exclusively borrowed element.
        unsafe { core::ptr::write_volatile(x, T::default()) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// A heap vector of secret values, zeroized with volatile writes on drop.
pub struct SecretVec<T: Copy + Default>(Vec<T>);

impl<T: Copy + Default> SecretVec<T> {
    /// A zero-filled vector of `len` elements.
    pub fn zeroed(len: usize) -> Self {
        Self(vec![T::default(); len])
    }

    /// Takes ownership of `v`; it will be zeroized on drop.
    pub fn from_vec(v: Vec<T>) -> Self {
        Self(v)
    }
}

impl<T: Copy + Default> Deref for SecretVec<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Copy + Default> DerefMut for SecretVec<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: Copy + Default> Drop for SecretVec<T> {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

mod sealed {
    /// Prevents implementations of [`super::SecretElement`] outside this module.
    pub trait Sealed {}
}

/// Element types a [`SecureBuffer`] can hold.
///
/// The trait stands for a property the compiler cannot check: **every bit
/// pattern of the type's size is a valid value**, in particular the all-zero
/// one, the type has no padding, and its alignment is at most 8.
/// [`SecureBuffer`] relies on it when it zero-fills provider memory bytewise
/// and hands it out as a slice. `Copy + Default` alone would not do: an enum
/// with the discriminants 1 and 2 can be both, and has no valid zero value.
///
/// The trait is sealed. It is implemented here for the unsigned integers the
/// crate keeps in provider memory, and cannot be implemented elsewhere, so a
/// buffer of any other type does not compile:
///
/// ```compile_fail
/// use rust_hqc::secmem::SecureBuffer;
/// // `bool` is `Copy + Default`, but only 0 and 1 are valid values.
/// fn takes(_: &SecureBuffer<'_, bool>) {}
/// ```
///
/// whereas a supported element type does:
///
/// ```
/// use rust_hqc::secmem::SecureBuffer;
/// fn takes(_: &SecureBuffer<'_, u8>) {}
/// ```
pub trait SecretElement: Copy + Default + sealed::Sealed {}

macro_rules! secret_element {
    ($($t:ty),*) => {$(
        impl sealed::Sealed for $t {}
        impl SecretElement for $t {}
    )*};
}

// Unsigned integers: no padding, no invalid bit patterns, alignment <= 8.
secret_element!(u8, u32, u64);

/// Memory for secrets, provided by the caller.
///
/// # Safety
///
/// [`SecureBuffer`] writes to and reads from the memory an implementation
/// returns without being able to check it. An implementation must therefore
/// guarantee, for every pointer `p` that `secure_alloc(bytes)` returns in
/// `Ok`:
///
/// * **Validity:** `p` is valid for reads and writes of `bytes` bytes.
/// * **Alignment:** `p` is aligned to at least 8 bytes.
/// * **Exclusivity:** until `p` is passed to `secure_free`, the block is
///   accessed by nobody but the caller of `secure_alloc`; it does not overlap
///   any other block handed out and not yet freed.
/// * **Lifetime:** the block stays allocated until it is passed to
///   `secure_free`, and at least that long the implementation itself stays
///   usable.
/// * **Release:** `secure_free(p, bytes)` with the same `bytes` is a valid
///   way to release the block, exactly once.
///
/// `secure_alloc` is only called with `bytes > 0`. The contents of a returned
/// block need not be initialised.
pub unsafe trait SecureAllocator {
    /// Returns `bytes` bytes of memory satisfying the guarantees listed on
    /// the trait. The contents are unspecified; [`SecureBuffer`] zero-fills.
    ///
    /// # Errors
    /// [`HqcError::Alloc`] if the provider cannot satisfy the request.
    fn secure_alloc(&self, bytes: usize) -> Result<NonNull<u8>>;

    /// Scrubs and releases memory obtained from [`Self::secure_alloc`].
    ///
    /// # Safety
    /// `ptr` must come from `secure_alloc` of the same provider with the same
    /// `bytes`, must not have been freed before, and must not be used
    /// afterwards.
    unsafe fn secure_free(&self, ptr: NonNull<u8>, bytes: usize);
}

/// A fixed-size buffer of secret values living in provider memory.
///
/// Released, and thereby scrubbed by the provider, on drop; on every path,
/// including a caught panic. Not `Clone`, not `Send`: a buffer never outlives
/// the operation that created it.
///
/// The element type is restricted to [`SecretElement`] and the memory comes
/// from a [`SecureAllocator`]; see "Unsafe assumptions" in the module
/// documentation for what the implementation relies on.
pub struct SecureBuffer<'a, T: SecretElement> {
    alloc: &'a dyn SecureAllocator,
    ptr: NonNull<T>,
    len: usize,
}

impl<'a, T: SecretElement> SecureBuffer<'a, T> {
    /// A zero-filled buffer of `len` elements.
    pub fn zeroed(alloc: &'a dyn SecureAllocator, len: usize) -> Result<Self> {
        const { assert!(core::mem::align_of::<T>() <= 8, "element type too strictly aligned") };

        let bytes = len.checked_mul(core::mem::size_of::<T>()).ok_or(HqcError::Internal)?;
        if bytes == 0 {
            return Ok(Self {
                alloc,
                ptr: NonNull::dangling(),
                len,
            });
        }

        let raw = alloc.secure_alloc(bytes)?;
        // The allocator contract promises 8-byte alignment. The memory
        // ultimately comes from a C callback, so this is checked all the same.
        if (raw.as_ptr() as usize) % core::mem::align_of::<T>() != 0 {
            // SAFETY: `raw` was just obtained from `alloc` with `bytes` and
            // has not been freed or used.
            unsafe { alloc.secure_free(raw, bytes) };
            return Err(HqcError::Internal);
        }
        let ptr = raw.cast::<T>();
        // SAFETY: by the `SecureAllocator` contract `ptr` is valid for writes
        // of `bytes` = `len * size_of::<T>()` bytes and exclusively ours; it
        // is aligned for `T` as just checked. All-zero bytes are a valid `T`
        // by the `SecretElement` contract, so the block is initialised as
        // `len` elements afterwards.
        unsafe { core::ptr::write_bytes(ptr.as_ptr(), 0, len) };
        Ok(Self { alloc, ptr, len })
    }

    /// A buffer holding a copy of `src`.
    pub fn from_slice(alloc: &'a dyn SecureAllocator, src: &[T]) -> Result<Self> {
        let mut b = Self::zeroed(alloc, src.len())?;
        b.copy_from_slice(src);
        Ok(b)
    }

    fn bytes(&self) -> usize {
        self.len * core::mem::size_of::<T>()
    }
}

impl<T: SecretElement> Deref for SecureBuffer<'_, T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        // SAFETY: `ptr` is aligned and valid for `len` elements, initialised
        // in `zeroed`, and stays allocated until `drop` (allocator contract);
        // or it is dangling with `len == 0`. Nobody else has the pointer, so
        // the only other access is through `self`, which is borrowed shared.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl<T: SecretElement> DerefMut for SecureBuffer<'_, T> {
    fn deref_mut(&mut self) -> &mut [T] {
        // SAFETY: as in `deref`, with exclusive access through `&mut self`.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl<T: SecretElement> Drop for SecureBuffer<'_, T> {
    fn drop(&mut self) {
        let bytes = self.bytes();
        if bytes > 0 {
            // SAFETY: `ptr` came from `alloc.secure_alloc(bytes)` with this
            // same `bytes` (`len` never changes), and is released exactly
            // once, here: the type is not `Clone` and never frees elsewhere.
            unsafe { self.alloc.secure_free(self.ptr.cast::<u8>(), bytes) };
        }
    }
}
