//! Value barrier against optimizations that break constant-time code.
//!
//! A computation written without a secret-dependent branch is not necessarily
//! compiled without one. The optimizer may recognize that a mask is the result
//! of a comparison, i.e. that it is either zero or all ones, and replace the
//! masked operation by a conditional jump on that comparison.
//!
//! The functions of this module return their argument unchanged, but hide it
//! from the optimizer: what is computed from the returned value cannot be
//! simplified through knowledge of how the argument was computed or of the
//! values it may take. They correspond to `CT::value_barrier` of Botan
//! (`src/lib/utils/value_barrier.h`).
//!
//! On x86-64 and AArch64 the value is passed through an inline assembly
//! statement that contains no instruction. The value stays in a register, so
//! that the barrier costs nothing by itself. On the other architectures the
//! value is written to memory and read back with a volatile read.
//!
//! # Limitations
//!
//! * Neither the language nor the compiler guarantees the effect. That the
//!   compiler does not look into an assembly statement is a property of the
//!   current implementation. The compiled code therefore has to be checked,
//!   which Botan does by running its tests under Valgrind with the secrets
//!   marked as undefined.
//! * The barrier only hides a value. It does not make an instruction constant
//!   time whose execution time depends on its operands on a given processor.
//! * A loop that contains a barrier is not vectorized.

/// Returns `x`, hidden from the optimizer.
#[inline(always)]
pub fn value_barrier_u32(x: u32) -> u32 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut y = x;
        // SAFETY: the statement consists of an assembler comment only. It
        // executes no instruction and accesses neither memory nor the stack;
        // the register operand is named in the comment because every operand
        // has to be used in the template.
        unsafe {
            core::arch::asm!("/* {0:e} */", inout(reg) y, options(pure, nomem, nostack, preserves_flags));
        }
        y
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let y = x;
        // SAFETY: `&y` points to a live, initialized `u32`.
        unsafe { core::ptr::read_volatile(&y) }
    }
}

/// Returns `x`, hidden from the optimizer.
#[inline(always)]
pub fn value_barrier_u64(x: u64) -> u64 {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    {
        let mut y = x;
        // SAFETY: as in `value_barrier_u32`.
        unsafe {
            core::arch::asm!("/* {0} */", inout(reg) y, options(pure, nomem, nostack, preserves_flags));
        }
        y
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let y = x;
        // SAFETY: `&y` points to a live, initialized `u64`.
        unsafe { core::ptr::read_volatile(&y) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn value_barrier_returns_its_argument() {
        for x in [0u32, 1, 0x3f, 0x8000_0000, u32::MAX] {
            assert_eq!(value_barrier_u32(x), x);
        }
        for x in [0u64, 1, 0x3f, 1 << 32, 1 << 63, u64::MAX] {
            assert_eq!(value_barrier_u64(x), x);
        }
    }
}
