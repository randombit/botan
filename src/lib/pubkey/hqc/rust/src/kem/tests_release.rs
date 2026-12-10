//! Release-time inspection of secret working memory.
//!
//! The test binary's allocator (`test_support::InspectingAllocator`) looks at
//! every heap block at the moment it is released. These tests run the three
//! KEM operations for every parameter set, on the success path and with an
//! allocation or hash callback failing at every possible position, and check
//! two things:
//!
//! * no released block contains the encapsulated message `m`, from which the
//!   shared secret follows together with public values;
//! * the unreduced product and the Karatsuba scratch buffer of the polynomial
//!   multiplication, which process the secret vectors, are zero when released.
//!
//! Provider memory is in the picture as well: the test callbacks scrub it
//! before handing it back to the same allocator, as Botan does.
//!
//! What this cannot show is listed under "Limits" in `secmem.rs`: stack
//! slots, registers and compiler-generated temporaries are out of reach.

use crate::error::Result;
use crate::gf2x::tmp_buffer_words;
use crate::kem::*;
use crate::parameters::*;
use crate::test_support::{callbacks_with, provider, ReleaseInspection, TestCtx, WatchedSize};

/// Upper bound for the failure positions tried per operation; far above the
/// number of callbacks any operation makes.
const MAX_FAILURE_POSITIONS: usize = 10_000;

/// Sizes in bytes of the two working buffers of `vect_mul`.
fn arithmetic_buffer_bytes(p: &HqcParameters) -> [usize; 2] {
    [2 * p.vec_n_size_64 * 8, tmp_buffer_words(p) * 8]
}

/// A message that cannot plausibly appear in memory by chance.
fn test_message(p: &HqcParameters) -> Vec<u8> {
    (0..p.security_bytes).map(|i| 0xA5 ^ (i as u8).wrapping_mul(29)).collect()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Operation {
    KeyGen,
    Encaps,
    Decaps,
}

const OPERATIONS: [Operation; 3] = [Operation::KeyGen, Operation::Encaps, Operation::Decaps];

/// A key pair, a message and its encapsulation, prepared without inspection.
struct Fixture {
    p: &'static HqcParameters,
    ek: Vec<u8>,
    dk: Vec<u8>,
    m: Vec<u8>,
    salt: [u8; SALT_BYTES],
    ct: Vec<u8>,
    ss: Vec<u8>,
}

impl Fixture {
    const SEED: [u8; SEED_BYTES] = [0x3C; SEED_BYTES];

    fn new(set: HqcParameterSet) -> Self {
        let p = set.params();
        let cb = callbacks_with(core::ptr::null_mut());
        let h = provider(&cb);

        let mut ek = vec![0u8; p.ek_bytes];
        let mut dk = vec![0u8; p.dk_bytes];
        crypto_kem_keypair_derand(p, &h, &Self::SEED, &mut ek, &mut dk).unwrap();

        let m = test_message(p);
        let salt = [0x5A; SALT_BYTES];
        let (ct, ss) = crypto_kem_enc_derand(p, &h, &ek, &m, &salt).unwrap();
        let ss = ss.to_vec();

        Self { p, ek, dk, m, salt, ct, ss }
    }

    /// Runs `op` with the callbacks of `t` while the inspection is armed, and
    /// returns whether it succeeded together with what was observed.
    fn run_inspected(&self, op: Operation, t: &TestCtx) -> (Result<()>, Observed) {
        let p = self.p;
        let cb = callbacks_with(t.as_ptr());
        let h = provider(&cb);

        // Outputs of key generation; allocated before arming so that they
        // are not part of the observation.
        let mut ek = vec![0u8; p.ek_bytes];
        let mut dk = vec![0u8; p.dk_bytes];

        let inspection = ReleaseInspection::arm(&self.m, &arithmetic_buffer_bytes(p));
        let result = match op {
            Operation::KeyGen => crypto_kem_keypair_derand(p, &h, &Self::SEED, &mut ek, &mut dk),
            Operation::Encaps => crypto_kem_enc_derand(p, &h, &self.ek, &self.m, &self.salt).map(|(ct, ss)| {
                assert_eq!(ct, self.ct);
                assert_eq!(&ss[..], &self.ss[..]);
            }),
            Operation::Decaps => crypto_kem_dec(p, &h, &self.ct, &self.dk).map(|ss| {
                assert_eq!(&ss[..], &self.ss[..]);
            }),
        };
        let observed = Observed {
            message_copies: inspection.needle_hits(),
            product: inspection.watched(0),
            scratch: inspection.watched(1),
        };
        drop(inspection);

        if op == Operation::KeyGen && result.is_ok() {
            assert_eq!(ek, self.ek);
            assert_eq!(dk, self.dk);
        }
        (result, observed)
    }
}

/// What the allocator saw during one operation.
#[derive(Debug)]
struct Observed {
    /// Released blocks that contained the message.
    message_copies: usize,
    /// The unreduced product buffer of `vect_mul`.
    product: WatchedSize,
    /// The Karatsuba scratch buffer of `vect_mul`.
    scratch: WatchedSize,
}

impl Observed {
    fn assert_nothing_left_behind(&self, context: &str) {
        assert_eq!(self.message_copies, 0, "{context}: released block contains the message");
        assert_eq!(self.product.dirty, 0, "{context}: product buffer released unerased");
        assert_eq!(self.scratch.dirty, 0, "{context}: scratch buffer released unerased");
    }
}

#[test]
fn successful_operations_release_only_erased_memory() {
    for set in HqcParameterSet::ALL {
        let fixture = Fixture::new(set);
        for op in OPERATIONS {
            let context = format!("{set:?} {op:?}");
            let t = TestCtx::default();
            let (result, observed) = fixture.run_inspected(op, &t);
            result.unwrap_or_else(|e| panic!("{context}: {e:?}"));

            observed.assert_nothing_left_behind(&context);
            // The buffers were actually seen: one multiplication in key
            // generation, two in encryption, and decapsulation does key
            // expansion, decryption and re-encryption.
            let multiplications = match op {
                Operation::KeyGen => 1,
                Operation::Encaps => 2,
                Operation::Decaps => 4,
            };
            assert_eq!(observed.product.released, multiplications, "{context}");
            assert_eq!(observed.scratch.released, multiplications, "{context}");
            assert!(t.all_memory_returned(), "{context}");
        }
    }
}

/// Fails the callback selected by `inject` at position 0, 1, 2, ... until the
/// operation gets through, and inspects every one of the failing runs.
fn sweep_failures(set: HqcParameterSet, inject: fn(&mut TestCtx, usize), kind: &str) {
    let fixture = Fixture::new(set);
    for op in OPERATIONS {
        let mut failures = 0;
        for position in 0..MAX_FAILURE_POSITIONS {
            let context = format!("{set:?} {op:?}, {kind} {position} failing");
            let mut t = TestCtx::default();
            inject(&mut t, position);
            let (result, observed) = fixture.run_inspected(op, &t);

            observed.assert_nothing_left_behind(&context);
            assert!(t.all_memory_returned(), "{context}");
            if result.is_ok() {
                break;
            }
            failures += 1;
        }
        assert!(failures > 0, "{set:?} {op:?}: no {kind} failure was exercised");
        assert!(failures < MAX_FAILURE_POSITIONS, "{set:?} {op:?}: never succeeded");
    }
}

#[test]
fn failed_allocations_release_only_erased_memory() {
    for set in HqcParameterSet::ALL {
        sweep_failures(set, |t, position| t.fail_alloc_at = Some(position), "allocation");
    }
}

#[test]
fn failed_hash_callbacks_release_only_erased_memory() {
    for set in HqcParameterSet::ALL {
        sweep_failures(set, |t, position| t.fail_squeeze_at = Some(position), "squeeze");
    }
}
