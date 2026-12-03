pub mod api;
pub mod callbacks;
pub mod capi;
pub mod error;
pub mod code;
pub mod ct;
pub mod fft;
#[cfg(all(test, feature = "ref-ffi"))]
mod ffi;
pub mod gf;
pub mod gf2x;
pub mod hash;
pub mod kem;
pub mod nist;
pub mod parameters;
pub mod parsing;
pub mod pke;
pub mod secmem;
pub mod symmetric;
#[cfg(test)]
mod test_support;

// Lets the tests look at heap blocks at the moment they are released.
#[cfg(test)]
#[global_allocator]
static TEST_ALLOCATOR: test_support::InspectingAllocator = test_support::InspectingAllocator;

#[cfg(test)]
mod testvectors;
pub mod vector;
