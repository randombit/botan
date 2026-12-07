use crate::ct::value_barrier_u32;
use crate::gf::{gf_inverse, gf_mul, GF_EXP, GF_LOG};
use crate::secmem::SecretVec;
use crate::parameters::{HqcParameters, PARAM_GF_MUL_ORDER};




/// TODO move to gf module?
/// Returns `i` modulo the given modulus.
///
/// `i` must be less than `2 * modulus`. The return value is either
/// `i` or `i - modulus`.
///
/// # Arguments
/// * `i`       - The integer whose modulo is taken.
/// * `modulus` - The modulus.
///
/// # Returns
/// `i mod modulus`.
#[inline]
pub fn gf_mod(i: u16, modulus: u16) -> u16 {
    let tmp: u16 = i.wrapping_sub(modulus);
    // mask = 0xFFFF if tmp's sign bit is set (i.e. i < modulus), else 0x0000
    let mask: i16 = -((tmp >> 15) as i16);
    tmp.wrapping_add((mask as u16) & modulus)
}

/// Computes and prints the generator polynomial of the primitive Reed-Solomon code
/// with given parameters.
///
/// Code length is `2^m - 1`. `p.delta` is the targeted correction
/// capacity of the code.
pub fn print_generator_poly(p: &HqcParameters) {
    let mut poly = vec![0u16; 2 * p.delta + 1];
    poly[0] = 1;
    let mut tmp_degree: usize = 0;

    for i in 1..(2 * p.delta + 1) as u16 {
        for j in (1..=tmp_degree).rev() {
            poly[j] = GF_EXP
                [gf_mod(GF_LOG[poly[j] as usize] + i, PARAM_GF_MUL_ORDER as u16) as usize]
                ^ poly[j - 1];
        }
        poly[0] = GF_EXP[gf_mod(GF_LOG[poly[0] as usize] + i, PARAM_GF_MUL_ORDER as u16) as usize];
        tmp_degree += 1;
        poly[tmp_degree] = 1;
    }

    println!("{:?}", poly);
}

pub(super) fn unpack_words(words: &[u64], bytes: &mut [u8]) {
    for (i, chunk) in bytes.chunks_mut(8).enumerate() {
        chunk.copy_from_slice(&words[i].to_le_bytes()[..chunk.len()]);
    }
}

pub(super) fn pack_words(bytes: &[u8]) -> SecretVec<u64> {
    let mut words = SecretVec::zeroed(bytes.len().div_ceil(8));
    for (word, chunk) in words.iter_mut().zip(bytes.chunks(8)) {
        for (i, &byte) in chunk.iter().enumerate() {
            *word |= u64::from(byte) << (8 * i);
        }
    }
    words
}

/// Encodes a message of `p.k` bytes to a Reed-Solomon codeword of
/// `p.n1` bytes.
///
/// Following Lin & Costello, "Error Control Coding" (Chapter 4 - Cyclic
/// Codes), performs systematic encoding using a linear
/// `(p.n1 - p.k)`-stage shift register with feedback connections
/// based on the generator polynomial `p.rs_poly`.
///
/// # Arguments
/// * `msg` - Input message of `p.vec_k_size_64` 64-bit words.
///
/// # Returns
/// Encoded codeword of `p.vec_n1_size_64` 64-bit words.
pub fn reed_solomon_encode(p: &HqcParameters, msg: &[u64]) -> SecretVec<u64> {
    let mut cdw_bytes = SecretVec::zeroed(p.n1);
    let shift_len = p.n1 - p.k;
    let (parity, msg_bytes) = cdw_bytes.split_at_mut(shift_len);
    unpack_words(msg, msg_bytes);
    let mut tmp = SecretVec::zeroed(p.g);

    for i in 0..p.k {
        let gate_value: u8 = msg_bytes[p.k - 1 - i] ^ parity[shift_len - 1];

        for j in 0..p.g {
            tmp[j] = gf_mul(gate_value as u16, p.rs_poly[j]);
        }

        for k in (1..shift_len).rev() {
            parity[k] = parity[k - 1] ^ (tmp[k] as u8);
        }
        parity[0] = tmp[0] as u8;
    }

    pack_words(&cdw_bytes)
}

/// Computes `2 * p.delta` syndromes.
///
/// # Arguments
/// * `cdw` - Received vector of `p.n1` bytes.
///
/// # Returns
/// Array of `2 * p.delta` computed syndromes.
pub fn compute_syndromes(p: &HqcParameters, cdw: &[u8]) -> SecretVec<u16> {
    let mut syndromes = SecretVec::<u16>::zeroed(2 * p.delta);

    for i in 0..2 * p.delta {
        for j in 1..p.n1 {
            syndromes[i] ^= gf_mul(cdw[j] as u16, p.alpha_ij_pow(i)[j - 1]);
        }
        syndromes[i] ^= cdw[0] as u16;
    }

    syndromes
}

/// Constant-time nonzero mask.
///
/// # Returns
/// `0xFFFF` if `x != 0`, `0x0000` if `x == 0`.
///
/// The mask passes a value barrier (`crate::ct`), as it passes `CT_OPAQUE`
/// in the C reference. Without it the compiler may recognize the mask as the
/// result of the comparison `x != 0` and replace the masked operation by a
/// conditional jump, which in `correct_errors` would reveal the secret error
/// positions.
#[inline]
fn make_nonzero_mask(x: u16) -> u16 {
    let mask: u16 = ((x ^ x.wrapping_neg()) >> 15).wrapping_neg();
    value_barrier_u32(u32::from(mask)) as u16
}

/// Constant-time zero test for an element of GF(2^8).
///
/// # Arguments
/// * `x` - Value below 256.
///
/// # Returns
/// `1` if `x == 0`, otherwise `0`. The result passes a value barrier, see
/// `make_nonzero_mask`.
#[inline]
fn is_zero(x: u16) -> u16 {
    let t: u16 = x | x.wrapping_neg();
    value_barrier_u32(u32::from(((t >> 8) ^ 1) & 1)) as u16
}

/// Computes the error locator polynomial sigma
/// (spec section 3.5.2, `RS.Decode.ComputeErrorLocatorPolynomial`).
///
/// Constant-time implementation of Berlekamp's algorithm (see Lin &
/// Costello, "Error Control Coding", Chapter 6 - BCH Codes), ported from
/// `compute_error_locator_polynomial` of the C reference v5.1.0.
/// `x_sigma_rho` represents the polynomial `X^(mu-rho) * sigma_rho(X)`.
/// Instead of maintaining a list of sigmas, both `sigma` and `x_sigma_rho`
/// are updated in place. `sigma_mu` is a temporary save of `sigma` in case
/// `x_sigma_rho` needs updating.
///
/// In contrast to the C reference, the tracked degree of sigma is bounded by
/// the correction capacity `p.delta`, as line 13 of the pseudocode specifies.
/// The bound takes effect only if more than `p.delta` symbols are erroneous,
/// and it does not change the returned polynomial: once the degree has
/// exceeded `p.delta`, no later iteration replaces `x_sigma_rho`, with or
/// without the bound (see `rs_decode_degree_bound_does_not_change_the_result`
/// in `tests.rs`).
///
/// # Arguments
/// * `syndromes` - Array of `2*p.delta` syndromes.
///
/// # Returns
/// The `p.delta + 1` coefficients of sigma.
pub(super) fn compute_error_locator_polynomial(
    p: &HqcParameters,
    syndromes: &[u16],
) -> SecretVec<u16> {
    let t = p.delta;
    let mut sigma = SecretVec::<u16>::zeroed(t + 1);
    let mut sigma_mu = SecretVec::<u16>::zeroed(t + 1);
    let mut x_sigma_rho = SecretVec::<u16>::zeroed(t + 1);
    x_sigma_rho[1] = 1;

    let mut deg_sigma: u16 = 0;
    let mut deg_sigma_rho: u16 = 0;

    let mut rho: u16 = 0xFFFFu16; // (uint16_t)-1
    let mut d_rho: u16 = 1;
    let mut d_mu: u16 = syndromes[0];

    sigma[0] = 1;

    for mu in 0..(2 * t) as u16 {
        // 0xFFFF if d_mu != 0, else 0x0000
        let d_nonzero_mask: u16 = (d_mu.wrapping_neg() >> 15).wrapping_neg();

        // Save sigma in case we need it to update x_sigma_rho
        sigma_mu.copy_from_slice(&sigma);
        let deg_sigma_mu = deg_sigma;

        let d_mu_over_d_rho = gf_mul(d_mu, gf_inverse(d_rho));

        let upper = core::cmp::min(mu as usize + 1, t);
        for i in 1..=upper {
            sigma[i] ^= gf_mul(d_mu_over_d_rho, x_sigma_rho[i]);
        }

        let deg_x_sigma_rho = mu.wrapping_sub(rho).wrapping_add(deg_sigma_rho);

        // 0xFFFF if deg_x_sigma_rho > deg_sigma_mu, else 0x0000
        let deg_would_grow_mask: u16 =
            (deg_sigma_mu.wrapping_sub(deg_x_sigma_rho) >> 15).wrapping_neg();

        // 0xFFFF if the degree of sigma increases, else 0x0000.
        // core::hint::black_box mirrors the C `volatile` hint, preventing
        // the compiler from optimizing away/reordering the masked update.
        let promote_mask: u16 = core::hint::black_box(d_nonzero_mask & deg_would_grow_mask);

        deg_sigma ^= promote_mask & (deg_x_sigma_rho ^ deg_sigma);

        // Line 13 of the pseudocode: d <- min(t1, max(d, mu - rho + deg_sigma_rho)).
        // The masked update above is the maximum; this is the minimum, which
        // the C reference omits. The coefficients of sigma are bounded by the
        // loop limits in both. 0xFFFF if deg_sigma > t, else 0x0000; the
        // degree is secret, hence the value barrier.
        let exceeds_t_mask: u16 = value_barrier_u32(u32::from(
            ((t as u16).wrapping_sub(deg_sigma) >> 15).wrapping_neg(),
        )) as u16;
        deg_sigma ^= exceeds_t_mask & (deg_sigma ^ t as u16);

        for i in (1..=t).rev() {
            x_sigma_rho[i] = (promote_mask & sigma_mu[i - 1]) ^ (!promote_mask & x_sigma_rho[i - 1]);
        }
        deg_sigma_rho ^= promote_mask & (deg_sigma_mu ^ deg_sigma_rho);
        rho ^= promote_mask & (mu ^ rho);
        d_rho ^= promote_mask & (d_mu ^ d_rho);

        if (mu as usize) + 1 < 2 * t {
            d_mu = syndromes[mu as usize + 1];
            for i in 1..=upper {
                d_mu ^= gf_mul(sigma[i], syndromes[mu as usize + 1 - i]);
            }
        }
    }

    sigma
}

/// Evaluates a polynomial of at most `p.delta + 1` coefficients at a point
/// given by its precomputed powers.
///
/// Computes `poly[0] + sum_{j=1..delta} poly[j] * beta_inv^j`
/// (spec section 3.5.2, `RS.Decode.EvaluatePoly`, with the running power
/// replaced by a table).
///
/// # Arguments
/// * `poly`          - Array of `p.delta + 1` coefficients.
/// * `beta_inv_pows` - The powers `beta_inv^1 .. beta_inv^delta`, a row of
///   `HqcParameters::eval_alpha_pow`.
///
/// # Returns
/// The value of the polynomial in GF(2^8).
#[inline]
fn evaluate_poly_at_powers(poly: &[u16], beta_inv_pows: &[u16]) -> u16 {
    let mut out = poly[0];
    for (&coeff, &pow) in poly[1..].iter().zip(beta_inv_pows) {
        out ^= gf_mul(coeff, pow);
    }
    out
}

/// Computes the error positions within the message part
/// (spec section 3.5.2, `RS.Decode.ComputeErrorPositions`).
///
/// Evaluates the error locator polynomial at the inverse locator of each
/// message position and flags the position if the value is zero.
///
/// # Arguments
/// * `sigma` - Array of `p.delta + 1` elements, the error locator polynomial.
///
/// # Returns
/// Array of `p.k` flags, each 0 or 1.
pub(super) fn compute_error_positions(p: &HqcParameters, sigma: &[u16]) -> SecretVec<u16> {
    let mut error_positions = SecretVec::<u16>::zeroed(p.k);
    for i in 0..p.k {
        let val = evaluate_poly_at_powers(sigma, p.eval_alpha_pow(i));
        error_positions[i] = is_zero(val & 0xFF);
    }
    error_positions
}

/// Constant-time batch inversion in GF(2^8).
///
/// Inverts all elements of `a` with a single field inversion:
/// `inv[i] = (prod_{k<i} a[k]) * (prod_{k>i} a[k]) * (prod_k a[k])^-1`.
/// A zero input is replaced by 1, so that 0 is never inverted; the
/// corresponding output is 1.
///
/// # Arguments
/// * `a` - Elements of GF(2^8).
///
/// # Returns
/// Array of `a.len()` inverses.
fn batch_inverse(a: &[u16]) -> SecretVec<u16> {
    let n = a.len();
    let mut inv = SecretVec::<u16>::zeroed(n);
    let mut prefix = SecretVec::<u16>::zeroed(n);
    let mut acc: u16 = 1;

    for i in 0..n {
        let safe_a = a[i] | is_zero(a[i]);
        prefix[i] = acc;
        acc = gf_mul(acc, safe_a);
    }

    let inv_all = gf_inverse(acc);
    let mut suffix: u16 = 1;
    for i in (0..n).rev() {
        let safe_a = a[i] | is_zero(a[i]);
        let prod_except_i = gf_mul(prefix[i], suffix);
        inv[i] = gf_mul(prod_except_i, inv_all);
        suffix = gf_mul(suffix, safe_a);
    }

    inv
}

/// Computes the error values at the message positions and returns the
/// corrected message (spec section 3.5.2, `RS.Decode.CorrectErrors`).
///
/// Only the message symbols are corrected, which are the last `p.k` symbols
/// of the codeword:
/// 1. Compute the polynomial z(x) from the syndromes and sigma.
/// 2. Form the odd part of sigma, which in characteristic 2 equals
///    `x * sigma'(x)`.
/// 3. Evaluate both at the inverse locators of the message positions. The
///    error value is the quotient (Forney's algorithm).
/// 4. Add the error value to the message symbol where a position is flagged
///    and the denominator is not zero.
///
/// # Arguments
/// * `cdw`             - Received word of `p.n1` bytes.
/// * `syndromes`       - Array of `2*p.delta` syndromes.
/// * `sigma`           - Array of `p.delta + 1` elements, the error locator polynomial.
/// * `error_positions` - Array of `p.k` flags, each 0 or 1.
///
/// # Returns
/// The decoded message of `p.k` bytes.
pub(super) fn correct_errors(
    p: &HqcParameters,
    cdw: &[u8],
    syndromes: &[u16],
    sigma: &[u16],
    error_positions: &[u16],
) -> SecretVec<u8> {
    let t = p.delta;

    let mut z = SecretVec::<u16>::zeroed(t + 1);
    z[0] = 1;
    for i in 0..t {
        z[i + 1] = syndromes[i];
        for j in 0..i {
            z[i + 1] ^= gf_mul(sigma[j + 1], syndromes[i - 1 - j]);
        }
        z[i + 1] ^= sigma[i + 1];
    }

    let mut sigma_odd = SecretVec::<u16>::zeroed(t + 1);
    for i in (1..=t).step_by(2) {
        sigma_odd[i] = sigma[i];
    }

    let mut numerators = SecretVec::<u16>::zeroed(p.k);
    let mut denominators = SecretVec::<u16>::zeroed(p.k);
    for i in 0..p.k {
        let beta_inv_pows = p.eval_alpha_pow(i);
        numerators[i] = evaluate_poly_at_powers(&z, beta_inv_pows);
        denominators[i] = evaluate_poly_at_powers(&sigma_odd, beta_inv_pows);
    }

    let inverse_denominators = batch_inverse(&denominators);

    let mut message = SecretVec::<u8>::zeroed(p.k);
    for i in 0..p.k {
        let has_error = make_nonzero_mask(error_positions[i]);
        let den_nonzero = make_nonzero_mask(denominators[i]);
        let valid = has_error & den_nonzero;

        let mag = gf_mul(numerators[i], inverse_denominators[i]);
        message[i] = cdw[i + (p.n1 - p.k)] ^ ((valid & mag) as u8);
    }

    message
}

/// Decodes the received word (spec section 3.5.2, `RS.Decode`).
///
/// The decoding follows the C reference v5.1.0 and corrects the message
/// symbols only:
/// 1. Compute the `2*p.delta` syndromes.
/// 2. Compute the error-locator polynomial σ(x) with Berlekamp's algorithm.
/// 3. Evaluate σ(x) at the message positions to find the error positions.
/// 4. Compute z(x) and the error values (Forney's algorithm) and correct
///    the message symbols.
///
/// The result is a deterministic best-effort message; a failure is not
/// signaled. If more than `p.delta` symbols are erroneous, the result is
/// not the encoded message in general.
///
/// See Lin & Costello, "Error Control Coding: Fundamentals and
/// Applications" for a complete picture on Reed-Solomon decoding.
///
/// # Arguments
/// * `cdw` - Received word of `p.vec_n1_size_64` 64-bit words.
///
/// # Returns
/// Decoded message of `p.vec_k_size_64` 64-bit words.
pub fn reed_solomon_decode(p: &HqcParameters, cdw: &[u64]) -> SecretVec<u64> {
    let mut cdw_bytes = SecretVec::zeroed(p.n1);
    unpack_words(cdw, &mut cdw_bytes);

    let syndromes = compute_syndromes(p, &cdw_bytes);
    let sigma = compute_error_locator_polynomial(p, &syndromes);
    let error_positions = compute_error_positions(p, &sigma);
    let message = correct_errors(p, &cdw_bytes, &syndromes, &sigma, &error_positions);

    pack_words(&message)
}
