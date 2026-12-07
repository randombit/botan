//! Tests of the Reed-Solomon code (no C reference required).
//!
//! The decoder in `reed_solomon` is a constant-time port of the C reference
//! v5.1.0. It is compared here with `spec`, a direct transcription of the
//! pseudocode of the HQC specification v5.1, section 3.5.2. The specification
//! defines `RS.Decode` as a deterministic procedure also for received words
//! with more than `delta` erroneous symbols, so the two must return the same
//! message for every input.
use super::reed_solomon::{
    compute_error_locator_polynomial, compute_error_positions, compute_syndromes, pack_words,
    reed_solomon_decode, reed_solomon_encode, unpack_words,
};
use crate::parameters::{HqcParameterSet, HqcParameters};

/// Transcription of the pseudocode of section 3.5.2 of the specification.
///
/// The functions follow the pseudocode line by line, with branches on the
/// data and without tables: field elements are computed from the primitive
/// element 3 with `gf_mul` and `gf_inverse`, and polynomials are evaluated
/// with a running power as in `RS.Decode.EvaluatePoly`. Apart from these two
/// field operations nothing is shared with the decoder under test.
mod spec {
    use crate::gf::{gf_inverse, gf_mul};
    use crate::parameters::HqcParameters;

    /// `alpha^e` for the primitive element `alpha = 3`.
    fn alpha_pow(e: usize) -> u16 {
        (0..e).fold(1, |acc, _| gf_mul(acc, 3))
    }

    /// `RS.Decode.EvaluatePoly`.
    fn evaluate_poly(polynomial: &[u16], degree: usize, point: u16) -> u16 {
        let mut point_pow = point;
        let mut eval = polynomial[0];
        for i in 1..=degree {
            eval ^= gf_mul(polynomial[i], point_pow);
            point_pow = gf_mul(point_pow, point);
        }
        eval
    }

    /// `RS.Decode.ComputeSyndromes`.
    pub fn compute_syndromes(p: &HqcParameters, received_word: &[u16]) -> Vec<u16> {
        (0..2 * p.delta)
            .map(|i| evaluate_poly(received_word, p.n1 - 1, alpha_pow(i + 1)))
            .collect()
    }

    /// `RS.Decode.ComputeErrorLocatorPolynomial`.
    ///
    /// With `clamp == false`, line 13 is evaluated without the minimum, i.e.
    /// as `d <- max(d, mu - rho + deg_sigma_rho)`. This is the behaviour of
    /// the C reference v5.1.0 and serves to show where the minimum matters.
    ///
    /// # Returns
    /// The polynomial sigma, and whether the minimum in line 13 changed the
    /// degree at least once.
    pub fn compute_error_locator_polynomial(
        p: &HqcParameters,
        syndrome: &[u16],
        clamp: bool,
    ) -> (Vec<u16>, bool) {
        let t1 = p.delta as i64;
        let mut clamp_took_effect = false;

        // Lines 1 to 5
        let mut sigma = vec![0u16; p.delta + 1];
        let mut d: i64 = 0;
        let mut sigma_mu;
        let mut deg_sigma_mu;
        let mut sigma_rho = vec![0u16; p.delta + 1];
        let mut deg_sigma_rho: i64 = 0;
        sigma[0] = 1;
        let mut d_mu = syndrome[0];
        let mut rho: i64 = -1;
        sigma_rho[0] = 1;
        let mut d_rho: u16 = 1;

        for mu in 0..2 * t1 {
            if d_mu != 0 {
                // Lines 8 to 12
                sigma_mu = sigma.clone();
                deg_sigma_mu = d;
                let mut i: i64 = 0;
                while i <= deg_sigma_rho.min(t1 - (mu - rho)) {
                    let pos = (i + mu - rho) as usize;
                    sigma[pos] ^= gf_mul(gf_mul(d_mu, gf_inverse(d_rho)), sigma_rho[i as usize]);
                    i += 1;
                }
                // Line 13
                let unbounded = d.max(mu - rho + deg_sigma_rho);
                if unbounded > t1 {
                    clamp_took_effect = true;
                }
                d = if clamp { t1.min(unbounded) } else { unbounded };

                // Lines 14 to 17
                if (mu - deg_sigma_mu) > (rho - deg_sigma_rho) {
                    sigma_rho = sigma_mu;
                    deg_sigma_rho = deg_sigma_mu;
                    rho = mu;
                    d_rho = d_mu;
                }
            }

            // Lines 19 to 24. Without the minimum, d may exceed the number
            // of coefficients; those above t1 do not exist, i.e. are zero.
            if mu + 1 < 2 * t1 {
                d_mu = syndrome[(mu + 1) as usize];
                for i in 1..=d.min(t1) {
                    d_mu ^= gf_mul(sigma[i as usize], syndrome[(mu + 1 - i) as usize]);
                }
            }
        }

        (sigma, clamp_took_effect)
    }

    /// `RS.Decode.ComputeErrorPositions`.
    pub fn compute_error_positions(p: &HqcParameters, sigma: &[u16]) -> Vec<u16> {
        let mut error_positions = vec![0u16; p.k];
        for i in 0..p.k {
            let pos = p.n1 - p.k + i;
            if evaluate_poly(sigma, p.delta, gf_inverse(alpha_pow(pos))) == 0 {
                error_positions[i] = 1;
            }
        }
        error_positions
    }

    /// `RS.Decode.CorrectErrors`.
    fn correct_errors(
        p: &HqcParameters,
        codeword: &[u16],
        syndrome: &[u16],
        sigma: &[u16],
        error_positions: &[u16],
    ) -> Vec<u8> {
        let t1 = p.delta;
        let mut z = vec![0u16; t1 + 1];
        z[0] = 1;
        let mut sigma_odd = vec![0u16; t1 + 1];
        let mut message = vec![0u8; p.k];

        for i in 0..t1 {
            z[i + 1] = syndrome[i];
            for j in 0..i {
                z[i + 1] ^= gf_mul(sigma[j + 1], syndrome[i - 1 - j]);
            }
            z[i + 1] ^= sigma[i + 1];
        }

        let mut i = 1;
        while i <= t1 {
            sigma_odd[i] = sigma[i];
            i += 2;
        }

        for i in 0..p.k {
            let pos = p.n1 - p.k + i;
            let point = gf_inverse(alpha_pow(pos));
            let numerator = evaluate_poly(&z, t1, point);
            let denominator = evaluate_poly(&sigma_odd, t1, point);
            message[i] = codeword[pos] as u8;
            if error_positions[i] == 1 && denominator != 0 {
                message[i] ^= gf_mul(numerator, gf_inverse(denominator)) as u8;
            }
        }

        message
    }

    /// `RS.Decode`.
    ///
    /// # Returns
    /// The message, and whether the minimum in line 13 of
    /// `RS.Decode.ComputeErrorLocatorPolynomial` changed the degree.
    pub fn decode(p: &HqcParameters, received_word: &[u8], clamp: bool) -> (Vec<u8>, bool) {
        let received_word: Vec<u16> = received_word.iter().map(|&b| u16::from(b)).collect();
        let syndrome = compute_syndromes(p, &received_word);
        let (sigma, clamp_took_effect) = compute_error_locator_polynomial(p, &syndrome, clamp);
        let error_positions = compute_error_positions(p, &sigma);
        let message = correct_errors(p, &received_word, &syndrome, &sigma, &error_positions);
        (message, clamp_took_effect)
    }
}

/// SplitMix64, so that the test inputs are fixed by the seed alone.
struct TestRng(u64);

impl TestRng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Value in `0..bound`. The slight bias of the reduction is irrelevant here.
    fn below(&mut self, bound: usize) -> usize {
        (self.next_u64() % bound as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next_u64() as u8).collect()
    }
}

/// Encodes `message` (`p.k` bytes) to a codeword of `p.n1` bytes.
fn encode(p: &HqcParameters, message: &[u8]) -> Vec<u8> {
    let words = reed_solomon_encode(p, &pack_words(message));
    let mut codeword = vec![0u8; p.n1];
    unpack_words(&words, &mut codeword);
    codeword
}

/// Decodes a received word of `p.n1` bytes with the decoder under test.
fn decode(p: &HqcParameters, received_word: &[u8]) -> Vec<u8> {
    let words = reed_solomon_decode(p, &pack_words(received_word));
    let mut message = vec![0u8; p.k];
    unpack_words(&words, &mut message);
    message
}

/// Changes `count` distinct symbols of `word`, each by a nonzero value.
fn inject_errors(rng: &mut TestRng, word: &mut [u8], count: usize) {
    let mut positions: Vec<usize> = (0..word.len()).collect();
    for i in 0..count {
        let j = i + rng.below(positions.len() - i);
        positions.swap(i, j);
        word[positions[i]] ^= 1 + rng.below(255) as u8;
    }
}

/// Compares the decoder under test with the transcription of the
/// specification on one received word: the syndromes, the error locator
/// polynomial, the error positions and the decoded message.
///
/// # Returns
/// The decoded message, and whether the degree bound of line 13 took effect.
fn assert_matches_spec(p: &HqcParameters, received_word: &[u8], context: &str) -> (Vec<u8>, bool) {
    let received_u16: Vec<u16> = received_word.iter().map(|&b| u16::from(b)).collect();

    let syndromes = compute_syndromes(p, received_word);
    let spec_syndromes = spec::compute_syndromes(p, &received_u16);
    assert_eq!(&syndromes[..], &spec_syndromes[..], "syndromes, {context}");

    let sigma = compute_error_locator_polynomial(p, &syndromes);
    let (spec_sigma, _) = spec::compute_error_locator_polynomial(p, &spec_syndromes, true);
    assert_eq!(&sigma[..], &spec_sigma[..], "error locator polynomial, {context}");

    let error_positions = compute_error_positions(p, &sigma);
    let spec_error_positions = spec::compute_error_positions(p, &spec_sigma);
    assert_eq!(&error_positions[..], &spec_error_positions[..], "error positions, {context}");

    let message = decode(p, received_word);
    let (spec_message, clamp_took_effect) = spec::decode(p, received_word, true);
    assert_eq!(message, spec_message, "message, {context}");

    (message, clamp_took_effect)
}

/// Up to `delta` erroneous symbols are corrected, wherever they are, and the
/// decoder agrees with the specification in all intermediate values.
#[test]
fn rs_decode_corrects_up_to_delta_errors() {
    for set in HqcParameterSet::ALL {
        let p = set.params();
        let mut rng = TestRng(0x5253_0001 + p.n1 as u64);
        for errors in 0..=p.delta {
            for trial in 0..25 {
                let message = rng.bytes(p.k);
                let mut word = encode(p, &message);
                inject_errors(&mut rng, &mut word, errors);

                let context = format!("{}, {errors} errors, trial {trial}", p.set.name());
                let (decoded, clamp_took_effect) = assert_matches_spec(p, &word, &context);
                assert_eq!(decoded, message, "{context}");
                assert!(!clamp_took_effect, "degree bound within the radius, {context}");
            }
        }
    }
}

/// The encoder is systematic: the message is the last `k` symbols of the
/// codeword, which is where the decoder reads it from. All syndromes of a
/// codeword are zero.
#[test]
fn rs_encode_is_systematic_with_zero_syndromes() {
    for set in HqcParameterSet::ALL {
        let p = set.params();
        let mut rng = TestRng(0x5253_0002 + p.n1 as u64);
        for _ in 0..25 {
            let message = rng.bytes(p.k);
            let codeword = encode(p, &message);
            assert_eq!(&codeword[p.n1 - p.k..], &message[..], "{}", p.set.name());
            let syndromes = compute_syndromes(p, &codeword);
            assert!(syndromes.iter().all(|&s| s == 0), "{}", p.set.name());
        }
    }
}

/// Errors in the parity symbols only leave the message untouched, although
/// the decoder does not correct the parity symbols.
#[test]
fn rs_decode_with_errors_in_parity_part_only() {
    for set in HqcParameterSet::ALL {
        let p = set.params();
        let mut rng = TestRng(0x5253_0003 + p.n1 as u64);
        for errors in 1..=p.delta {
            let message = rng.bytes(p.k);
            let mut word = encode(p, &message);
            let parity_len = p.n1 - p.k;
            inject_errors(&mut rng, &mut word[..parity_len], errors);
            assert_eq!(decode(p, &word), message, "{}, {errors} errors", p.set.name());
        }
    }
}

/// Beyond the correction radius the decoder returns the best-effort message
/// that the specification defines. This includes the bound on the degree of
/// the error locator polynomial (line 13 of
/// `RS.Decode.ComputeErrorLocatorPolynomial`), which takes effect for such
/// words only. The test fails if the corpus does not exercise the bound.
#[test]
fn rs_decode_beyond_radius_matches_specification() {
    for set in HqcParameterSet::ALL {
        let p = set.params();
        let mut rng = TestRng(0x5253_0004 + p.n1 as u64);
        let mut clamp_count = 0usize;
        let mut total = 0usize;

        // Codewords with more than delta errors.
        for errors in p.delta + 1..=p.n1 {
            for trial in 0..20 {
                let message = rng.bytes(p.k);
                let mut word = encode(p, &message);
                inject_errors(&mut rng, &mut word, errors);
                let context = format!("{}, {errors} errors, trial {trial}", p.set.name());
                let (_, clamp_took_effect) = assert_matches_spec(p, &word, &context);
                clamp_count += usize::from(clamp_took_effect);
                total += 1;
            }
        }

        // Uniformly random words.
        for trial in 0..500 {
            let word = rng.bytes(p.n1);
            let context = format!("{}, random word {trial}", p.set.name());
            let (_, clamp_took_effect) = assert_matches_spec(p, &word, &context);
            clamp_count += usize::from(clamp_took_effect);
            total += 1;
        }

        println!("{}: degree bound took effect in {clamp_count} of {total} words", p.set.name());
        assert!(clamp_count > 0, "{}: degree bound not exercised", p.set.name());
    }
}

/// Returns a word of `p.n1` symbols whose first `m` syndromes are zero: a
/// random multiple of `(x - alpha)(x - alpha^2)...(x - alpha^m)`.
///
/// For `m >= delta` and a nonzero syndrome `m`, Berlekamp's algorithm raises
/// the degree of the error locator polynomial from 0 to `m + 1 > delta` in a
/// single step, so that the degree bound of line 13 takes effect, and does
/// so as early as possible (in iteration `m` of `2*delta`).
fn word_with_zero_syndromes(p: &HqcParameters, rng: &mut TestRng, m: usize) -> Vec<u8> {
    use crate::gf::gf_mul;

    let mut g = vec![1u16];
    let mut root = 1u16;
    for _ in 0..m {
        root = gf_mul(root, 3);
        let mut next = vec![0u16; g.len() + 1];
        for (j, &c) in g.iter().enumerate() {
            next[j + 1] ^= c;
            next[j] ^= gf_mul(c, root);
        }
        g = next;
    }

    let mut word = vec![0u16; p.n1];
    for (i, &q) in rng.bytes(p.n1 - m).iter().enumerate() {
        for (j, &c) in g.iter().enumerate() {
            word[i + j] ^= gf_mul(u16::from(q), c);
        }
    }
    word.iter().map(|&x| x as u8).collect()
}

/// The bound on the degree of the error locator polynomial (line 13) is the
/// one point in which the pseudocode of the specification and the C
/// reference v5.1.0 differ. The bound does not change the result: the
/// polynomial is the same with and without it. This is checked on words
/// constructed such that the bound takes effect in (nearly) every one of
/// them, and on random words. On the constructed words the decoder under
/// test is compared with the specification as well.
///
/// Reason: when the degree first exceeds `delta` in iteration `mu0`, coming
/// from degree `l`, then `mu0 + 1 - l > delta`. A later iteration `mu` can
/// replace the auxiliary polynomial only if `mu - mu0 + l` exceeds the
/// tracked degree, which is at least `delta` with or without the bound. This
/// requires `mu > 2*delta`, but the last iteration is `2*delta - 1`. The
/// tracked degree is used for nothing else.
#[test]
fn rs_decode_degree_bound_does_not_change_the_result() {
    for set in HqcParameterSet::ALL {
        let p = set.params();
        let mut rng = TestRng(0x5253_0005 + p.n1 as u64);
        let mut clamp_count = 0usize;
        let mut total = 0usize;

        let mut check = |word: &[u8], context: &str| {
            let word_u16: Vec<u16> = word.iter().map(|&b| u16::from(b)).collect();
            let syndromes = spec::compute_syndromes(p, &word_u16);
            let (with_bound, clamp_took_effect) =
                spec::compute_error_locator_polynomial(p, &syndromes, true);
            let (without_bound, _) = spec::compute_error_locator_polynomial(p, &syndromes, false);
            assert_eq!(with_bound, without_bound, "{context}");
            assert_eq!(spec::decode(p, word, true).0, spec::decode(p, word, false).0, "{context}");
            clamp_took_effect
        };

        for m in p.delta..2 * p.delta {
            for trial in 0..20 {
                let word = word_with_zero_syndromes(p, &mut rng, m);
                let context = format!("{}, {m} zero syndromes, trial {trial}", p.set.name());
                let clamp_took_effect = check(&word, &context);
                let (_, seen_by_decoder_test) = assert_matches_spec(p, &word, &context);
                assert_eq!(clamp_took_effect, seen_by_decoder_test, "{context}");
                clamp_count += usize::from(clamp_took_effect);
                total += 1;
            }
        }
        // The bound fails to take effect only if syndrome m is zero by
        // chance (probability 1/256 per word).
        assert!(clamp_count * 10 >= total * 9, "{}: {clamp_count} of {total}", p.set.name());

        for trial in 0..2000 {
            let word = rng.bytes(p.n1);
            check(&word, &format!("{}, random word {trial}", p.set.name()));
        }
    }
}

/// All-zero and all-one words, and single-symbol words, as fixed edge cases.
#[test]
fn rs_decode_edge_case_words_match_specification() {
    for set in HqcParameterSet::ALL {
        let p = set.params();
        assert_eq!(decode(p, &vec![0u8; p.n1]), vec![0u8; p.k], "{}", p.set.name());
        assert_matches_spec(p, &vec![0xFFu8; p.n1], "all 0xFF");
        for pos in 0..p.n1 {
            let mut word = vec![0u8; p.n1];
            word[pos] = 0x01;
            // One error relative to the zero codeword.
            let (decoded, _) = assert_matches_spec(p, &word, &format!("unit word {pos}"));
            assert_eq!(decoded, vec![0u8; p.k], "{}, unit word {pos}", p.set.name());
        }
    }
}
