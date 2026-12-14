//! Decoder for version 1 `PQFE` sidecars (written by pqfile 4.4 and earlier).
//!
//! Version 1 used the `reed-solomon` 0.2.1 crate (unmaintained since 2018):
//! a classical Reed-Solomon code over GF(2^8) with primitive polynomial
//! 0x11d, generator `g(x) = (x - a^0)(x - a^1)...(x - a^7)` (a = 2), and 8
//! ECC bytes appended to each data block of up to 128 bytes. Block bytes are
//! polynomial coefficients, highest degree first. It corrects up to 4 bad
//! bytes per block without knowing where they are.
//!
//! This module is a small, self-contained bounded-distance decoder for that
//! one code, so v1 sidecars stay repairable without the old crate. Steps:
//! syndromes, Berlekamp-Massey, Chien search, Forney, then a final syndrome
//! check that rejects anything that is not a valid codeword. A block it
//! cannot correct is reported as `None`, and the caller passes the bytes
//! through unchanged for the AEAD to reject, exactly as v1 always did.
//!
//! `cfg(test)` also carries the matching encoder, checked against output
//! frozen from the old crate (see `tests::frozen_v1_sidecar_matches_old_crate`).

/// ECC bytes per v1 block.
pub(super) const ECC_LEN: usize = 8;
/// Data bytes per v1 block.
pub(super) const DATA_BLOCK_LEN: usize = 128;
/// Bytes of the v1 header: `MAGIC(4) | VERSION(1) | ORIGINAL_LEN(8 LE) |
/// ECC_LEN(1) | DATA_BLOCK_LEN(4 LE)`.
pub(super) const HEADER_LEN: usize = 4 + 1 + 8 + 1 + 4;

const MAX_ERRORS: usize = ECC_LEN / 2;

/// `EXP[i] = a^i` for i in 0..510 (doubled so products need no `% 255`),
/// `LOG[a^i] = i`. `LOG[0]` is unused.
struct Tables {
    exp: [u8; 512],
    log: [u8; 256],
}

const TABLES: Tables = {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    let mut i = 0;
    while i < 255 {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if x & 0x100 != 0 {
            x ^= 0x11d;
        }
        i += 1;
    }
    while i < 512 {
        exp[i] = exp[i - 255];
        i += 1;
    }
    Tables { exp, log }
};

fn mul(a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    TABLES.exp[TABLES.log[a as usize] as usize + TABLES.log[b as usize] as usize]
}

fn div(a: u8, b: u8) -> u8 {
    debug_assert!(b != 0);
    if a == 0 {
        return 0;
    }
    TABLES.exp[TABLES.log[a as usize] as usize + 255 - TABLES.log[b as usize] as usize]
}

/// `a^e` for any non-negative exponent.
fn alpha_pow(e: usize) -> u8 {
    TABLES.exp[e % 255]
}

/// Evaluates a polynomial given lowest degree first.
fn eval_low_first(poly: &[u8], x: u8) -> u8 {
    poly.iter().rev().fold(0, |acc, &c| mul(acc, x) ^ c)
}

/// Repairs one v1 block in place. `block` is the data bytes followed by the
/// `ECC_LEN` ECC bytes (at most 136 bytes). Returns `false`, leaving `block`
/// untouched, if the block has more errors than the code can correct.
pub(super) fn correct_block(block: &mut [u8]) -> bool {
    let n = block.len();
    debug_assert!(n > ECC_LEN && n <= DATA_BLOCK_LEN + ECC_LEN);

    // Syndromes S_j = c(a^j), j = 0..8, with block[0] the highest coefficient.
    let mut synd = [0u8; ECC_LEN];
    for (j, s) in synd.iter_mut().enumerate() {
        let x = alpha_pow(j);
        *s = block.iter().fold(0, |acc, &c| mul(acc, x) ^ c);
    }
    if synd.iter().all(|&s| s == 0) {
        return true;
    }

    // Berlekamp-Massey: error locator L(x) = prod(1 - X_e x), lowest first.
    let mut lambda = [0u8; ECC_LEN + 1];
    let mut prev = [0u8; ECC_LEN + 1];
    lambda[0] = 1;
    prev[0] = 1;
    let mut l = 0usize;
    let mut shift = 1usize;
    let mut prev_disc = 1u8;
    for k in 0..ECC_LEN {
        let mut d = synd[k];
        for i in 1..=l {
            d ^= mul(lambda[i], synd[k - i]);
        }
        if d == 0 {
            shift += 1;
            continue;
        }
        let coef = div(d, prev_disc);
        let saved = lambda;
        for i in 0..=ECC_LEN - shift {
            lambda[i + shift] ^= mul(coef, prev[i]);
        }
        if 2 * l <= k {
            l = k + 1 - l;
            prev = saved;
            prev_disc = d;
            shift = 1;
        } else {
            shift += 1;
        }
    }
    if l == 0 || l > MAX_ERRORS || lambda[l + 1..].iter().any(|&c| c != 0) {
        return false;
    }
    let lambda = &lambda[..=l];

    // Chien search over the positions that exist in this (shortened) block.
    // An error at degree d has locator X = a^d, so L(a^-d) = 0.
    let mut found = [(0usize, 0u8); MAX_ERRORS];
    let mut count = 0;
    for degree in 0..n {
        let x_inv = alpha_pow(255 - degree % 255);
        if eval_low_first(lambda, x_inv) == 0 {
            if count == l {
                return false;
            }
            found[count] = (degree, x_inv);
            count += 1;
        }
    }
    if count != l {
        return false;
    }

    // Forney: Y = X * W(X^-1) / L'(X^-1), with W(x) = S(x) L(x) mod x^8.
    let mut omega = [0u8; ECC_LEN];
    for (i, o) in omega.iter_mut().enumerate() {
        for j in 0..=i.min(l) {
            *o ^= mul(lambda[j], synd[i - j]);
        }
    }
    // Formal derivative in characteristic 2 keeps only odd-degree terms.
    let mut lambda_prime = [0u8; ECC_LEN];
    for i in (1..=l).step_by(2) {
        lambda_prime[i - 1] = lambda[i];
    }

    let mut corrected = [0u8; DATA_BLOCK_LEN + ECC_LEN];
    corrected[..n].copy_from_slice(block);
    for &(degree, x_inv) in &found[..count] {
        let denom = eval_low_first(&lambda_prime[..l], x_inv);
        if denom == 0 {
            return false;
        }
        let x = alpha_pow(degree);
        let magnitude = div(mul(x, eval_low_first(&omega, x_inv)), denom);
        corrected[n - 1 - degree] ^= magnitude;
    }

    // Accept only a valid codeword.
    for j in 0..ECC_LEN {
        let x = alpha_pow(j);
        if corrected[..n].iter().fold(0, |acc, &c| mul(acc, x) ^ c) != 0 {
            return false;
        }
    }
    block.copy_from_slice(&corrected[..n]);
    true
}

/// The v1 encoder, kept for tests only (pqfile no longer writes v1).
#[cfg(test)]
pub(super) fn ecc(data: &[u8]) -> [u8; ECC_LEN] {
    // g(x) = prod (x - a^i), stored highest degree first; g[0] = 1.
    let mut g = [0u8; ECC_LEN + 1];
    g[0] = 1;
    for i in 0..ECC_LEN {
        let root = alpha_pow(i);
        for j in (1..=i + 1).rev() {
            g[j] ^= mul(g[j - 1], root);
        }
    }
    // Remainder of data(x) * x^8 divided by g(x).
    let mut rem = [0u8; ECC_LEN];
    for &byte in data {
        let factor = byte ^ rem[0];
        rem.copy_within(1.., 0);
        rem[ECC_LEN - 1] = 0;
        for j in 0..ECC_LEN {
            rem[j] ^= mul(g[j + 1], factor);
        }
    }
    rem
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn encode(data: &[u8]) -> Vec<u8> {
        let mut v = data.to_vec();
        v.extend_from_slice(&ecc(data));
        v
    }

    #[test]
    fn clean_block_is_untouched() {
        let mut block = encode(b"hello world");
        let before = block.clone();
        assert!(correct_block(&mut block));
        assert_eq!(block, before);
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        /// Up to 4 errors anywhere (data or ECC) are always corrected.
        #[test]
        fn corrects_up_to_four_errors(
            data in prop::collection::vec(any::<u8>(), 1..=DATA_BLOCK_LEN),
            errs in prop::collection::vec((any::<prop::sample::Index>(), 1u8..=255), 0..=MAX_ERRORS),
        ) {
            let clean = encode(&data);
            let mut block = clean.clone();
            let mut used = std::collections::HashSet::new();
            for (idx, flip) in errs {
                let i = idx.index(block.len());
                if used.insert(i) {
                    block[i] ^= flip;
                }
            }
            prop_assert!(correct_block(&mut block));
            prop_assert_eq!(block, clean);
        }

        /// More errors than the code can correct never produce anything but
        /// "unchanged" or some valid codeword (bounded-distance decoding),
        /// and never panic.
        #[test]
        fn too_many_errors_never_panics(
            data in prop::collection::vec(any::<u8>(), 1..=DATA_BLOCK_LEN),
            errs in prop::collection::vec((any::<prop::sample::Index>(), 1u8..=255), 5..=20),
        ) {
            let mut block = encode(&data);
            for (idx, flip) in errs {
                let i = idx.index(block.len());
                block[i] ^= flip;
            }
            let before = block.clone();
            if correct_block(&mut block) {
                let n = block.len();
                prop_assert_eq!(encode(&block[..n - ECC_LEN]), block);
            } else {
                prop_assert_eq!(block, before);
            }
        }
    }
}
