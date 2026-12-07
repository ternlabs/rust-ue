// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! UCI coding for 1..11 bits, TS 38.212 V15.13.0, and the CQI a UE reports.
//! - 1 and 2 bits (§5.3.3.1, §5.3.3.2), on PUSCH only here: repetition
//!   and simplex codes with the placeholders x and y (`X`, `Y`) that
//!   38.211 §6.3.1.1 scrambling turns into 1 and a repeat of the bit before.
//! - Reed-Muller (32, A) block code (§5.3.3.3): d_i = Σ_n a_n M_{i,n}
//!   mod 2 over the basis of Table 5.3.3.3-1 (`tables::RM_BASIS`).
//! - Rate matching for small block lengths (§5.4.3): e_k = d_{k mod 32}.
//! - No CRC for A ≤ 11 (§6.3.1.2.2).
//! - CQI (TS 38.214 §5.2.2.1): the highest index of Table 5.2.2.1-2 whose
//!   spectral efficiency the channel would carry. The UE's rule is
//!   implementation's; this one is an approximation, Shannon's
//!   log2(1 + SNR) less a 3 dB gap, on the SNR the caller measures.

use super::tables::{CQI_TABLE1, RM_BASIS};

/// Placeholder "x" of §5.3.3 (scrambled to 1, TS 38.211 §6.3.1.1).
pub const X: u8 = 2;
/// Placeholder "y" of §5.3.3 (scrambled to a repeat of the bit before).
pub const Y: u8 = 3;

/// The N coded bits d of `c` (1..=11 bits, c_0 first) for modulation
/// order `qm`, §5.3.3: N = Qm for 1 bit, 3 Qm for 2, 32 for 3 or more.
pub fn small_encode(c: &[u8], qm: usize) -> Result<Vec<u8>, String> {
    match c.len() {
        // §5.3.3.1: [c0, y, x, ..., x], Qm long
        1 => Ok([c[0], Y].into_iter().chain(std::iter::repeat_n(X, qm.saturating_sub(2))).take(qm).collect()),
        // §5.3.3.2: c2 = c0 ^ c1, then the pairs (c0 c1) (c2 c0) (c1 c2),
        // each followed by Qm - 2 x's
        2 => {
            let c2 = c[0] ^ c[1];
            let x = qm.saturating_sub(2);
            Ok([[c[0], c[1]], [c2, c[0]], [c[1], c2]]
                .into_iter()
                .flat_map(|p| p.into_iter().chain(std::iter::repeat_n(X, x)))
                .collect())
        }
        _ => Ok(rm_encode(c)?.to_vec()),
    }
}

/// Rate matching for small block lengths (§5.4.3): f_k = d_{k mod N}.
pub fn repeat(d: &[u8], e: usize) -> Vec<u8> {
    (0..e).map(|k| d[k % d.len()]).collect()
}

/// The 32 coded bits of `a` (3..=11 bits, a_0 first).
pub fn rm_encode(a: &[u8]) -> Result<[u8; 32], String> {
    if !(3..=11).contains(&a.len()) {
        return Err(format!("Reed-Muller code is for 3..11 bits, not {}", a.len()));
    }
    let mut d = [0u8; 32];
    for (i, row) in RM_BASIS.iter().enumerate() {
        d[i] = a.iter().enumerate().fold(0, |s, (n, &b)| s ^ (b & (row >> n) as u8 & 1));
    }
    Ok(d)
}

/// §5.4.3: E bits from the 32 coded ones.
pub fn rate_match(d: &[u8; 32], e: usize) -> Vec<u8> {
    (0..e).map(|k| d[k % 32]).collect()
}

/// The A bits that best explain soft values `s` (positive = bit 0) of
/// E rate-matched bits, by trying all 2^A words. For tests and loopback.
pub fn rm_decode(s: &[f32], a_len: usize) -> Result<Vec<u8>, String> {
    let mut best = (f32::MIN, 0usize);
    for w in 0..1usize << a_len {
        let a: Vec<u8> = (0..a_len).map(|n| (w >> n) as u8 & 1).collect();
        let e = rate_match(&rm_encode(&a)?, s.len());
        let m: f32 = s.iter().zip(&e).map(|(x, &b)| if b == 0 { *x } else { -*x }).sum();
        if m > best.0 {
            best = (m, w);
        }
    }
    Ok((0..a_len).map(|n| (best.1 >> n) as u8 & 1).collect())
}

/// Code rate r of maxCodeRate (TS 38.213 Table 9.2.5.2-1).
pub fn max_code_rate(v: u8) -> Option<f32> {
    [0.08, 0.15, 0.25, 0.35, 0.45, 0.60, 0.80].get(v as usize).copied()
}

/// The 4-bit wideband CQI (Table 5.2.2.1-2) for an SNR in dB: 0 is out of
/// range. The approximation of the module doc.
pub fn cqi_from_snr(snr_db: f32) -> u8 {
    let eff = (1.0 + 10f32.powf((snr_db - 3.0) / 10.0)).log2();
    CQI_TABLE1.iter().rposition(|&(_, _, e)| e as f32 / 10000.0 <= eff).map_or(0, |i| i as u8 + 1)
}

/// `v`'s `n` bits, MSB first (38.212 §6.3.1.1.2: the MSB of a field goes
/// to its lowest order information bit).
pub fn msb_first(v: u32, n: usize) -> impl Iterator<Item = u8> {
    (0..n).rev().map(move |i| (v >> i) as u8 & 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rm_is_linear_with_the_table_rows() {
        // a single bit n gives column n of the basis
        for n in 0..11 {
            let mut a = vec![0u8; 11];
            a[n] = 1;
            let d = rm_encode(&a).unwrap();
            assert!(d.iter().enumerate().all(|(i, &b)| b == (RM_BASIS[i] >> n) as u8 & 1));
        }
        // the sum of two words codes to the sum of their codes
        let (x, y) = ([1, 0, 1, 1, 0], [0, 1, 1, 0, 1]);
        let z: Vec<u8> = x.iter().zip(&y).map(|(a, b)| a ^ b).collect();
        let (dx, dy, dz) = (rm_encode(&x).unwrap(), rm_encode(&y).unwrap(), rm_encode(&z).unwrap());
        assert!((0..32).all(|i| dz[i] == dx[i] ^ dy[i]));
        assert!(rm_encode(&[1, 0]).is_err() && rm_encode(&[0; 12]).is_err());
    }

    #[test]
    fn rm_words_are_apart_and_decode() {
        // all 2^5 words: distinct codes, minimum distance at least 8 here
        let words: Vec<[u8; 32]> =
            (0..32u8).map(|w| rm_encode(&(0..5).map(|n| (w >> n) & 1).collect::<Vec<_>>()).unwrap()).collect();
        for i in 0..32 {
            for j in i + 1..32 {
                let d = (0..32).filter(|&k| words[i][k] != words[j][k]).count();
                assert!(d >= 8, "{i} {j} {d}");
            }
        }
        // 4 of 32 bits flipped still decode
        let a = [1u8, 0, 1, 1];
        let mut s: Vec<f32> = rate_match(&rm_encode(&a).unwrap(), 32).iter().map(|&b| 1.0 - 2.0 * b as f32).collect();
        for k in [0, 7, 13, 30] {
            s[k] = -s[k];
        }
        assert_eq!(rm_decode(&s, 4).unwrap(), a);
    }

    #[test]
    fn cqi_rises_with_snr() {
        assert_eq!(cqi_from_snr(-20.0), 0);
        assert_eq!(cqi_from_snr(40.0), 15);
        let mut last = 0;
        for x in -10..30 {
            let c = cqi_from_snr(x as f32);
            assert!(c >= last);
            last = c;
        }
        // efficiency 1.4766 (CQI 7) needs log2(1 + snr) >= 1.4766 at the 3 dB gap
        assert_eq!(cqi_from_snr(3.0 + 10.0 * (2f32.powf(1.4766) - 1.0).log10() + 0.01), 7);
        assert_eq!(msb_first(0b1010, 4).collect::<Vec<_>>(), vec![1, 0, 1, 0]);
    }

    #[test]
    fn one_and_two_bit_codes_match_5_3_3() {
        assert_eq!(small_encode(&[1], 2).unwrap(), vec![1, Y]);
        assert_eq!(small_encode(&[0], 4).unwrap(), vec![0, Y, X, X]);
        assert_eq!(small_encode(&[1], 6).unwrap(), vec![1, Y, X, X, X, X]);
        // c0 = 1, c1 = 0, c2 = 1
        assert_eq!(small_encode(&[1, 0], 2).unwrap(), vec![1, 0, 1, 1, 0, 1]);
        assert_eq!(small_encode(&[1, 0], 4).unwrap(), vec![1, 0, X, X, 1, 1, X, X, 0, 1, X, X]);
        assert_eq!(small_encode(&[1, 0, 1, 1], 2).unwrap().len(), 32);
        assert_eq!(repeat(&[1, Y], 5), vec![1, Y, 1, Y, 1]);
    }
}
