// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Sequences from TS 38.211: the length-31 Gold sequence (clause 5.2.1) and
//! the PSS and SSS m-sequences (clauses 7.4.2.2.1 and 7.4.2.3.1).

/// c(n) for n in 0..len, TS 38.211 clause 5.2.1:
/// c(n) = (x1(n + Nc) + x2(n + Nc)) mod 2, Nc = 1600,
/// x1(n+31) = (x1(n+3) + x1(n)) mod 2, x1(0) = 1, x1(1..30) = 0,
/// x2(n+31) = (x2(n+3) + x2(n+2) + x2(n+1) + x2(n)) mod 2,
/// c_init = sum_i x2(i) 2^i.
///
/// Both registers run 28 steps at a time on packed bits: bit i of a state
/// word is x(n + i), i in 0..31, and the next 28 values only read bits
/// below 31, so x(n + 31 + i) for all i < 28 comes from one shift and XOR.
pub fn gold(c_init: u32, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    gold_words(c_init, len, |_, c, k| out.extend((0..k).map(|i| (c >> i & 1) as u8)));
    out
}

/// The same c(0..len) as `gold`, handed over a word at a time:
/// `f(at, c, k)` gets c(at + i) as bit i of `c`, for i < k (k <= 28). A
/// caller that applies the bits (a sign flip per bit) skips the byte per
/// bit that `gold` makes.
pub fn gold_words(c_init: u32, len: usize, mut f: impl FnMut(usize, u32, usize)) {
    const NC: usize = 1600;
    const STEP: usize = 28;
    const M: u32 = (1 << STEP) - 1;
    let (mut x1, mut x2) = (1u32, c_init & 0x7fff_ffff);
    let (mut n, mut done) = (0, 0);
    while done < len {
        if n + STEP > NC {
            // the window [n, n + STEP) holds c(n - NC ..); before NC only
            // its top part counts
            let from = NC.saturating_sub(n);
            let k = (STEP - from).min(len - done);
            f(done, ((x1 ^ x2) >> from) & M, k);
            done += k;
        }
        let n1 = ((x1 >> 3) ^ x1) & M;
        let n2 = ((x2 >> 3) ^ (x2 >> 2) ^ (x2 >> 1) ^ x2) & M;
        x1 = (x1 >> STEP) | (n1 << 3);
        x2 = (x2 >> STEP) | (n2 << 3);
        n += STEP;
    }
}

/// A length-127 m-sequence x(0..127) with the recursion
/// x(i+7) = (x(i+a) + x(i)) mod 2 and the initial state x(6..0) as given.
fn msequence(tap: usize, init_x6_to_x0: [u8; 7]) -> [u8; 127] {
    let mut x = [0u8; 127 + 7];
    for (k, &b) in init_x6_to_x0.iter().enumerate() {
        x[6 - k] = b;
    }
    for i in 0..127 {
        x[i + 7] = x[i + tap] ^ x[i];
    }
    let mut out = [0u8; 127];
    out.copy_from_slice(&x[..127]);
    out
}

/// d_PSS(n), n = 0..126, TS 38.211 clause 7.4.2.2.1:
/// d_PSS(n) = 1 - 2 x(m), m = (n + 43 N_ID2) mod 127,
/// x(i+7) = (x(i+4) + x(i)) mod 2, [x(6) .. x(0)] = [1 1 1 0 1 1 0].
pub fn pss(n_id2: u16) -> [f32; 127] {
    let x = msequence(4, [1, 1, 1, 0, 1, 1, 0]);
    let mut d = [0f32; 127];
    for (n, dn) in d.iter_mut().enumerate() {
        let m = (n + 43 * n_id2 as usize) % 127;
        *dn = 1.0 - 2.0 * x[m] as f32;
    }
    d
}

/// d_SSS(n), n = 0..126, TS 38.211 clause 7.4.2.3.1:
/// d_SSS(n) = [1 - 2 x0((n + m0) mod 127)] [1 - 2 x1((n + m1) mod 127)],
/// m0 = 15 floor(N_ID1 / 112) + 5 N_ID2, m1 = N_ID1 mod 112,
/// x0(i+7) = (x0(i+4) + x0(i)) mod 2, x1(i+7) = (x1(i+1) + x1(i)) mod 2,
/// [x(6) .. x(0)] = [0 0 0 0 0 0 1] for both.
pub fn sss(n_id1: u16, n_id2: u16) -> [f32; 127] {
    let x0 = msequence(4, [0, 0, 0, 0, 0, 0, 1]);
    let x1 = msequence(1, [0, 0, 0, 0, 0, 0, 1]);
    let m0 = 15 * (n_id1 as usize / 112) + 5 * n_id2 as usize;
    let m1 = n_id1 as usize % 112;
    let mut d = [0f32; 127];
    for (n, dn) in d.iter_mut().enumerate() {
        let a = 1.0 - 2.0 * x0[(n + m0) % 127] as f32;
        let b = 1.0 - 2.0 * x1[(n + m1) % 127] as f32;
        *dn = a * b;
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The packed generator against the recursions run one bit at a time.
    #[test]
    fn gold_packed_matches_bitwise() {
        fn bitwise(c_init: u32, len: usize) -> Vec<u8> {
            let total = len + 1600;
            let (mut x1, mut x2) = (vec![0u8; total + 31], vec![0u8; total + 31]);
            x1[0] = 1;
            for (i, b) in x2.iter_mut().take(31).enumerate() {
                *b = ((c_init >> i) & 1) as u8;
            }
            for n in 0..total {
                x1[n + 31] = x1[n + 3] ^ x1[n];
                x2[n + 31] = x2[n + 3] ^ x2[n + 2] ^ x2[n + 1] ^ x2[n];
            }
            (0..len).map(|n| x1[n + 1600] ^ x2[n + 1600]).collect()
        }
        for &c in &[0u32, 1, 0x4601 << 15 | 1, 0x7fff_ffff, 0x1234_5678] {
            for &len in &[0usize, 1, 27, 28, 29, 100, 1601, 37440] {
                assert_eq!(gold(c, len), bitwise(c, len), "c_init {c:#x} len {len}");
            }
        }
    }

    #[test]
    fn gold_first_bits_by_hand() {
        // c_init = 0: x2 is all zero, so c(n) = x1(n + 1600). x1 from the
        // recursion with x1(0) = 1: the sequence is periodic with 2^31 - 1,
        // so check the recursion directly instead of a magic constant.
        let c = gold(0, 64);
        let mut x1 = vec![0u8; 1600 + 64 + 31];
        x1[0] = 1;
        for n in 0..1600 + 64 {
            x1[n + 31] = x1[n + 3] ^ x1[n];
        }
        assert_eq!(c, x1[1600..1664].to_vec());
        // linearity: c for c_init a^b equals c(a) ^ c(b) ^ c(0)
        let (a, b) = (0x1234u32, 0x0f0fu32);
        let (ca, cb, cab) = (gold(a, 100), gold(b, 100), gold(a ^ b, 100));
        let c0 = gold(0, 100);
        for i in 0..100 {
            assert_eq!(cab[i], ca[i] ^ cb[i] ^ c0[i]);
        }
    }

    #[test]
    fn pss_by_hand() {
        // x(0..6) from the initial state [x6..x0] = [1 1 1 0 1 1 0]:
        // x0=0 x1=1 x2=1 x3=0 x4=1 x5=1 x6=1; x7 = x4^x0 = 1; x8 = x5^x1 = 0
        let d = pss(0);
        let want = [1.0, -1.0, -1.0, 1.0, -1.0, -1.0, -1.0, -1.0, 1.0];
        assert_eq!(&d[..9], &want);
        // N_ID2 = 1 is a cyclic shift by 43
        let d1 = pss(1);
        for n in 0..127 {
            assert_eq!(d1[n], d[(n + 43) % 127]);
        }
    }

    #[test]
    fn sequences_are_balanced_and_distinct() {
        // an m-sequence of length 127 has 64 ones and 63 zeros
        let p = pss(0);
        assert_eq!(p.iter().filter(|&&v| v < 0.0).count(), 64);
        // the three PSS have low cross-correlation at zero lag
        for a in 0..3 {
            for b in 0..3 {
                let c: f32 = pss(a).iter().zip(pss(b).iter()).map(|(x, y)| x * y).sum();
                if a == b {
                    assert_eq!(c, 127.0);
                } else {
                    assert!(c.abs() < 20.0, "{a} {b} {c}");
                }
            }
        }
        let s = sss(0, 0);
        let t = sss(1, 0);
        let c: f32 = s.iter().zip(t.iter()).map(|(x, y)| x * y).sum();
        assert!(c.abs() < 40.0);
    }
}
