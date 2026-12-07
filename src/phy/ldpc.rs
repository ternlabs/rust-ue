// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! LDPC for the DL-SCH, TS 38.212 V15.13.0: lifting sizes (Table 5.3.2-1),
//! base graphs (Tables 5.3.2-2/3, in `tables.rs`), encoding (5.3.2), rate
//! matching (5.4.2). The encoder exists for tests and loopback; it solves
//! the 4 core parity groups by GF(2) elimination and the extension groups
//! row by row. The decoder is textbook layered normalised min-sum, own code.
//!
//! Bits are one per byte. LLRs are positive for bit 0.

use super::tables::{LDPC_BG1, LDPC_BG2};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

/// Filler / unknown bit in the coded sequence (the spec's <NULL>).
pub const NULL: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Bg {
    One,
    Two,
}

impl Bg {
    /// Systematic columns of the base graph (K = kb Z).
    pub fn kb(self) -> usize {
        match self {
            Bg::One => 22,
            Bg::Two => 10,
        }
    }
    pub fn rows(self) -> usize {
        match self {
            Bg::One => 46,
            Bg::Two => 42,
        }
    }
    pub fn cols(self) -> usize {
        self.kb() + self.rows()
    }
    /// Coded length N in units of Z (the first 2Z bits are not sent).
    pub fn n_over_z(self) -> usize {
        self.cols() - 2
    }
    fn table(self) -> &'static [(u8, u8, [u16; 8])] {
        match self {
            Bg::One => &LDPC_BG1,
            Bg::Two => &LDPC_BG2,
        }
    }
}

/// Table 5.3.2-1: set index i_LS of lifting size z, a 2^j with a in
/// {2,3,5,...,15}.
pub fn set_index(z: usize) -> Option<usize> {
    if !(2..=384).contains(&z) {
        return None;
    }
    let odd = z >> z.trailing_zeros();
    if odd == 1 {
        return Some(0);
    }
    [3, 5, 7, 9, 11, 13, 15].iter().position(|&v| v == odd).map(|p| p + 1)
}

/// The smallest lifting size Z with kb Z >= k'.
pub fn min_z(kb: usize, k_prime: usize) -> Option<usize> {
    (2..=384).find(|&z| set_index(z).is_some() && kb * z >= k_prime)
}

/// Code block segmentation result, 5.2.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segments {
    pub bg: Bg,
    /// Number of code blocks.
    pub c: usize,
    /// Bits per block before filler, including the block CRC when c > 1.
    pub k_prime: usize,
    /// Block size after filler: kb(BG) Z (22 Z or 10 Z).
    pub k: usize,
    pub z: usize,
    /// CRC24B length per block (0 or 24).
    pub l: usize,
}

/// 7.2.2 base graph selection for a TB of `a` bits at code rate `r`.
pub fn select_bg(a: usize, r: f64) -> Bg {
    if a <= 292 || (a <= 3824 && r <= 0.67) || r <= 0.25 {
        Bg::Two
    } else {
        Bg::One
    }
}

/// 5.2.2 segmentation of B bits (TB + TB CRC).
pub fn segment(b: usize, bg: Bg) -> Segments {
    let k_cb = match bg {
        Bg::One => 8448,
        Bg::Two => 3840,
    };
    let (l, c) = if b <= k_cb { (0, 1) } else { (24, b.div_ceil(k_cb - 24)) };
    let k_prime = (b + c * l) / c;
    let kb = match bg {
        Bg::One => 22,
        Bg::Two if b > 640 => 10,
        Bg::Two if b > 560 => 9,
        Bg::Two if b > 192 => 8,
        Bg::Two => 6,
    };
    let z = min_z(kb, k_prime).expect("block fits a lifting size");
    Segments { bg, c, k_prime, k: bg.kb() * z, z, l }
}

/// Lifted parity-check matrix: per row group, its (column group, shift).
pub struct Code {
    pub bg: Bg,
    pub z: usize,
    rows: Vec<Vec<(usize, usize)>>,
    /// Inverse of the core (row groups 0..4 over parity groups kb..kb+4),
    /// one bit row per parity bit: built on the first encode.
    core_inv: OnceLock<Vec<Vec<u64>>>,
}

/// One `Code` per (base graph, Z), shared: building the core inverse
/// costs far more than one encode, so it is done once per lifting size.
type Codes = Mutex<HashMap<(Bg, usize), Arc<Code>>>;

pub fn code(bg: Bg, z: usize) -> Arc<Code> {
    static CODES: OnceLock<Codes> = OnceLock::new();
    let mut m = CODES.get_or_init(Default::default).lock().unwrap_or_else(|e| e.into_inner());
    m.entry((bg, z)).or_insert_with(|| Arc::new(Code::new(bg, z))).clone()
}

impl Code {
    pub fn new(bg: Bg, z: usize) -> Self {
        let ils = set_index(z).expect("lifting size");
        let mut rows = vec![Vec::new(); bg.rows()];
        for &(i, j, v) in bg.table() {
            rows[i as usize].push((j as usize, v[ils] as usize % z));
        }
        Code { bg, z, rows, core_inv: OnceLock::new() }
    }

    /// The core's inverse over GF(2), by Gauss-Jordan on [M | I]: row q is
    /// the set of core checks whose sum gives parity bit q.
    fn core_inv(&self) -> &[Vec<u64>] {
        self.core_inv.get_or_init(|| {
            let (z, kb) = (self.z, self.bg.kb());
            let n = 4 * z;
            let w = n.div_ceil(64);
            // M in words 0..w, I in words w..2w
            let mut m: Vec<Vec<u64>> = Vec::with_capacity(n);
            for i in 0..4 {
                for r in 0..z {
                    let mut row = vec![0u64; 2 * w];
                    for &(j, p) in &self.rows[i] {
                        if j >= kb {
                            assert!(j < kb + 4, "core row reaches an extension column");
                            let q = (j - kb) * z + (r + p) % z;
                            row[q / 64] ^= 1 << (q % 64);
                        }
                    }
                    let e = i * z + r;
                    row[w + e / 64] |= 1 << (e % 64);
                    m.push(row);
                }
            }
            for col in 0..n {
                let piv = (col..n).find(|&r| m[r][col / 64] >> (col % 64) & 1 == 1).expect("core is invertible");
                m.swap(col, piv);
                let p = m[col].clone();
                for (r, row) in m.iter_mut().enumerate() {
                    if r != col && row[col / 64] >> (col % 64) & 1 == 1 {
                        row.iter_mut().zip(&p).for_each(|(a, b)| *a ^= b);
                    }
                }
            }
            m.into_iter().map(|row| row[w..].to_vec()).collect()
        })
    }

    /// Variables in the lifted graph: cols Z (includes the 2Z punctured).
    pub fn n_vars(&self) -> usize {
        self.bg.cols() * self.z
    }

    /// Encode K = kb Z bits (filler as NULL, treated as 0); returns d of
    /// length N = (cols - 2) Z with fillers left as NULL (5.3.2).
    pub fn encode(&self, c: &[u8]) -> Vec<u8> {
        let (z, kb) = (self.z, self.bg.kb());
        assert_eq!(c.len(), kb * z);
        let mut x = vec![0u8; self.n_vars()];
        for (k, &b) in c.iter().enumerate() {
            x[k] = (b == 1) as u8;
        }
        // core: the systematic part of each of the 4 Z core checks, then
        // the parity bits as sums of those through the core's inverse
        let n = 4 * z;
        let mut syn = vec![0u64; n.div_ceil(64)];
        let mut acc = vec![0u8; z];
        for i in 0..4 {
            acc.fill(0);
            for &(j, p) in self.rows[i].iter().filter(|&&(j, _)| j < kb) {
                xor_rot(&mut acc, &x[j * z..(j + 1) * z], p);
            }
            for (r, &s) in acc.iter().enumerate() {
                let e = i * z + r;
                syn[e / 64] |= (s as u64) << (e % 64);
            }
        }
        for (q, row) in self.core_inv().iter().enumerate() {
            let w = row.iter().zip(&syn).fold(0u64, |acc, (a, b)| acc ^ (a & b));
            x[kb * z + q] = (w.count_ones() & 1) as u8;
        }
        // extension: row group i >= 4 has the identity at column kb + i
        for i in 4..self.bg.rows() {
            let own = kb + i;
            acc.fill(0);
            for &(j, p) in &self.rows[i] {
                if j == own {
                    assert_eq!(p, 0, "extension diagonal is unshifted");
                    continue;
                }
                assert!(j < own, "extension row reaches a later column");
                xor_rot(&mut acc, &x[j * z..(j + 1) * z], p);
            }
            x[own * z..(own + 1) * z].copy_from_slice(&acc);
        }
        let mut d = x[2 * z..].to_vec();
        for (k, &b) in c.iter().enumerate().skip(2 * z) {
            if b == NULL {
                d[k - 2 * z] = NULL;
            }
        }
        d
    }

    /// Hard-decision syndrome check over the first `row_groups` groups.
    pub fn check(&self, x: &[u8], row_groups: usize) -> bool {
        self.check_with(x, row_groups, &mut Vec::new())
    }

    fn check_with(&self, x: &[u8], row_groups: usize, acc: &mut Vec<u8>) -> bool {
        let z = self.z;
        acc.resize(z, 0);
        self.rows[..row_groups].iter().all(|row| {
            acc.fill(0);
            for &(j, p) in row {
                xor_rot(acc, &x[j * z..(j + 1) * z], p);
            }
            acc.iter().all(|&b| b == 0)
        })
    }

    /// Layered normalised min-sum. `llr` covers all cols Z variables (the
    /// punctured 2Z and untransmitted parity at 0, fillers large positive).
    /// Returns the K systematic hard bits when the syndrome clears.
    pub fn decode(&self, llr: &[f32], max_iter: usize) -> Option<(Vec<u8>, usize)> {
        self.decode_with(llr, max_iter, &mut Scratch::default())
    }

    /// `decode` with working memory `s` kept between calls, so a decode
    /// allocates nothing once it has been used at this size.
    ///
    /// The decoder runs in 16-bit fixed point: 8 values per 128-bit
    /// vector instruction where f32 fits 4. Min-sum does not change when
    /// all LLRs are scaled by one factor, so each block is scaled to a
    /// mean |LLR| of `MEAN_Q` on its parity columns (they hold no filler)
    /// and truncated to an integer. Sums saturate; values stay within
    /// +-32767 so that a magnitude always fits.
    pub fn decode_with(&self, llr: &[f32], max_iter: usize, s: &mut Scratch) -> Option<(Vec<u8>, usize)> {
        let (z, kb) = (self.z, self.bg.kb());
        assert_eq!(llr.len(), self.n_vars());
        // row groups whose own parity column carries information
        let last = (0..self.bg.cols()).rev().find(|&j| llr[j * z..(j + 1) * z].iter().any(|&v| v != 0.0)).unwrap_or(0);
        let groups = (last + 1).saturating_sub(kb).clamp(4, self.bg.rows());
        let rows = &self.rows[..groups];
        const MEAN_Q: f32 = 512.0;
        const LIM: i16 = i16::MAX;
        let par = &llr[kb * z..(kb + groups) * z];
        let mean = par.iter().map(|v| v.abs()).sum::<f32>() / par.len() as f32;
        let scale = if mean > 0.0 { MEAN_Q / mean } else { 1.0 };
        let Scratch { l, msg, q, min1, min2, sign, hard, acc } = s;
        l.clear();
        // `as` truncates (a vector instruction, where round() is a call
        // per value) and saturates; -32768 is kept out so that a
        // magnitude fits. Columns past the active row groups are all zero
        // (`last`), so only the active ones are converted.
        let active = (kb + groups) * z;
        l.extend(llr[..active].iter().map(|&v| ((v * scale) as i16).max(-LIM)));
        l.resize(llr.len(), 0);
        // check-to-variable messages, row group after row group, edge
        // after edge; not cleared: the first iteration writes them before
        // it reads them
        let edges: usize = rows.iter().map(|r| r.len()).sum();
        msg.resize(edges * z, 0);
        hard.resize(l.len(), 0);
        // per row group, edge by edge over all Z checks at once: q holds
        // the variable-to-check values of each edge, the rest is per check
        let deg_max = self.rows.iter().map(|r| r.len()).max().unwrap_or(0);
        q.resize(deg_max * z, 0);
        // per check: the two smallest magnitudes and the sign parity (0 or
        // -1); an edge whose magnitude equals the smallest takes the
        // second (on a tie the two are equal, so either is right)
        min1.resize(z, 0);
        min2.resize(z, 0);
        sign.resize(z, 0);
        for it in 1..=max_iter {
            let mut at = 0;
            for row in rows {
                let m = &mut msg[at * z..(at + row.len()) * z];
                at += row.len();
                min1.fill(LIM);
                min2.fill(LIM);
                sign.fill(0);
                for (e, &(j, p)) in row.iter().enumerate() {
                    let qe = &mut q[e * z..(e + 1) * z];
                    let col = &l[j * z..(j + 1) * z];
                    // check r reads variable (r + p) mod z of column j
                    qe[..z - p].copy_from_slice(&col[p..]);
                    qe[z - p..].copy_from_slice(&col[..p]);
                    let per = min1.iter_mut().zip(min2.iter_mut()).zip(sign.iter_mut());
                    if it == 1 {
                        for (&mut t, ((lo, hi), sg)) in qe.iter_mut().zip(per) {
                            min_track(t, lo, hi, sg);
                        }
                    } else {
                        let me = &m[e * z..(e + 1) * z];
                        for ((t, &mv), ((lo, hi), sg)) in qe.iter_mut().zip(me).zip(per) {
                            *t = t.saturating_sub(mv).max(-LIM);
                            min_track(*t, lo, hi, sg);
                        }
                    }
                }
                for (e, &(j, p)) in row.iter().enumerate() {
                    let qe = &mut q[e * z..(e + 1) * z];
                    let me = &mut m[e * z..(e + 1) * z];
                    let per = min1.iter().zip(min2.iter()).zip(sign.iter());
                    for ((t, mv), ((&lo, &hi), &sg)) in qe.iter_mut().zip(me.iter_mut()).zip(per) {
                        let a = if t.wrapping_abs() == lo { hi } else { lo };
                        let mag = a - (a >> 2); // x 0.75
                        let neg = sg ^ (*t >> 15); // 0 or -1: the other edges' sign
                        *mv = (mag ^ neg).wrapping_sub(neg);
                        *t = t.saturating_add(*mv).max(-LIM);
                    }
                    // and back: variable (r + p) mod z of column j from check r
                    let col = &mut l[j * z..(j + 1) * z];
                    col[p..].copy_from_slice(&qe[..z - p]);
                    col[..p].copy_from_slice(&qe[z - p..]);
                }
            }
            // the active row groups reach no column past their own parity
            for (h, &v) in hard[..(kb + groups) * z].iter_mut().zip(l.iter()) {
                *h = (v < 0) as u8;
            }
            if self.check_with(hard, groups, acc) {
                return Some((hard[..kb * z].to_vec(), it));
            }
        }
        None
    }
}

/// Working memory of `Code::decode_with`.
#[derive(Default)]
pub struct Scratch {
    l: Vec<i16>,
    msg: Vec<i16>,
    q: Vec<i16>,
    min1: Vec<i16>,
    min2: Vec<i16>,
    sign: Vec<i16>,
    hard: Vec<u8>,
    acc: Vec<u8>,
}

/// One edge into a check's running state: the two smallest magnitudes
/// and the sign parity (0 or -1).
#[inline(always)]
fn min_track(t: i16, lo: &mut i16, hi: &mut i16, sg: &mut i16) {
    let a = t.wrapping_abs();
    *hi = (*hi).min(a.max(*lo));
    *lo = (*lo).min(a);
    *sg ^= t >> 15;
}

/// acc[r] ^= col[(r + p) mod z] for r in 0..z: one edge of a row group.
fn xor_rot(acc: &mut [u8], col: &[u8], p: usize) {
    let z = acc.len();
    acc[..z - p].iter_mut().zip(&col[p..]).for_each(|(a, b)| *a ^= b);
    acc[z - p..].iter_mut().zip(&col[..p]).for_each(|(a, b)| *a ^= b);
}

/// 5.4.2.1 starting position k0 for redundancy version `rv`.
pub fn k0(bg: Bg, rv: u8, n_cb: usize, z: usize) -> usize {
    let (num, den) = match (bg, rv) {
        (_, 0) => return 0,
        (Bg::One, 1) => (17, 66),
        (Bg::One, 2) => (33, 66),
        (Bg::One, _) => (56, 66),
        (Bg::Two, 1) => (13, 50),
        (Bg::Two, 2) => (25, 50),
        (Bg::Two, _) => (43, 50),
    };
    (num * n_cb) / (den * z) * z
}

/// 5.4.2.1 bit selection and 5.4.2.2 interleaving: E bits from d.
pub fn rate_match(d: &[u8], e: usize, k0: usize, n_cb: usize, qm: usize) -> Vec<u8> {
    let mut sel = Vec::with_capacity(e);
    let mut j = 0;
    while sel.len() < e {
        let b = d[(k0 + j) % n_cb];
        if b != NULL {
            sel.push(b);
        }
        j += 1;
    }
    let eq = e / qm;
    let mut f = vec![0u8; e];
    for jj in 0..eq {
        for i in 0..qm {
            f[i + jj * qm] = sel[i * eq + jj];
        }
    }
    f
}

/// Inverse of `rate_match` on LLRs: accumulate E soft values into a
/// buffer of n_vars (cols Z), offset by the 2Z punctured bits. Filler
/// positions (`filler` range within d) get `known` (a large positive LLR).
#[allow(clippy::too_many_arguments)]
pub fn rate_recover(
    f: &[f32],
    k0: usize,
    n_cb: usize,
    qm: usize,
    z: usize,
    n_vars: usize,
    filler: std::ops::Range<usize>,
    known: f32,
) -> Vec<f32> {
    let mut out = vec![0f32; n_vars];
    for p in filler.clone() {
        out[2 * z + p] = known;
    }
    rate_recover_into(f, k0, n_cb, qm, z, filler, &mut out);
    out
}

/// `rate_recover` adding into `out` (n_vars long) in place, fillers left
/// as they are. The values reach each position in the same order, so a
/// zeroed `out` ends bit for bit as `rate_recover` with `known` 0.
pub fn rate_recover_into(
    f: &[f32],
    k0: usize,
    n_cb: usize,
    qm: usize,
    z: usize,
    filler: std::ops::Range<usize>,
    out: &mut [f32],
) {
    let e = f.len();
    let eq = e / qm;
    let d = &mut out[2 * z..2 * z + n_cb];
    let mut pos = k0 % n_cb;
    if filler.contains(&pos) {
        pos = filler.end % n_cb;
    }
    // e_k, k = i eq + jj, came from f[i + jj qm] (the bit interleaver):
    // walked in k order, so the circular buffer is filled in the same order
    for i in 0..qm {
        for jj in 0..eq {
            if pos == filler.start && !filler.is_empty() {
                pos = filler.end % n_cb;
            }
            d[pos] += f[jj * qm + i];
            pos += 1;
            if pos == n_cb {
                pos = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bits(n: usize, seed: u32) -> Vec<u8> {
        let mut s = seed;
        (0..n)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 17;
                s ^= s << 5;
                (s & 1) as u8
            })
            .collect()
    }

    /// Wall time of one BG1 Z=384 code block at the rate of the -12 dB
    /// step of the DL weakening run (E = 17280 coded bits, about 0.49):
    /// per iteration (noise only, so all 25 run), the syndrome check
    /// alone, and a decode that converges. Not a check: run with
    /// `--ignored --nocapture`.
    #[test]
    #[ignore]
    fn bench_decode_bg1() {
        use std::time::Instant;
        let (bg, z) = (Bg::One, 384);
        let code = Code::new(bg, z);
        let c = bits(bg.kb() * z, 5);
        let d = code.encode(&c);
        let sent = 17280 + 2 * z; // the 2Z punctured, then E bits
        let mk = |noise_only: bool| -> Vec<f32> {
            let mut l = vec![0f32; code.n_vars()];
            let nz = bits(code.n_vars(), 9);
            for k in 2 * z..sent {
                let s = if d[k - 2 * z] == 0 { 1.0 } else { -1.0 };
                let n = if nz[k] == 1 { 0.9 } else { -0.9 };
                l[k] = if noise_only { n } else { 2.0 * (s + 0.6 * n) };
            }
            l
        };
        let noise = mk(true);
        let good = mk(false);
        let n = 20;
        let t = Instant::now();
        for _ in 0..n {
            assert!(code.decode(&noise, 25).is_none());
        }
        let it_us = t.elapsed().as_secs_f64() * 1e6 / (n * 25) as f64;
        let mut hard = c[..2 * z].to_vec();
        hard.extend_from_slice(&d);
        let t = Instant::now();
        for _ in 0..n * 25 {
            std::hint::black_box(code.check(std::hint::black_box(&hard), 25));
        }
        let chk_us = t.elapsed().as_secs_f64() * 1e6 / (n * 25) as f64;
        let t = Instant::now();
        let mut iters = 0;
        for _ in 0..n {
            let (b, i) = code.decode(&good, 25).expect("decodes");
            assert_eq!(b, c);
            iters = i;
        }
        let ok_us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        println!(
            "bench ldpc bg1 z={z} per_iter_us={it_us:.1} check_us={chk_us:.1} converge_us={ok_us:.0} iters={iters}"
        );
    }

    #[test]
    fn lifting_sets() {
        // Table 5.3.2-1 has 51 lifting sizes
        assert_eq!((1..=384).filter(|&z| set_index(z).is_some()).count(), 51);
        assert_eq!(set_index(2), Some(0));
        assert_eq!(set_index(384), Some(1));
        assert_eq!(set_index(72), Some(4));
        assert_eq!(set_index(240), Some(7));
        assert_eq!(set_index(17), None);
    }

    #[test]
    fn sib1_segmentation() {
        // 640-bit TB at MCS 5: CRC16 makes B = 656 > 640, so kb 10, Z 72
        let bg = select_bg(640, 379.0 / 1024.0);
        assert_eq!(bg, Bg::Two);
        let s = segment(656, bg);
        assert_eq!((s.c, s.k_prime, s.z, s.k, s.l), (1, 656, 72, 720, 0));
    }

    #[test]
    fn encode_satisfies_parity_both_graphs() {
        for (bg, z) in [(Bg::One, 16), (Bg::Two, 72), (Bg::Two, 5)] {
            let code = Code::new(bg, z);
            let c = bits(bg.kb() * z, 7);
            let d = code.encode(&c);
            assert_eq!(d.len(), bg.n_over_z() * z);
            let mut x = c.clone();
            x.truncate(2 * z);
            x.extend_from_slice(&d);
            assert!(code.check(&x, bg.rows()), "{bg:?} Z={z}");
        }
    }

    /// rate_recover against the per-bit form of 5.4.2.1/5.4.2.2 it
    /// replaced: every rv, fillers, a buffer limit, E past one wrap.
    #[test]
    fn rate_recover_matches_per_bit_form() {
        let slow = |f: &[f32], k0: usize, n_cb: usize, qm: usize, z: usize, n: usize, fill: std::ops::Range<usize>| {
            let (e, eq) = (f.len(), f.len() / qm);
            let mut out = vec![0f32; n];
            for p in fill.clone() {
                out[2 * z + p] = 7.0;
            }
            let (mut j, mut k) = (0, 0);
            while k < e {
                let pos = (k0 + j) % n_cb;
                j += 1;
                if fill.contains(&pos) {
                    continue;
                }
                out[2 * z + pos] += f[k / eq + (k % eq) * qm];
                k += 1;
            }
            out
        };
        for (bg, z, k_prime) in [(Bg::Two, 72, 656), (Bg::One, 384, 8448), (Bg::One, 64, 1200)] {
            let n = bg.cols() * z;
            let full = bg.n_over_z() * z;
            let fill = (k_prime - 2 * z)..(bg.kb() * z - 2 * z);
            for n_cb in [full, full * 2 / 3] {
                for rv in 0..4 {
                    for (qm, e) in [(2, 1728), (6, 6 * 1501), (4, 4 * (n_cb / 3))] {
                        let k = k0(bg, rv, n_cb, z);
                        let f: Vec<f32> = (0..e).map(|i| (i % 97) as f32 - 48.0).collect();
                        let got = rate_recover(&f, k, n_cb, qm, z, n, fill.clone(), 7.0);
                        assert_eq!(got, slow(&f, k, n_cb, qm, z, n, fill.clone()), "{bg:?} z {z} rv {rv} qm {qm}");
                    }
                }
            }
        }
    }

    #[test]
    fn rate_matched_roundtrip_with_noise_and_filler() {
        let (bg, z, qm) = (Bg::Two, 72, 2);
        let code = Code::new(bg, z);
        let k_prime = 656;
        let mut c = bits(k_prime, 11);
        c.resize(bg.kb() * z, NULL);
        let d = code.encode(&c);
        let n_cb = d.len();
        let e = 1728;
        for rv in [0u8, 3] {
            let k = k0(bg, rv, n_cb, z);
            let f = rate_match(&d, e, k, n_cb, qm);
            // BPSK-like LLRs with deterministic noise, some flipped
            let noise = bits(e, 99);
            let llr: Vec<f32> = f
                .iter()
                .zip(&noise)
                .enumerate()
                .map(|(i, (&b, &n))| {
                    let s = if b == 0 { 1.0 } else { -1.0 };
                    let flip = i % 23 == 0;
                    s * if flip { -0.4 } else { 1.0 + 0.5 * n as f32 }
                })
                .collect();
            let buf = rate_recover(&llr, k, n_cb, qm, z, code.n_vars(), (k_prime - 2 * z)..(bg.kb() * z - 2 * z), 50.0);
            let (got, _) = code.decode(&buf, 25).unwrap_or_else(|| panic!("rv {rv} does not decode"));
            assert_eq!(&got[..k_prime], &c[..k_prime], "rv {rv}");
        }
    }
}
