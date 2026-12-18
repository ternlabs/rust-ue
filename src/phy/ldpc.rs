// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! LDPC for the DL-SCH, TS 38.212 V15.13.0: lifting sizes (Table 5.3.2-1),
//! base graphs (Tables 5.3.2-2/3, in `tables.rs`), encoding (5.3.2), rate
//! matching (5.4.2). The encoder exists for tests and loopback; it solves
//! the 4 core parity groups by GF(2) elimination and the extension groups
//! row by row. The decoder is textbook layered normalised (offset) min-sum
//! in fixed point, 8 bits first and 16 bits when that fails; own code.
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
            // an OR over the row vectorises; `all` stops at each byte
            acc.iter().fold(0, |o, &b| o | b) == 0
        })
    }

    /// Layered normalised (offset) min-sum. `llr` covers all cols Z variables (the
    /// punctured 2Z and untransmitted parity at 0, fillers large positive).
    /// Returns the K systematic hard bits when the syndrome clears.
    pub fn decode(&self, llr: &[f32], max_iter: usize) -> Option<(Vec<u8>, usize)> {
        self.decode_with(llr, max_iter, &mut Scratch::default())
    }

    /// `decode` with working memory `s` kept between calls, so a decode
    /// allocates nothing once it has been used at this size.
    ///
    /// The decoder runs in fixed point. Min-sum does not change when all
    /// LLRs are scaled by one factor, so each block is scaled to a set
    /// mean |LLR| on its parity columns (they hold no filler). A block is
    /// first decoded in 8 bits (32 values per 256-bit vector instruction)
    /// and, when that fails, again from the start in 16 bits. The 8-bit
    /// decoder loses a little sensitivity, so it is only a fast path:
    /// every block it cannot decode gets the full 16-bit decode, and a
    /// block fails only when the 16-bit decoder fails too. When most
    /// recent 8-bit attempts on blocks of this shape fail (`Pick`), the 8-bit attempt is
    /// skipped, as it would cost time and decode nothing. The iteration
    /// count returned is that of the decoder that succeeded.
    pub fn decode_with(&self, llr: &[f32], max_iter: usize, s: &mut Scratch) -> Option<(Vec<u8>, usize)> {
        self.decode_checked(llr, max_iter, s, |_| true)
    }

    /// `decode_with`, where an 8-bit result must also pass `ok` (the
    /// block's CRC) to be kept. A cleared syndrome is only a codeword,
    /// maybe a wrong one: at high rate only the 4 core row groups are
    /// checked, and the coarser 8-bit decoder can settle on a nearby
    /// codeword the 16-bit one would not. Such a block is decoded again
    /// in 16 bits, as one whose syndrome did not clear. The 16-bit
    /// result is returned unchecked; the caller checks it.
    pub fn decode_checked(
        &self,
        llr: &[f32],
        max_iter: usize,
        s: &mut Scratch,
        ok: impl Fn(&[u8]) -> bool,
    ) -> Option<(Vec<u8>, usize)> {
        assert_eq!(llr.len(), self.n_vars());
        let (z, groups) = (self.z, self.groups(llr));
        let Scratch { w8, w16, sp, hard, acc, pick, counts } = s;
        if max_iter == 0 {
            return self.layered(llr, groups, 0, w16, hard, acc);
        }
        if pick.try8((self.bg, z, groups)) {
            counts.tried8 += 1;
            let r = self.layered(llr, groups, max_iter, w8, hard, acc);
            counts.iters += r.as_ref().map_or(max_iter, |x| x.1) as u64;
            let wrong = r.as_ref().is_some_and(|(b, _)| !ok(b));
            pick.note(r.is_none() || wrong);
            if r.is_some() && !wrong {
                return r;
            }
            counts.failed8 += 1;
            counts.wrong8 += wrong as u64;
        } else {
            counts.skipped8 += 1;
        }
        let r = self.layered(llr, groups, max_iter, w16, hard, acc);
        counts.iters += r.as_ref().map_or(max_iter, |x| x.1) as u64;
        if r.is_some() || !self.by_sum_product(groups) {
            return r;
        }
        counts.sp += 1;
        let r = self.sum_product(llr, groups, max_iter, sp);
        counts.iters += r.as_ref().map_or(max_iter, |x| x.1) as u64;
        counts.sp_failed += r.is_none() as u64;
        r
    }

    /// Whether a block of this code with `groups` active row groups that
    /// min-sum could not decode is decoded again by sum-product: low-rate
    /// base graph 2 codes of up to `SP_MAX_K` bits. Offline (rue-bler,
    /// MCS 0-4, 80-456 bit blocks, true-scale LLRs) sum-product moves the
    /// 10% BLER point 0.3-0.4 dB lower than min-sum, at 3-10 times the
    /// cost of a failed min-sum decode (0.5-1.6 ms dev for a failing block),
    /// too much for larger blocks.
    fn by_sum_product(&self, groups: usize) -> bool {
        self.bg == Bg::Two && groups >= 18 && self.bg.kb() * self.z <= SP_MAX_K
    }

    /// Row groups whose own parity column carries information (at least
    /// the 4 core groups): columns past the last nonzero LLR were not sent.
    fn groups(&self, llr: &[f32]) -> usize {
        let z = self.z;
        let last = (0..self.bg.cols()).rev().find(|&j| llr[j * z..(j + 1) * z].iter().any(|&v| v != 0.0)).unwrap_or(0);
        (last + 1).saturating_sub(self.bg.kb()).clamp(4, self.bg.rows())
    }

    /// One decode in the width `T`, over the first `groups` row groups.
    fn layered<T: Fixed>(
        &self,
        llr: &[f32],
        groups: usize,
        max_iter: usize,
        w: &mut Work<T>,
        hard: &mut Vec<u8>,
        acc: &mut Vec<u8>,
    ) -> Option<(Vec<u8>, usize)> {
        // Check-to-variable scaling, for codes with at least 18 active row
        // groups (base graph 1 rate about 0.58 or lower, base graph 2 about
        // 0.36 or lower): x 0.875 less an offset, MEAN_Q / 8 in base graph
        // 1 and MEAN_Q / 4 in base graph 2; otherwise x 0.75. In offline
        // AWGN sweeps (rue-bler, MCS 0-27, 4 and 52 RBs) the base graph 1
        // form needs 5-11% fewer iterations at an equal or lower BLER. In
        // base graph 2 (rue-bler, MCS 0-4, 3-40 RBs) the larger offset
        // moves the 10% BLER point 0.15-0.3 dB lower than x 0.75 does, with
        // fewer iterations, and it beats x 0.875 less MEAN_Q / 8 and x 0.75
        // less MEAN_Q / 8. At higher rates an offset is too large for the
        // few check rows (base graph 2 MCS 6-12 lose 0.5 dB or more), so
        // both keep x 0.75. In 8 bits x 0.875 leaves magnitudes under 8 as
        // they are, so the low-rate forms are in effect "less 1" and "less
        // 2"; offline they fail fewer 8-bit attempts and run fewer
        // iterations than x 0.75 or x 0.875 with no offset. The shift is a
        // constant of each instance: AVX2 has no variable shift of 8-bit
        // lanes, and a constant one is cheaper for both widths.
        //
        // Lanes (checks updated together, their state in registers over
        // the edges of a row group; Z is padded to a whole number of
        // blocks): in a pinned bench 128 lanes cost 4-13% less per block
        // than 32 at Z of 208 and more, but padding a small Z to 128
        // wastes most of the work (Z = 22: 68 us against 41), so a small Z
        // takes 32.
        let low_rate = groups >= 18;
        let off = match (low_rate, self.bg) {
            (false, _) => T::ZERO,
            (true, Bg::One) => T::quant(T::MEAN_Q / 8.0),
            (true, Bg::Two) => T::quant(T::MEAN_Q / 4.0),
        };
        match (low_rate, self.z < 128) {
            (true, true) => self.layered_by::<T, 3, 32>(llr, groups, max_iter, off, w, hard, acc),
            (true, false) => self.layered_by::<T, 3, 128>(llr, groups, max_iter, off, w, hard, acc),
            (false, true) => self.layered_by::<T, 2, 32>(llr, groups, max_iter, off, w, hard, acc),
            (false, false) => self.layered_by::<T, 2, 128>(llr, groups, max_iter, off, w, hard, acc),
        }
    }

    /// `layered` with check messages `a - (a >> SHIFT) - offset`.
    #[allow(clippy::too_many_arguments)]
    fn layered_by<T: Fixed, const SHIFT: u32, const W: usize>(
        &self,
        llr: &[f32],
        groups: usize,
        max_iter: usize,
        offset: T,
        w: &mut Work<T>,
        hard: &mut Vec<u8>,
        acc: &mut Vec<u8>,
    ) -> Option<(Vec<u8>, usize)> {
        let (z, kb) = (self.z, self.bg.kb());
        let rows = &self.rows[..groups];
        let par = &llr[kb * z..(kb + groups) * z];
        // summed in 8 lanes so it vectorises; the order differs from a
        // plain sum only in the last bits of the scale
        let mut lanes = [0f32; 8];
        let chunks = par.chunks_exact(8);
        let tail: f32 = chunks.remainder().iter().map(|v| v.abs()).sum();
        for c in chunks {
            for (a, v) in lanes.iter_mut().zip(c) {
                *a += v.abs();
            }
        }
        let mean = (lanes.iter().sum::<f32>() + tail) / par.len() as f32;
        let scale = if mean > 0.0 { T::MEAN_Q / mean } else { 1.0 };
        let lim = T::LIM;
        let Work { l, msg, q } = w;
        l.clear();
        // Columns past the active row groups are all zero (`last`), so
        // only the active ones are converted.
        let active = (kb + groups) * z;
        l.extend(llr[..active].iter().map(|&v| T::quant(v * scale)));
        l.resize(llr.len(), T::ZERO);
        // Checks are taken W at a time, a block of W lanes, so each row
        // of an edge is padded to zp; the padding lanes are checks of
        // their own that nothing reads.
        let zp = z.div_ceil(W) * W;
        // check-to-variable messages, row group after row group, edge
        // after edge; zero before the first iteration, so that it takes
        // the variable values as they are (they lie within +-LIM)
        let edges: usize = rows.iter().map(|r| r.len()).sum();
        msg.clear();
        msg.resize(edges * zp, T::ZERO);
        hard.resize(l.len(), 0);
        // per row group: q holds each edge's variable values, rotated to
        // the order of the checks
        let deg_max = self.rows.iter().map(|r| r.len()).max().unwrap_or(0);
        q.resize(deg_max * zp, T::ZERO);
        for it in 1..=max_iter {
            let mut at = 0;
            for row in rows {
                let deg = row.len();
                let m = &mut msg[at * zp..(at + deg) * zp];
                at += deg;
                let q = &mut q[..deg * zp];
                for (e, &(j, p)) in row.iter().enumerate() {
                    let qe = &mut q[e * zp..e * zp + z];
                    let col = &l[j * z..(j + 1) * z];
                    // check r reads variable (r + p) mod z of column j
                    qe[..z - p].copy_from_slice(&col[p..]);
                    qe[z - p..].copy_from_slice(&col[..p]);
                }
                for c in (0..zp).step_by(W) {
                    // per check of the block, kept in registers over the
                    // edges: the two smallest magnitudes and the sign
                    // parity (0 or -1); an edge whose magnitude equals the
                    // smallest takes the second (on a tie the two are
                    // equal, so either is right)
                    let (mut lo, mut hi, mut sg) = ([lim; W], [lim; W], [T::ZERO; W]);
                    for e in 0..deg {
                        let o = e * zp + c;
                        let qe: &[T; W] = q[o..o + W].try_into().unwrap();
                        let me: &[T; W] = m[o..o + W].try_into().unwrap();
                        for k in 0..W {
                            // variable-to-check: the variable less this
                            // check's last message
                            let t = qe[k].sat_sub(me[k]).max(lim.neg());
                            min_track(t, &mut lo[k], &mut hi[k], &mut sg[k]);
                        }
                    }
                    for e in 0..deg {
                        let o = e * zp + c;
                        let qe: &mut [T; W] = (&mut q[o..o + W]).try_into().unwrap();
                        let me: &mut [T; W] = (&mut m[o..o + W]).try_into().unwrap();
                        for k in 0..W {
                            // the same value as in the first pass
                            let t = qe[k].sat_sub(me[k]).max(lim.neg());
                            // a select of values, not of places: one of two
                            // indexed loads would not vectorise
                            let (l1, h1) = (lo[k], hi[k]);
                            let a = if t.abs_w() == l1 { h1 } else { l1 };
                            let mag = a.sub_w(a.shr::<SHIFT>()).sub_w(offset).max(T::ZERO);
                            let neg = sg[k].xor(t.sign()); // 0 or -1: the other edges' sign
                            let mv = mag.xor(neg).sub_w(neg);
                            me[k] = mv;
                            qe[k] = t.sat_add(mv).max(lim.neg());
                        }
                    }
                }
                for (e, &(j, p)) in row.iter().enumerate() {
                    // and back: variable (r + p) mod z of column j from check r
                    let qe = &q[e * zp..e * zp + z];
                    let col = &mut l[j * z..(j + 1) * z];
                    col[p..].copy_from_slice(&qe[..z - p]);
                    col[..p].copy_from_slice(&qe[z - p..]);
                }
            }
            // the active row groups reach no column past their own parity
            for (h, &v) in hard[..(kb + groups) * z].iter_mut().zip(l.iter()) {
                *h = (v < T::ZERO) as u8;
            }
            if self.check_with(hard, groups, acc) {
                return Some((hard[..kb * z].to_vec(), it));
            }
        }
        None
    }

    /// Layered sum-product (belief propagation), in floating point: the
    /// exact check update (Gallager; Kschischang, Frey and Loeliger 2001)
    /// in the form |L_e| = phi(sum over the other edges of phi(|L_i|)),
    /// phi(x) = -ln tanh(x / 2) = ln((1 + e^-x) / (1 - e^-x)), which is
    /// its own inverse, and the sign the product of the other edges'
    /// signs. Unlike min-sum it depends on the LLRs' scale: they must be
    /// log likelihood ratios, ln P(0)/P(1), not values in proportion to
    /// them. The same schedule, lanes and stopping rule as `layered_by`.
    fn sum_product(&self, llr: &[f32], groups: usize, max_iter: usize, w: &mut SpWork) -> Option<(Vec<u8>, usize)> {
        const W: usize = 16;
        let (z, kb) = (self.z, self.bg.kb());
        let rows = &self.rows[..groups];
        let SpWork { l, msg, q, f, hard, acc } = w;
        let active = (kb + groups) * z;
        l.clear();
        l.extend(llr[..active].iter().map(|v| v.clamp(-SP_LIM, SP_LIM)));
        let zp = z.div_ceil(W) * W;
        let edges: usize = rows.iter().map(|r| r.len()).sum();
        msg.clear();
        msg.resize(edges * zp, 0.0);
        hard.resize(active, 0);
        let deg_max = rows.iter().map(|r| r.len()).max().unwrap_or(0);
        q.resize(deg_max * zp, 0.0);
        f.resize(deg_max * W, 0.0);
        for it in 1..=max_iter {
            let mut at = 0;
            for row in rows {
                let deg = row.len();
                let m = &mut msg[at * zp..(at + deg) * zp];
                at += deg;
                let q = &mut q[..deg * zp];
                for (e, &(j, p)) in row.iter().enumerate() {
                    // check r reads variable (r + p) mod z of column j
                    let qe = &mut q[e * zp..e * zp + z];
                    let col = &l[j * z..(j + 1) * z];
                    qe[..z - p].copy_from_slice(&col[p..]);
                    qe[z - p..].copy_from_slice(&col[..p]);
                }
                for c in (0..zp).step_by(W) {
                    // per check of the block: the sum of phi over its
                    // edges and the parity of their signs
                    let (mut sum, mut neg) = ([0f32; W], [false; W]);
                    for e in 0..deg {
                        let o = e * zp + c;
                        let qe: &mut [f32; W] = (&mut q[o..o + W]).try_into().unwrap();
                        let me: &[f32; W] = m[o..o + W].try_into().unwrap();
                        let fe: &mut [f32; W] = (&mut f[e * W..(e + 1) * W]).try_into().unwrap();
                        for k in 0..W {
                            // variable-to-check: the variable less this
                            // check's last message
                            let t = qe[k] - me[k];
                            qe[k] = t;
                            fe[k] = phi(t.abs());
                            sum[k] += fe[k];
                            neg[k] ^= t < 0.0;
                        }
                    }
                    for e in 0..deg {
                        let o = e * zp + c;
                        let qe: &mut [f32; W] = (&mut q[o..o + W]).try_into().unwrap();
                        let me: &mut [f32; W] = (&mut m[o..o + W]).try_into().unwrap();
                        let fe: &[f32; W] = f[e * W..(e + 1) * W].try_into().unwrap();
                        for k in 0..W {
                            let t = qe[k];
                            // the other edges: their phi sum, their sign
                            let mag = phi(sum[k] - fe[k]);
                            let mv = if neg[k] ^ (t < 0.0) { -mag } else { mag };
                            me[k] = mv;
                            qe[k] = (t + mv).clamp(-SP_LIM, SP_LIM);
                        }
                    }
                }
                for (e, &(j, p)) in row.iter().enumerate() {
                    let qe = &q[e * zp..e * zp + z];
                    let col = &mut l[j * z..(j + 1) * z];
                    col[p..].copy_from_slice(&qe[..z - p]);
                    col[..p].copy_from_slice(&qe[z - p..]);
                }
            }
            for (h, &v) in hard.iter_mut().zip(l.iter()) {
                *h = (v < 0.0) as u8;
            }
            if self.check_with(hard, groups, acc) {
                return Some((hard[..kb * z].to_vec(), it));
            }
        }
        None
    }
}

/// The largest K (systematic bits, fillers included) decoded again by
/// sum-product.
const SP_MAX_K: usize = 640;

/// LLR magnitudes are held below this in the sum-product decoder: past it
/// phi is below 2e-13, too small to change a sum of phi.
const SP_LIM: f32 = 30.0;

/// phi(x) = ln((1 + e^-x) / (1 - e^-x)) for x >= 0, to about 2e-6
/// relative, in operations that vectorise (no library call). x is held
/// within [1e-6, SP_LIM]: phi(0) is infinite.
#[inline(always)]
fn phi(x: f32) -> f32 {
    let x = x.clamp(1e-6, SP_LIM);
    let u = exp_neg(x);
    // 1 - e^-x: below 0.25 from its series (to x^5, error below 2e-6
    // relative), where the difference would lose most of its digits
    let series = x * (1.0 - x * (0.5 - x * (1.0 / 6.0 - x * (1.0 / 24.0 - x / 120.0))));
    let v = if x < 0.25 { series } else { 1.0 - u };
    // phi = 2 atanh(u): for u <= 1/3 from its series, as the ratio would
    // be near 1 and keep few digits of its distance from 1
    let large = 2.0 * atanh_series(u);
    if u <= 1.0 / 3.0 {
        large
    } else {
        ln_ge1((2.0 - v) / v)
    }
}

/// atanh(s) for |s| <= 1/3, to the s^11 term (error below 2e-7 relative).
#[inline(always)]
fn atanh_series(s: f32) -> f32 {
    let s2 = s * s;
    s * (1.0 + s2 * (1.0 / 3.0 + s2 * (1.0 / 5.0 + s2 * (1.0 / 7.0 + s2 * (1.0 / 9.0 + s2 / 11.0)))))
}

/// e^-x for x in [0, 88]: 2^v, v = -x log2(e), as 2^n times a degree-9
/// polynomial in the fraction (Taylor series of e^g, g = f ln 2 with f
/// in [0, 1): error below 2e-7 relative).
#[inline(always)]
fn exp_neg(x: f32) -> f32 {
    let v = -x * std::f32::consts::LOG2_E;
    let n = v.floor();
    let g = (v - n) * std::f32::consts::LN_2;
    let p = 1.0
        + g * (1.0
            + g * (0.5
                + g * (1.0 / 6.0
                    + g * (1.0 / 24.0
                        + g * (1.0 / 120.0
                            + g * (1.0 / 720.0 + g * (1.0 / 5040.0 + g * (1.0 / 40320.0 + g / 362880.0))))))));
    p * f32::from_bits(((n as i32 + 127) as u32) << 23)
}

/// ln r for finite r >= 1: the exponent times ln 2, plus ln m for the
/// mantissa m in [1, 2) as 2 atanh(s), s = (m - 1) / (m + 1) <= 1/3, to
/// the s^9 term (error below 1e-6).
#[inline(always)]
fn ln_ge1(r: f32) -> f32 {
    let b = r.to_bits();
    let e = ((b >> 23) as i32 - 127) as f32;
    let m = f32::from_bits((b & 0x007F_FFFF) | 0x3F80_0000);
    e * std::f32::consts::LN_2 + 2.0 * atanh_series((m - 1.0) / (m + 1.0))
}

/// Working memory of the sum-product decoder.
#[derive(Default)]
struct SpWork {
    l: Vec<f32>,
    msg: Vec<f32>,
    q: Vec<f32>,
    f: Vec<f32>,
    hard: Vec<u8>,
    acc: Vec<u8>,
}

/// A fixed-point width of the decoder. Sums saturate, and values stay
/// within +-`LIM` (the most negative value is kept out) so that a
/// magnitude always fits.
trait Fixed: Copy + Ord {
    const ZERO: Self;
    const LIM: Self;
    /// mean |LLR| over the parity columns after scaling
    const MEAN_Q: f32;
    /// a scaled LLR to this width, saturated to +-`LIM`
    fn quant(v: f32) -> Self;
    fn sat_add(self, o: Self) -> Self;
    fn sat_sub(self, o: Self) -> Self;
    fn sub_w(self, o: Self) -> Self;
    fn abs_w(self) -> Self;
    fn neg(self) -> Self;
    fn xor(self, o: Self) -> Self;
    fn shr<const S: u32>(self) -> Self;
    /// 0 or -1
    fn sign(self) -> Self;
}

macro_rules! fixed {
    ($t:ty, $mean_q:expr, $quant:expr) => {
        impl Fixed for $t {
            const ZERO: Self = 0;
            const LIM: Self = <$t>::MAX;
            const MEAN_Q: f32 = $mean_q;
            #[inline(always)]
            fn quant(v: f32) -> Self {
                // The same value as `($quant(v) as $t).max(-MAX)` (NaN to
                // 0, saturating, truncating), in vector instructions: the
                // `as` casts handle NaN and range one value at a time.
                // Clamped and truncated, x is a whole number with
                // |x| < 2^22, so adding 1.5 * 2^23 puts it, exactly, in the
                // low mantissa bits.
                let m = <$t>::MAX as f32;
                let x = $quant(v);
                let x = if x.is_nan() { 0.0 } else { x.clamp(-m, m).trunc() };
                ((x + 12_582_912.0).to_bits() as i32 - 0x4B40_0000) as $t
            }
            #[inline(always)]
            fn sat_add(self, o: Self) -> Self {
                self.saturating_add(o)
            }
            #[inline(always)]
            fn sat_sub(self, o: Self) -> Self {
                self.saturating_sub(o)
            }
            #[inline(always)]
            fn sub_w(self, o: Self) -> Self {
                self.wrapping_sub(o)
            }
            #[inline(always)]
            fn abs_w(self) -> Self {
                self.wrapping_abs()
            }
            #[inline(always)]
            fn neg(self) -> Self {
                self.wrapping_neg()
            }
            #[inline(always)]
            fn xor(self, o: Self) -> Self {
                self ^ o
            }
            #[inline(always)]
            fn shr<const S: u32>(self) -> Self {
                self >> S
            }
            #[inline(always)]
            fn sign(self) -> Self {
                self >> (<$t>::BITS - 1)
            }
        }
    };
}

// 16 bits: `as` truncates (a vector instruction, where round() is a call
// per value); with a mean of 512 the lost fraction does not matter.
fixed!(i16, 512.0, |v: f32| v);
// 8 bits: a mean of 6 leaves room above the mean before the sums saturate
// at 127, which in offline sweeps gave the smallest loss (about 0.15 dB
// against 16 bits, before the fallback); at that scale truncation would
// bias every value towards 0, so values are rounded (half away from 0).
fixed!(i8, 6.0, |v: f32| v + 0.5f32.copysign(v));

/// Working memory of one width of the decoder.
#[derive(Default)]
struct Work<T> {
    l: Vec<T>,
    msg: Vec<T>,
    q: Vec<T>,
}

/// Working memory of `Code::decode_with`, and the state of its choice
/// of decoder; keep one per decoding thread.
#[derive(Default)]
pub struct Scratch {
    w8: Work<i8>,
    w16: Work<i16>,
    sp: SpWork,
    hard: Vec<u8>,
    acc: Vec<u8>,
    pick: Pick,
    /// what the decodes did, for benchmarks and logs
    pub counts: Counts,
}

/// Decodes by path since the `Scratch` was made.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counts {
    /// blocks that tried the 8-bit decoder first
    pub tried8: u64,
    /// of those, blocks it did not decode (decoded again in 16 bits)
    pub failed8: u64,
    /// of the failures, blocks whose syndrome cleared but whose CRC did not
    pub wrong8: u64,
    /// blocks that went straight to the 16-bit decoder
    pub skipped8: u64,
    /// blocks the 16-bit decoder did not decode that went on to sum-product
    pub sp: u64,
    /// of those, blocks sum-product did not decode either
    pub sp_failed: u64,
    /// iterations run, both widths (`max_iter` for each failed attempt)
    pub iters: u64,
}

/// Whether a block tries the 8-bit decoder first: a running failure rate
/// of the 8-bit decoder over recent blocks of one shape (base graph, Z,
/// active row groups, so in effect one MCS and allocation). The rates of
/// the last `SHAPES` shapes are kept, so blocks of mixed shapes on one
/// thread (the MCS changing slot to slot, system information between
/// user data) each keep their own; a new shape takes the place of the
/// one used least recently and starts afresh.
///
/// The 8-bit pass costs about 0.7 of a 16-bit one per iteration (dev
/// bench, pinned). A block it decodes saves about 0.3 of its iterations;
/// a block it cannot decode wastes all `max_iter` of them. With about 7
/// iterations on a good block and 25 on a failure, trying first pays
/// while fewer than about 1 block in 9 fails, so the attempt is skipped
/// above 1 in 8. Only 8-bit outcomes count: near the highest MCS the
/// 8-bit decoder fails far more often than the 16-bit one, so a 16-bit
/// success says little about it. While skipping, 1 block in 16 still
/// tries it, so that the rate follows the channel back up (after a long
/// run of failures, about 500 blocks of a shape).
#[derive(Default)]
struct Pick {
    slots: [PickSlot; Pick::SHAPES],
    /// the slot of the last `try8`, which `note` updates
    cur: usize,
    /// use counter, for the least recently used slot
    clock: u32,
}

#[derive(Default, Clone, Copy)]
struct PickSlot {
    shape: Option<(Bg, usize, usize)>,
    /// failure rate, 1 << 12 = every block
    fail: u16,
    /// blocks skipped since the last 8-bit attempt
    skipped: u8,
    /// `Pick::clock` at the last use
    used: u32,
}

impl Pick {
    const SHAPES: usize = 4;
    const ONE: i32 = 1 << 12;
    /// weight of the newest outcome: 1/16
    const SHIFT: u32 = 4;
    const SKIP_ABOVE: u16 = (Self::ONE / 8) as u16;
    const PROBE: u8 = 16;

    fn try8(&mut self, shape: (Bg, usize, usize)) -> bool {
        self.clock = self.clock.wrapping_add(1);
        self.cur = match self.slots.iter().position(|t| t.shape == Some(shape)) {
            Some(i) => i,
            None => {
                let i = (0..Self::SHAPES).min_by_key(|&i| self.slots[i].used).unwrap_or(0);
                self.slots[i] = PickSlot { shape: Some(shape), ..PickSlot::default() };
                i
            }
        };
        let t = &mut self.slots[self.cur];
        t.used = self.clock;
        if t.fail <= Self::SKIP_ABOVE {
            return true;
        }
        t.skipped += 1;
        if t.skipped == Self::PROBE {
            t.skipped = 0;
            return true;
        }
        false
    }

    /// The outcome of an 8-bit attempt, for the shape of the last `try8`.
    fn note(&mut self, failed: bool) {
        let t = &mut self.slots[self.cur];
        let f = t.fail as i32;
        let x = if failed { Self::ONE } else { 0 };
        t.fail = (f + ((x - f) >> Self::SHIFT)) as u16;
    }

    #[cfg(test)]
    fn fail(&self) -> u16 {
        self.slots[self.cur].fail
    }
}

/// One edge into a check's running state: the two smallest magnitudes
/// and the sign parity (0 or -1).
#[inline(always)]
fn min_track<T: Fixed>(t: T, lo: &mut T, hi: &mut T, sg: &mut T) {
    let a = t.abs_w();
    *hi = (*hi).min(a.max(*lo));
    *lo = (*lo).min(a);
    *sg = sg.xor(t.sign());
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
    /// The vector form of `quant` gives what the plain casts give.
    #[test]
    fn quant_matches_the_casts() {
        let mut vals = vec![
            0.0f32,
            -0.0,
            0.5,
            -0.5,
            0.49999997,
            -0.49999997,
            1.5,
            -1.5,
            126.5,
            -126.5,
            127.0,
            -127.0,
            127.5,
            -127.5,
            128.0,
            -128.0,
            -128.5,
            1e9,
            -1e9,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NAN,
            32766.5,
            32767.0,
            -32767.5,
            -32768.0,
            -32769.0,
            40000.0,
            1e-30,
            -1e-30,
        ];
        let mut x = 0x1234_5678u32;
        for _ in 0..200_000 {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            vals.push((x as f32 / u32::MAX as f32 - 0.5) * 80_000.0);
            vals.push((x as f32 / u32::MAX as f32 - 0.5) * 300.0);
        }
        for &v in &vals {
            assert_eq!(<i8 as Fixed>::quant(v), ((v + 0.5f32.copysign(v)) as i8).max(-i8::MAX), "i8 {v}");
            assert_eq!(<i16 as Fixed>::quant(v), (v as i16).max(-i16::MAX), "i16 {v}");
        }
    }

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

    /// Gaussian noise of deviation `sigma`, Box-Muller over xorshift.
    fn gauss(n: usize, sigma: f32, seed: u64) -> Vec<f32> {
        let mut s = seed;
        let mut u = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            ((s >> 11) as f64 + 0.5) / (1u64 << 53) as f64
        };
        (0..n)
            .map(|_| {
                let (a, b) = (u(), u());
                ((-2.0 * a.ln()).sqrt() * (std::f64::consts::TAU * b).cos()) as f32 * sigma
            })
            .collect()
    }

    /// An 8-bit codeword that fails the caller's check is decoded again
    /// in 16 bits and counted as a failure of the 8-bit path; the
    /// iteration count covers both decodes.
    #[test]
    fn wrong_8_bit_codeword_gets_the_16_bit_decode() {
        let (bg, z) = (Bg::Two, 64);
        let code = Code::new(bg, z);
        let c = bits(bg.kb() * z, 5);
        let d = code.encode(&c);
        let mut l = vec![0f32; code.n_vars()];
        for k in 2 * z..code.n_vars() {
            l[k] = if d[k - 2 * z] == 0 { 4.0 } else { -4.0 };
        }
        let mut sc = Scratch::default();
        let (b, it) = code.decode_checked(&l, 25, &mut sc, |_| true).expect("clean block");
        assert_eq!(b, c);
        assert_eq!((sc.counts.tried8, sc.counts.failed8, sc.counts.wrong8), (1, 0, 0));
        assert_eq!(sc.counts.iters, it as u64);
        let mut sc = Scratch::default();
        let (b, it16) = code.decode_checked(&l, 25, &mut sc, |_| false).expect("16-bit result, unchecked");
        assert_eq!(b, c);
        assert_eq!((sc.counts.tried8, sc.counts.failed8, sc.counts.wrong8), (1, 1, 1));
        assert_eq!(sc.counts.iters, (it + it16) as u64);
    }

    /// The 8-bit first path decodes every block the 16-bit decoder alone
    /// decodes, to the same bits, near and below the waterfall where the
    /// 8-bit decoder fails often and the fallback runs.
    #[test]
    fn fallback_decodes_what_16_bit_decodes() {
        let mut tried = 0;
        for (bg, z, rate_cols) in [(Bg::One, 96, 44), (Bg::Two, 64, 20)] {
            let code = Code::new(bg, z);
            let c = bits(bg.kb() * z, 21);
            let d = code.encode(&c);
            let sent = rate_cols * z; // the 2Z punctured, then E bits
            let mut sc = Scratch::default();
            let mut w = Work::<i16>::default();
            let (mut hard, mut acc) = (vec![], vec![]);
            for (i, sigma) in
                [0.80f32, 0.85, 0.90, 0.95].into_iter().flat_map(|s| std::iter::repeat_n(s, 12)).enumerate()
            {
                let nz = gauss(sent, sigma, 1000 + i as u64);
                let mut l = vec![0f32; code.n_vars()];
                for k in 2 * z..sent {
                    let x = if d[k - 2 * z] == 0 { 1.0 } else { -1.0 };
                    l[k] = 2.0 * (x + nz[k]) / (sigma * sigma);
                }
                let r16 = code.layered(&l, code.groups(&l), 25, &mut w, &mut hard, &mut acc);
                let r = code.decode_with(&l, 25, &mut sc);
                if let Some((b, _)) = &r16 {
                    assert_eq!(r.as_ref().map(|x| &x.0), Some(b), "{bg:?} sigma {sigma} block {i}");
                }
                if let Some((b, _)) = &r {
                    assert_eq!(b, &c, "{bg:?} sigma {sigma} block {i}");
                }
            }
            assert!(sc.counts.failed8 > 0 && sc.counts.failed8 < sc.counts.tried8, "{bg:?} {:?}", sc.counts);
            tried += sc.counts.tried8;
        }
        assert!(tried > 0);
    }

    /// The 8-bit attempt stops after a run of failures, is probed 1
    /// block in 16 meanwhile, comes back once probes decode, every new
    /// shape starts with it, and shapes taking turns keep their own rates.
    #[test]
    fn pick_skips_while_blocks_fail() {
        let (a, b) = ((Bg::One, 384, 30), (Bg::One, 384, 20));
        let mut p = Pick::default();
        assert!(p.try8(a));
        p.note(true);
        assert!(p.try8(a), "one failure in a fresh shape keeps trying");
        p.note(true);
        assert!(p.try8(a), "two too");
        p.note(true);
        // skipping now; count the probes over 160 blocks, all failing
        let tries = (0..160)
            .filter(|_| {
                p.try8(a) && {
                    p.note(true);
                    true
                }
            })
            .count();
        assert_eq!(tries, 10);
        assert!(p.try8(b), "another shape starts afresh");
        for _ in 0..30 {
            p.note(true);
        }
        // probes that decode bring it back
        let mut n = 0;
        while n < 1000 {
            n += 1;
            if p.try8(b) {
                p.note(false);
                if p.fail() <= Pick::SKIP_ABOVE {
                    break;
                }
            }
        }
        assert!((300..=700).contains(&n), "{n} blocks to come back");
        // shapes taking turns keep their own rates: `a` is still skipped
        // (mostly) after `b` came back, and up to 4 shapes are kept
        let c = (Bg::Two, 96, 10);
        let tries_a = (0..32)
            .filter(|_| {
                let t = p.try8(a);
                p.try8(b);
                p.try8(c);
                t
            })
            .count();
        assert!(tries_a <= 3, "{tries_a} tries of a failing shape among others");
        let mut p = Pick::default();
        for _ in 0..3 {
            assert!(p.try8(a));
            p.note(true);
        }
        assert!(!p.try8(a), "a is skipped");
        for s in [b, c, (Bg::Two, 96, 12)] {
            assert!(p.try8(s));
        }
        assert!(!p.try8(a), "4 shapes in turn: a keeps its rate");
        p.try8((Bg::Two, 96, 14));
        p.try8(b);
        p.try8(c);
        p.try8((Bg::Two, 96, 12));
        assert!(p.try8(a), "used least recently, a was put out and starts afresh");
        // a failure rate of 1 in 20 never stops it
        let mut p = Pick::default();
        for i in 0..1000 {
            assert!(p.try8(a), "block {i}");
            p.note(i % 20 == 0);
        }
    }

    #[test]
    fn phi_matches_the_library_and_is_its_own_inverse() {
        let mut x = 1e-5f64;
        while x < 30.0 {
            let want = ((1.0 + (-x).exp()) / (1.0 - (-x).exp())).ln();
            let got = phi(x as f32) as f64;
            assert!((got - want).abs() <= 4e-6 * want + 1e-12, "phi({x}) = {got}, want {want}");
            if (0.01..10.0).contains(&x) {
                let back = phi(phi(x as f32)) as f64;
                assert!((back - x).abs() < 1e-4 * x + 1e-6, "phi(phi({x})) = {back}");
            }
            x *= 1.07;
        }
        assert!(phi(0.0).is_finite() && phi(1e9) >= 0.0);
    }

    /// At a low-rate base graph 2 code near its threshold, sum-product
    /// decodes more blocks than min-sum, and the decoder runs it on the
    /// blocks min-sum leaves, so it loses none that either decodes.
    #[test]
    fn sum_product_decodes_blocks_min_sum_leaves() {
        let (bg, z) = (Bg::Two, 18);
        let code = Code::new(bg, z);
        let k_prime = 104;
        // QPSK Es/N0 -5.5 dB, one real dimension per bit: LLR = 2 y / s^2
        let var = 10f32.powf(0.55);
        let (mut ms_fail, mut sp_fail, mut both_fail) = (0, 0, 0);
        let mut s = Scratch::default();
        let trials = 200u32;
        for t in 0..trials {
            let mut c = bits(k_prime, 1000 + t);
            c.resize(bg.kb() * z, NULL);
            let d = code.encode(&c);
            let noise = gauss(d.len(), var.sqrt(), 7 + t as u64);
            // the 2Z punctured bits first, at 0; d covers the rest
            let mut llr = vec![0f32; 2 * z];
            llr.extend(d.iter().zip(&noise).map(|(&b, &n)| 2.0 * (1.0 - 2.0 * (b == 1) as u8 as f32 + n) / var));
            assert_eq!(llr.len(), code.n_vars());
            llr[k_prime..bg.kb() * z].fill(1e6);
            let groups = code.groups(&llr);
            assert!(code.by_sum_product(groups));
            let right = |r: Option<(Vec<u8>, usize)>| r.is_some_and(|(b, _)| b[..k_prime] == c[..k_prime]);
            let (mut hard, mut acc) = (vec![], vec![]);
            let ms = right(code.layered(&llr, groups, 25, &mut Work::<i16>::default(), &mut hard, &mut acc));
            let sp = right(code.sum_product(&llr, groups, 25, &mut SpWork::default()));
            let both = right(code.decode_with(&llr, 25, &mut s));
            ms_fail += !ms as u32;
            sp_fail += !sp as u32;
            both_fail += !both as u32;
            assert!(both || !(ms || sp), "trial {t}: one decoder decodes it, the pair does not");
        }
        assert!(sp_fail + 10 < ms_fail, "sum-product {sp_fail} failures, min-sum {ms_fail}");
        assert!(both_fail <= sp_fail);
        assert!(s.counts.sp > 0 && s.counts.sp_failed == both_fail as u64);
    }
}
