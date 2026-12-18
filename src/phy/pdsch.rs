// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! PDSCH receive for one layer, DM-RS configuration type 1, mapping type A:
//! - TS 38.214 V15.16.0 §5.1.2.1.1 (Table 5.1.2.1.1-2, default TDRA A), §5.1.3.1
//!   (Table 5.1.3.1-1, MCS table 1) and §5.1.3.2 (TBS).
//! - TS 38.211 V15.10.0 §5.1 (modulation), §7.3.1.1 (scrambling), §7.3.1.5/6
//!   (mapping, non-interleaved VRB to PRB), §7.4.1.1 (DM-RS, Table 7.4.1.1.2-3).
//! - TS 38.212 V15.13.0 §5.1 (CRC), §5.2.2 (segmentation), §5.4.2 (rate
//!   matching), §7.2 (DL-SCH).
//!
//! The channel estimator and demapper (max-log, piecewise linear) are own code.

use super::cplx::C32;
use super::crc::{self, CRC16, CRC24A, CRC24B};
use super::csirs::ReSkip;
use super::ldpc::{self, NULL};
use super::ofdm::{upconv_comp, Demod};
use super::pdcch::dmrs_seq;
use super::seq::{gold, gold_words};
use super::tables::{MCS_TABLE1, TBS_TABLE};
use super::uci;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

/// One TDRA row as it applies to the cell's dmrs-TypeA-Position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tdra {
    pub k0: u8,
    pub s: usize,
    pub l: usize,
}

/// Default TDRA table A, normal CP, mapping type A rows only (type B uses
/// another DM-RS rule this receiver does not implement). `row` is the
/// DCI's 0-based field value; `type_a_pos` is 2 or 3.
pub fn default_a(row: u8, type_a_pos: u8) -> Option<Tdra> {
    // (row index, S and L for pos2, S and L for pos3); rows 6-11, 15, 16 are type B
    const A: [(u8, usize, usize, usize, usize); 8] = [
        (1, 2, 12, 3, 11),
        (2, 2, 10, 3, 9),
        (3, 2, 9, 3, 8),
        (4, 2, 7, 3, 6),
        (5, 2, 5, 3, 4),
        (12, 1, 13, 1, 13),
        (13, 1, 6, 1, 6),
        (14, 2, 4, 2, 4),
    ];
    let &(_, s2, l2, s3, l3) = A.iter().find(|r| r.0 == row + 1)?;
    match type_a_pos {
        2 => Some(Tdra { k0: 0, s: s2, l: l2 }),
        3 => Some(Tdra { k0: 0, s: s3, l: l3 }),
        _ => None,
    }
}

/// Table 7.4.1.1.2-3, mapping type A, single-symbol DM-RS: the DM-RS
/// symbols for l0 = dmrs-TypeA-Position, l_d = S + L, and the additional
/// position 0..3. l1 = 11 (no lte-CRS-ToMatchAround here).
pub fn dmrs_symbols_type_a(l0: usize, ld: usize, add_pos: u8) -> Vec<usize> {
    let extra: &[usize] = match (add_pos, ld) {
        (_, 0..=7) | (0, _) => &[],
        (1, 8..=9) | (2, 8..=9) | (3, 8..=9) => &[7],
        (1, 10..=12) => &[9],
        (1, _) => &[11],
        (2, 10..=12) | (3, 10..=11) => &[6, 9],
        (2, _) => &[7, 11],
        (_, _) => &[5, 8, 11],
    };
    let mut v = vec![l0];
    v.extend_from_slice(extra);
    v
}

/// (Q_m, R x 1024) from MCS table 1.
pub fn mcs1(i_mcs: u8) -> Option<(usize, usize)> {
    MCS_TABLE1.get(i_mcs as usize).map(|&(q, r)| (q as usize, r as usize))
}

/// TBS of 38.214 §5.1.3.2 for one layer: `n_sym` PDSCH symbols, `n_dmrs`
/// DM-RS REs per PRB (with CDM groups without data counted), overhead
/// n_oh, n_prb PRBs, Q_m and R x 1024.
pub fn tbs(n_sym: usize, n_dmrs: usize, n_oh: usize, n_prb: usize, qm: usize, r1024: usize, layers: usize) -> usize {
    tbs_scaled(n_sym, n_dmrs, n_oh, n_prb, qm, r1024, layers, 1.0)
}

/// The same with the N_info scale S of a DCI 1_0's TB scaling field
/// (P-RNTI and RA-RNTI, 38.214 §5.1.3.2 step 2: N_info = S N_RE R Q_m v).
#[allow(clippy::too_many_arguments)]
pub fn tbs_scaled(
    n_sym: usize,
    n_dmrs: usize,
    n_oh: usize,
    n_prb: usize,
    qm: usize,
    r1024: usize,
    layers: usize,
    scale: f64,
) -> usize {
    let n_re_prime = 12 * n_sym - n_dmrs - n_oh;
    let n_re = n_re_prime.min(156) * n_prb;
    let n_info = scale * n_re as f64 * r1024 as f64 / 1024.0 * qm as f64 * layers as f64;
    let r = r1024 as f64 / 1024.0;
    if n_info <= 3824.0 {
        let n = (n_info.log2().floor() as i32 - 6).max(3);
        let p = 2f64.powi(n);
        let ni = (p * (n_info / p).floor()).max(24.0) as usize;
        TBS_TABLE.iter().map(|&t| t as usize).find(|&t| t >= ni).unwrap_or(3824)
    } else {
        let n = ((n_info - 24.0).log2().floor() as i32) - 5;
        let p = 2f64.powi(n);
        let ni = (p * ((n_info - 24.0) / p).round()).max(3840.0);
        let c = if r <= 0.25 {
            ((ni + 24.0) / 3816.0).ceil()
        } else if ni > 8424.0 {
            ((ni + 24.0) / 8424.0).ceil()
        } else {
            1.0
        };
        (8.0 * c * ((ni + 24.0) / (8.0 * c)).ceil() - 24.0) as usize
    }
}

/// 38.211 §5.1 modulation, Q_m 2, 4 or 6.
pub fn modulate(bits: &[u8], qm: usize) -> Vec<C32> {
    let s = |b: u8| 1.0 - 2.0 * b as f32;
    bits.chunks(qm)
        .map(|b| match qm {
            2 => C32::new(s(b[0]), s(b[1])).scale(std::f32::consts::FRAC_1_SQRT_2),
            4 => C32::new(s(b[0]) * (2.0 - s(b[2])), s(b[1]) * (2.0 - s(b[3]))).scale(1.0 / 10f32.sqrt()),
            6 => C32::new(s(b[0]) * (4.0 - s(b[2]) * (2.0 - s(b[4]))), s(b[1]) * (4.0 - s(b[3]) * (2.0 - s(b[5]))))
                .scale(1.0 / 42f32.sqrt()),
            _ => panic!("Q_m {qm}"),
        })
        .collect()
}

/// Max-log LLRs (positive = 0) of an equalised symbol `z` with weight `w`.
fn demap(z: C32, w: f32, qm: usize, out: &mut Vec<f32>) {
    match qm {
        2 => {
            out.push(w * z.re);
            out.push(w * z.im);
        }
        4 => {
            let (x, y) = (z.re * 10f32.sqrt(), z.im * 10f32.sqrt());
            out.extend_from_slice(&[w * x, w * y, w * (2.0 - x.abs()), w * (2.0 - y.abs())]);
        }
        6 => {
            let (x, y) = (z.re * 42f32.sqrt(), z.im * 42f32.sqrt());
            let (x2, y2) = (4.0 - x.abs(), 4.0 - y.abs());
            out.extend_from_slice(&[w * x, w * y, w * x2, w * y2, w * (2.0 - x2.abs()), w * (2.0 - y2.abs())]);
        }
        _ => panic!("Q_m {qm}"),
    }
}

/// A PDSCH allocation in one slot.
#[derive(Clone, Debug)]
pub struct Alloc {
    /// subcarrier 0 of the DM-RS reference point (CORESET#0 RB 0 for
    /// SI-RNTI in Type0 CSS), as an offset from DC
    pub k_ref: i32,
    /// first PRB and number of PRBs, relative to `k_ref` (for DCI 1_0 in
    /// CSS, CORESET#0 RB 0: TS 38.214 §5.1.2.2.2)
    pub rb_start: usize,
    pub n_rb: usize,
    pub s: usize,
    pub l: usize,
    pub dmrs: Vec<usize>,
    pub slot: usize,
    pub n_id: u16,
    pub n_rnti: u16,
    pub qm: usize,
    /// carrier frequency f0 in Hz for the §5.4 phase term; 0 = none
    pub f0_hz: u64,
    /// RBs from the DM-RS sequence reference point to `k_ref`: 0 for SI-RNTI
    /// in Type0 CSS, else the CRB of `k_ref` (TS 38.211 §7.4.1.1.2: the
    /// reference point is then subcarrier 0 of CRB 0)
    pub dmrs_rb0: usize,
    /// REs not available for PDSCH (CSI-RS, 38.211 §7.3.1.6), CRBs counted
    /// from CRB 0; the CRB of `k_ref` RB 0 is then `dmrs_rb0`
    pub skip: Vec<ReSkip>,
}

impl Alloc {
    /// Symbol l of the allocation, upconversion phase removed.
    fn symbol(&self, demod: &mut Demod, slot: &[C32], l: usize, k0: i32, n: usize) -> Option<Vec<C32>> {
        let mut y = demod.extract(slot, l, k0, n)?;
        if self.f0_hz != 0 {
            let p = upconv_comp(self.f0_hz, l);
            y.iter_mut().for_each(|v| *v *= p);
        }
        Some(y)
    }
    pub(crate) fn is_dmrs(&self, l: usize) -> bool {
        self.dmrs.contains(&l)
    }
    /// Whether subcarrier `k` of the allocation (from its first PRB) in symbol `l` carries data.
    fn is_data(&self, l: usize, k: usize) -> bool {
        let crb = self.dmrs_rb0 + self.rb_start + k / 12;
        !self.skip.iter().any(|r| r.l == l && r.crbs.contains(&crb) && r.mask >> (k % 12) & 1 == 1)
    }
    /// `out[k]`: whether subcarrier `k` of the allocation carries data in
    /// symbol `l` (the same rule as `is_data`, for a whole symbol).
    pub(crate) fn data_mask(&self, l: usize, out: &mut [bool]) {
        out.fill(true);
        let base = self.dmrs_rb0 + self.rb_start;
        for r in self.skip.iter().filter(|r| r.l == l) {
            for (k, d) in out.iter_mut().enumerate() {
                if r.crbs.contains(&(base + k / 12)) && r.mask >> (k % 12) & 1 == 1 {
                    *d = false;
                }
            }
        }
    }
    /// Coded bits G (both CDM groups without data: DM-RS symbols carry none).
    pub fn g(&self) -> usize {
        let n: usize = (self.s..self.s + self.l)
            .filter(|&l| !self.is_dmrs(l))
            .map(|l| {
                let mut m = vec![true; 12 * self.n_rb];
                self.data_mask(l, &mut m);
                m.iter().filter(|&&d| d).count()
            })
            .sum();
        n * self.qm
    }
}

/// β_DMRS for two CDM groups without data (Table 4.1-1 of 38.214: -3 dB).
const BETA_DMRS: f32 = std::f32::consts::SQRT_2;

/// What the receiver measured besides the LLRs.
#[derive(Clone, Copy, Debug, Default)]
pub struct RxStats {
    pub dmrs_corr: f32,
    pub snr_db: f32,
}

/// The soft buffer of one HARQ process: per code block, the LLRs of the
/// LDPC codeword (2Z punctured bits first), summed over the
/// transmissions `n` of one TB.
#[derive(Clone, Debug, Default)]
pub struct Soft {
    pub tbs: usize,
    pub cb: Vec<Vec<f32>>,
    pub n: usize,
}

/// The factor from `demap`'s values to log likelihood ratios, from the
/// DM-RS noise estimate. The estimates are y r* / beta on pilots of unit
/// magnitude, so their noise has variance N0 / beta^2, and the difference
/// of two neighbours (the channel nearly equal on both) has twice that:
/// N0 = beta^2 * noise / pairs, `noise` already halved. For a bit carried
/// at +-d on one axis, LLR = 4 d Re(y h*) / N0 at the nearest points
/// (max-log, TS 38.211 §5.1 constellations): QPSK `demap` gives Re(y h*)
/// with d = 1/sqrt(2); 16QAM and 64QAM give Re(y h*) / d with d =
/// 1/sqrt(10) and 1/sqrt(42), so 4 d^2. N0 is held above 1e-4 of the
/// mean channel power (an SNR of 40 dB), where LLRs are large enough.
fn llr_scale(qm: usize, sig: f32, noise: f32, pairs: usize) -> Option<f32> {
    if pairs == 0 || sig <= 0.0 {
        return None;
    }
    let n0 = (BETA_DMRS * BETA_DMRS * noise / pairs as f32).max(1e-4 * sig / pairs as f32);
    let d2 = match qm {
        2 => return Some(4.0 * std::f32::consts::FRAC_1_SQRT_2 / n0),
        4 => 0.1,
        6 => 1.0 / 42.0,
        _ => return None,
    };
    Some(4.0 * d2 / n0)
}

/// Descrambled LLRs of the allocation (G of them) from one slot of samples.
pub fn receive(demod: &mut Demod, slot: &[C32], a: &Alloc) -> Option<(Vec<f32>, RxStats)> {
    let n_sc = 12 * a.n_rb;
    let k0 = a.k_ref + 12 * a.rb_start as i32;
    // channel at each DM-RS symbol, then linear in time between them
    let (mut coh, mut tot, mut sig, mut noise) = (0f32, 0f32, 0f32, 0f32);
    let mut pairs = 0usize;
    let mut est: Vec<(usize, Vec<(usize, C32)>)> = Vec::new();
    for &l in &a.dmrs {
        let y = a.symbol(demod, slot, l, k0, n_sc)?;
        let r = dmrs_seq(a.n_id, a.slot, l, 2 * (a.dmrs_rb0 + a.rb_start + a.n_rb));
        let mut h = Vec::with_capacity(n_sc / 2);
        let mut acc = C32::ZERO;
        for k in (0..n_sc).step_by(2) {
            let v = y[k].mul_conj(r[(12 * (a.dmrs_rb0 + a.rb_start) + k) / 2]).scale(1.0 / BETA_DMRS);
            acc += v;
            tot += y[k].norm_sqr() / (BETA_DMRS * BETA_DMRS);
            h.push((k, v));
        }
        coh += acc.norm_sqr() / h.len() as f32;
        for w in h.windows(2) {
            sig += w[0].1.norm_sqr();
            noise += (w[1].1 - w[0].1).norm_sqr() / 2.0;
            pairs += 1;
        }
        est.push((l, h));
    }
    // the channel on every subcarrier at each DM-RS symbol, once: one gain
    // per precoding resource block group with a common phase slope
    let rots = rotations(common_slope(&est), n_sc);
    let crb0 = a.dmrs_rb0 + a.rb_start;
    let full: Vec<(usize, Vec<C32>)> = est.iter().map(|(l, h)| (*l, prg_smooth(h, &rots, crb0))).collect();
    let mut llr = Vec::with_capacity(a.qm * n_sc * a.l);
    let mut hs = vec![C32::ZERO; n_sc];
    let mut data = vec![true; n_sc];
    for l in a.s..a.s + a.l {
        if a.is_dmrs(l) {
            continue;
        }
        let y = a.symbol(demod, slot, l, k0, n_sc)?;
        // linear in time between the DM-RS symbols on either side
        let i = full.partition_point(|e| e.0 < l);
        match (i.checked_sub(1).map(|j| &full[j]), full.get(i)) {
            (Some(p), Some(q)) => {
                let t = (l - p.0) as f32 / (q.0 - p.0) as f32;
                for ((h, &u), &v) in hs.iter_mut().zip(&p.1).zip(&q.1) {
                    *h = u.scale(1.0 - t) + v.scale(t);
                }
            }
            (Some(e), None) | (None, Some(e)) => hs.copy_from_slice(&e.1),
            (None, None) => hs.fill(C32::ZERO),
        }
        a.data_mask(l, &mut data);
        for ((&yk, &h), _) in y.iter().zip(&hs).zip(&data).filter(|x| *x.1) {
            let w = h.norm_sqr();
            let z = if w > 0.0 { yk.mul_conj(h).scale(1.0 / w) } else { C32::ZERO };
            demap(z, w, a.qm, &mut llr);
        }
    }
    // one pass: scale to log likelihood ratios (`llr_scale`; without a noise
    // estimate, to a mean |LLR| of 1), and flip the sign where the
    // scrambling bit is 1 (a sign-bit XOR, not a branch, so it vectorises)
    let mean = sum_abs(&llr) / llr.len().max(1) as f32;
    let inv = match llr_scale(a.qm, sig, noise, pairs) {
        Some(c) => c,
        _ if mean > 0.0 => 1.0 / mean,
        _ => 1.0,
    };
    gold_words(scrambling_init(a.n_rnti, a.n_id), llr.len(), |at, c, k| {
        for (i, v) in llr[at..at + k].iter_mut().enumerate() {
            *v = f32::from_bits((*v * inv).to_bits() ^ ((c >> i & 1) << 31));
        }
    });
    let stats = RxStats {
        dmrs_corr: if tot > 0.0 { coh / tot } else { 0.0 },
        // the estimates are already scaled by 1/β, so noise is N/β² in both:
        // (sig - noise) / noise = β² SNR, β² the DM-RS boost over data
        snr_db: super::data_snr_db(sig, noise, 10.0 * (BETA_DMRS * BETA_DMRS).log10()),
    };
    Some((llr, stats))
}

/// RBs per precoding resource block group: the UE may assume one precoder
/// across a PRG (TS 38.214 §5.1.2.3); for DCI 1_0 P'_BWP is 2.
const PRG_RBS: usize = 2;

/// Largest phase step per subcarrier `common_slope` returns: a timing
/// offset of about 265 ns at 30 kHz, the bound the PDCCH receiver's slope
/// search assumes too.
const SLOPE_MAX: f32 = 0.05;

/// Phase step per subcarrier common to the allocation (a timing offset
/// turns the channel at a constant rate over frequency), from the products
/// of pilots one RB apart in every DM-RS symbol (neighbouring pilots, 2
/// subcarriers apart, in a 1-RB allocation). Within SLOPE_MAX one RB turns
/// at most 0.6 rad, far from wrapping, and the wider lag reads the slope
/// several times more precisely than neighbours on a few RBs.
fn common_slope(est: &[(usize, Vec<(usize, C32)>)]) -> f32 {
    let lag = |h: &[(usize, C32)]| if h.len() > 6 { 6 } else { 1 };
    let (mut acc, mut sc) = (C32::ZERO, 0usize);
    for (_, h) in est {
        let d = lag(h).min(h.len().saturating_sub(1)).max(1);
        for (a, b) in h.iter().zip(h.iter().skip(d)) {
            acc += b.1.mul_conj(a.1);
            sc = b.0 - a.0;
        }
    }
    if acc.norm_sqr() > 0.0 && sc > 0 {
        (acc.arg() / sc as f32).clamp(-SLOPE_MAX, SLOPE_MAX)
    } else {
        0.0
    }
}

/// The channel on all `n_sc` subcarriers of one DM-RS symbol from the
/// pilot estimates `h` (`(subcarrier, estimate)`): per PRG, CRBs counted
/// from CRB 0 with `crb0` the CRB of subcarrier 0, the mean of the pilots
/// with the common `slope` taken out, then the slope put back on every
/// subcarrier. A least-squares estimate per RE as noisy as the data
/// costs about 2 dB at the decoder's limit; the PRG mean averages 12 pilots.
fn prg_smooth(h: &[(usize, C32)], rots: &[C32], crb0: usize) -> Vec<C32> {
    let n_sc = rots.len();
    let rot = |k: usize| rots[k];
    let prg = |k: usize| (crb0 + k / 12) / PRG_RBS;
    let mut f = vec![C32::ZERO; n_sc];
    let mut i = 0;
    while i < h.len() {
        let g = prg(h[i].0);
        let j = i + h[i..].iter().take_while(|p| prg(p.0) == g).count();
        let m = h[i..j].iter().fold(C32::ZERO, |a, p| a + p.1 * rot(p.0).conj()).scale(1.0 / (j - i) as f32);
        let first = h[i].0 - h[i].0 % 12;
        let end = h.get(j).map_or(n_sc, |p| p.0 - p.0 % 12);
        for (k, v) in f.iter_mut().enumerate().take(end).skip(first) {
            *v = m * rot(k);
        }
        i = j;
    }
    f
}

/// `slope` applied to subcarriers 0..n_sc, once per slot.
fn rotations(slope: f32, n_sc: usize) -> Vec<C32> {
    (0..n_sc).map(|k| C32::cis(slope as f64 * k as f64)).collect()
}

/// Sum of |v| in 8 lanes, so the compiler can keep it in vector
/// registers (a single float sum must keep its order and cannot).
fn sum_abs(x: &[f32]) -> f32 {
    let mut acc = [0f32; 8];
    let mut it = x.chunks_exact(8);
    for c in &mut it {
        for (a, v) in acc.iter_mut().zip(c) {
            *a += v.abs();
        }
    }
    acc.iter().sum::<f32>() + it.remainder().iter().map(|v| v.abs()).sum::<f32>()
}

/// 7.3.1.1 scrambling sequence, codeword q = 0.
pub fn scrambling(n_rnti: u16, n_id: u16, len: usize) -> Vec<u8> {
    gold(scrambling_init(n_rnti, n_id), len)
}

/// c_init of the 7.3.1.1 scrambling sequence, codeword q = 0.
fn scrambling_init(n_rnti: u16, n_id: u16) -> u32 {
    ((n_rnti as u32) << 15) + n_id as u32
}

/// The DL-SCH transport channel parameters of one TB.
#[derive(Clone, Copy, Debug)]
pub struct Dlsch {
    pub tbs: usize,
    pub r1024: usize,
    pub qm: usize,
    pub rv: u8,
    /// N_cb limit from LBRM; None = full circular buffer.
    pub n_ref: Option<usize>,
}

impl Dlsch {
    fn crc(&self) -> (u32, usize) {
        if self.tbs > 3824 {
            (CRC24A, 24)
        } else {
            (CRC16, 16)
        }
    }
    pub fn segments(&self) -> ldpc::Segments {
        let bg = ldpc::select_bg(self.tbs, self.r1024 as f64 / 1024.0);
        ldpc::segment(self.tbs + self.crc().1, bg)
    }
    fn e_r(&self, g: usize, c: usize, r: usize) -> usize {
        let per = g / self.qm; // N_L = 1
        if r < c - (per % c) {
            self.qm * (per / c)
        } else {
            self.qm * per.div_ceil(c)
        }
    }
    fn n_cb(&self, s: &ldpc::Segments) -> usize {
        let n = s.bg.n_over_z() * s.z;
        self.n_ref.map_or(n, |r| r.min(n))
    }

    /// Encode a TB of `tbs` bits into G coded bits (tests and loopback).
    pub fn encode(&self, tb: &[u8], g: usize) -> Vec<u8> {
        assert_eq!(tb.len(), self.tbs);
        let (poly, l) = self.crc();
        let mut b = tb.to_vec();
        crc::attach(&mut b, poly, l as u32);
        let s = self.segments();
        let code = ldpc::code(s.bg, s.z);
        let n_cb = self.n_cb(&s);
        let k0 = ldpc::k0(s.bg, self.rv, n_cb, s.z);
        let per = s.k_prime - s.l;
        let mut out = Vec::with_capacity(g);
        for r in 0..s.c {
            let mut c = b[r * per..(r + 1) * per].to_vec();
            if s.c > 1 {
                crc::attach(&mut c, CRC24B, 24);
            }
            c.resize(s.k, NULL);
            let d = code.encode(&c);
            out.extend(ldpc::rate_match(&d, self.e_r(g, s.c, r), k0, n_cb, self.qm));
        }
        out
    }

    /// Decode G LLRs into the TB bits; None when a CRC fails.
    pub fn decode(&self, llr: &[f32], max_iter: usize) -> Option<Vec<u8>> {
        self.decode_soft(llr, max_iter, &mut Soft::default())
    }

    /// `decode` with HARQ soft combining (TS 38.212 §5.4.2.1, TS 38.321
    /// §5.3.2.2): this transmission's LLRs, put back into each code
    /// block's circular buffer from its own k0 (the RV), are added to
    /// `soft`, and the sums are decoded. `soft` starts again when it
    /// holds another TBS or code block layout (a new TB); the caller
    /// clears it when the NDI says new data.
    pub fn decode_soft(&self, llr: &[f32], max_iter: usize, soft: &mut Soft) -> Option<Vec<u8>> {
        let s = self.segments();
        let code = ldpc::code(s.bg, s.z);
        let n_cb = self.n_cb(&s);
        let per = s.k_prime - s.l;
        let nv = code.n_vars();
        // each block's LLRs; a short input decodes nothing and leaves
        // `soft` as it was
        let mut ranges = Vec::with_capacity(s.c);
        let mut at = 0;
        for r in 0..s.c {
            let e = self.e_r(llr.len(), s.c, r);
            llr.get(at..at + e)?;
            ranges.push(at..at + e);
            at += e;
        }
        if soft.tbs != self.tbs || soft.cb.len() != s.c || soft.cb.iter().any(|b| b.len() != nv) {
            // another layout: the buffers are kept, their contents are not
            soft.tbs = self.tbs;
            soft.n = 0;
            soft.cb.resize_with(s.c, Vec::new);
            soft.cb.iter_mut().for_each(|b| b.resize(nv, 0.0));
        }
        let p = CbJob {
            k0: ldpc::k0(s.bg, self.rv, n_cb, s.z),
            n_cb,
            qm: self.qm,
            z: s.z,
            filler: (s.k_prime - 2 * s.z)..(s.k - 2 * s.z),
            fresh: soft.n == 0,
            max_iter,
            k_prime: s.k_prime,
            crc: if s.c > 1 { (CRC24B, 24) } else { (self.crc().0, self.crc().1 as u32) },
        };
        soft.n += 1;
        // the code blocks are independent: block 0 on this thread, the
        // others on the pool's workers, which keep their working memory
        let (tx, rx) = std::sync::mpsc::channel();
        if s.c > 1 {
            let pool = cb_pool(s.c - 1);
            for r in 1..s.c {
                let mut f = pool.spare.lock().unwrap_or_else(|e| e.into_inner()).pop().unwrap_or_default();
                f.clear();
                f.extend_from_slice(&llr[ranges[r].clone()]);
                let job = (r, std::mem::take(&mut soft.cb[r]), f, p.clone(), code.clone(), tx.clone());
                if pool.tx.lock().unwrap_or_else(|e| e.into_inner()).send(job).is_err() {
                    return None;
                }
            }
        }
        drop(tx);
        let first = CB_LOCAL.with(|w| p.run(&mut soft.cb[0], &llr[ranges[0].clone()], &code, &mut w.borrow_mut()));
        let mut blocks: Vec<Option<Vec<u8>>> = vec![None; s.c];
        blocks[0] = first;
        for (r, cb, f, out) in rx.iter() {
            soft.cb[r] = cb;
            blocks[r] = out;
            if let Some(pool) = CB_POOL.get() {
                pool.spare.lock().unwrap_or_else(|e| e.into_inner()).push(f);
            }
        }
        let mut b = Vec::with_capacity(s.c * per);
        for c in blocks {
            b.extend_from_slice(&c?[..per]);
        }
        // one block: `run` checked the transport block's CRC already
        let (poly, l) = self.crc();
        if s.c > 1 && !crc::check(&b, poly, l as u32) {
            return None;
        }
        b.truncate(self.tbs);
        Some(b)
    }
}

/// One code block's part of `decode_soft`.
#[derive(Clone)]
struct CbJob {
    k0: usize,
    n_cb: usize,
    qm: usize,
    z: usize,
    filler: std::ops::Range<usize>,
    /// the soft buffer holds nothing yet (its contents are stale)
    fresh: bool,
    max_iter: usize,
    k_prime: usize,
    /// the CRC over the block's first `k_prime` bits: CRC24B with more
    /// than one block, else the transport block's own (L = 0, so the
    /// block is the whole transport block and its CRC)
    crc: (u32, u32),
}

/// Working memory of one code block's decode.
#[derive(Default)]
struct CbWork {
    ldpc: ldpc::Scratch,
    /// the transmission alone, when it wraps the circular buffer
    once: Vec<f32>,
    /// the sums with the fillers set
    buf: Vec<f32>,
}

impl CbJob {
    /// Adds this transmission's LLRs `f` into the block's soft buffer
    /// `cb` and decodes the sums.
    ///
    /// Same sums, bit for bit, as adding `ldpc::rate_recover`'s output: a
    /// transmission that reaches a position more than once (E above the
    /// buffer) is summed on its own first, then added.
    fn run(&self, cb: &mut [f32], f: &[f32], code: &ldpc::Code, w: &mut CbWork) -> Option<Vec<u8>> {
        let (z, n_cb, filler) = (self.z, self.n_cb, &self.filler);
        if self.fresh {
            cb.fill(0.0);
        }
        let wraps = f.len() > n_cb - filler.len();
        if wraps && !self.fresh {
            w.once.clear();
            w.once.resize(cb.len(), 0.0);
            ldpc::rate_recover_into(f, self.k0, n_cb, self.qm, z, filler.clone(), &mut w.once);
            cb.iter_mut().zip(&w.once).for_each(|(x, y)| *x += y);
        } else {
            ldpc::rate_recover_into(f, self.k0, n_cb, self.qm, z, filler.clone(), cb);
        }
        // the filler bits are known zeros, whatever was summed
        w.buf.clear();
        w.buf.extend_from_slice(cb);
        w.buf[2 * z + filler.start..2 * z + filler.end].fill(1e6);
        let before = w.ldpc.counts;
        let (poly, l) = self.crc;
        let ok = |c: &[u8]| crc::check(&c[..self.k_prime], poly, l);
        let c = code.decode_checked(&w.buf, self.max_iter, &mut w.ldpc, ok);
        let after = w.ldpc.counts;
        let failed8 = after.failed8 - before.failed8;
        // an 8-bit result was checked inside; a 16-bit one is checked here
        let by8 = after.tried8 > before.tried8 && failed8 == 0;
        let c = c.map(|(c, _)| c).filter(|c| by8 || ok(c));
        let st = &CB_STATS;
        st.blocks.fetch_add(1, Relaxed);
        st.iters.fetch_add(after.iters - before.iters, Relaxed);
        st.tried8.fetch_add(after.tried8 - before.tried8, Relaxed);
        st.failed8.fetch_add(failed8, Relaxed);
        st.wrong8.fetch_add(after.wrong8 - before.wrong8, Relaxed);
        st.failed.fetch_add(c.is_none() as u64, Relaxed);
        c
    }
}

/// Code block decodes across all workers, for the receiver's profile.
struct CbStats {
    blocks: AtomicU64,
    iters: AtomicU64,
    tried8: AtomicU64,
    failed8: AtomicU64,
    wrong8: AtomicU64,
    failed: AtomicU64,
}

static CB_STATS: CbStats = CbStats {
    blocks: AtomicU64::new(0),
    iters: AtomicU64::new(0),
    tried8: AtomicU64::new(0),
    failed8: AtomicU64::new(0),
    wrong8: AtomicU64::new(0),
    failed: AtomicU64::new(0),
};

/// LDPC iteration cap of the live receive paths (one decode attempt; HARQ
/// retransmissions add the rest). Env `RUE_MAX_ITER` overrides it for
/// measurement runs.
pub const MAX_ITER: usize = 25;

/// The cap in force: `RUE_MAX_ITER` when set and valid, else [`MAX_ITER`]
/// (an invalid value is reported on stderr once).
pub fn max_iter() -> usize {
    static V: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *V.get_or_init(|| {
        std::env::var("RUE_MAX_ITER")
            .ok()
            .map(|v| match v.parse() {
                Ok(n) if (1..=100).contains(&n) => n,
                _ => {
                    eprintln!("RUE_MAX_ITER={v:?} is not 1..=100; using {MAX_ITER}");
                    MAX_ITER
                }
            })
            .unwrap_or(MAX_ITER)
    })
}

/// Code block counts since the last call, and zero them: blocks decoded,
/// LDPC iterations run (both widths), blocks tried in 8 bits, of those
/// failed in 8 bits, of those a codeword that failed the CRC, blocks
/// failed (both widths, or the CRC).
pub fn take_cb_stats() -> [u64; 6] {
    let st = &CB_STATS;
    [&st.blocks, &st.iters, &st.tried8, &st.failed8, &st.wrong8, &st.failed].map(|a| a.swap(0, Relaxed))
}

/// A block's job: index, soft buffer, LLRs, parameters, code, reply.
type CbMsg = (usize, Vec<f32>, Vec<f32>, CbJob, std::sync::Arc<ldpc::Code>, std::sync::mpsc::Sender<CbDone>);
/// A block's result: index, soft buffer, the LLR buffer to reuse, bits.
type CbDone = (usize, Vec<f32>, Vec<f32>, Option<Vec<u8>>);

/// Code block workers, started once and kept: a thread started per TB
/// costs tens of microseconds before it runs.
struct CbPool {
    tx: Mutex<std::sync::mpsc::Sender<CbMsg>>,
    rx: std::sync::Arc<Mutex<std::sync::mpsc::Receiver<CbMsg>>>,
    workers: Mutex<usize>,
    /// LLR buffers handed back by the workers
    spare: Mutex<Vec<Vec<f32>>>,
}

static CB_POOL: std::sync::OnceLock<CbPool> = std::sync::OnceLock::new();

thread_local! {
    static CB_LOCAL: std::cell::RefCell<CbWork> = std::cell::RefCell::new(CbWork::default());
}

/// The pool, with at least `n` workers, but never more than the cores
/// minus one (the caller's thread decodes too). One pool serves the whole
/// process: blocks queue, so more UEs do not mean more threads.
fn cb_pool(n: usize) -> &'static CbPool {
    let cores = std::thread::available_parallelism().map_or(1, |c| c.get());
    let n = n.min(cores.saturating_sub(1).max(1));
    let pool = CB_POOL.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        CbPool {
            tx: Mutex::new(tx),
            rx: std::sync::Arc::new(Mutex::new(rx)),
            workers: Mutex::new(0),
            spare: Mutex::new(Vec::new()),
        }
    });
    let mut have = pool.workers.lock().unwrap_or_else(|e| e.into_inner());
    while *have < n {
        let rx = pool.rx.clone();
        let spawned = std::thread::Builder::new().name(format!("ldpc{}", *have + 1)).spawn(move || {
            let mut w = CbWork::default();
            loop {
                let msg = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok((r, mut cb, f, job, code, done)) = msg else { return };
                let out = job.run(&mut cb, &f, &code, &mut w);
                let _ = done.send((r, cb, f, out));
            }
        });
        if spawned.is_err() {
            break;
        }
        *have += 1;
    }
    pool
}

/// Resource grid rows (symbols 0..13, subcarriers from `k_ref`, the
/// allocation's span only) of one PDSCH with its DM-RS (tests and loopback).
pub fn synth(a: &Alloc, coded: &[u8]) -> Vec<Vec<C32>> {
    let mut e = coded.to_vec();
    let c = scrambling(a.n_rnti, a.n_id, e.len());
    // TS 38.211 §6.3.1.1: UCI placeholder x becomes 1, y a repeat of the
    // scrambled bit before it (PUSCH with UCI only)
    let mut prev = 0;
    for (b, &c) in e.iter_mut().zip(&c) {
        *b = match *b {
            uci::X => 1,
            uci::Y => prev,
            v => v ^ c,
        };
        prev = *b;
    }
    let mut q = modulate(&e, a.qm).into_iter();
    let width = 12 * (a.rb_start + a.n_rb);
    let mut grid = vec![vec![C32::ZERO; width]; 14];
    for (l, row) in grid.iter_mut().enumerate().take(a.s + a.l).skip(a.s) {
        if a.is_dmrs(l) {
            let r = dmrs_seq(a.n_id, a.slot, l, 2 * (a.dmrs_rb0 + a.rb_start + a.n_rb));
            for k in (12 * a.rb_start..width).step_by(2) {
                row[k] = r[(12 * a.dmrs_rb0 + k) / 2].scale(BETA_DMRS);
            }
        } else {
            for (k, v) in row[12 * a.rb_start..].iter_mut().enumerate() {
                if a.is_data(l, k) {
                    *v = q.next().expect("G symbols");
                }
            }
        }
    }
    if a.f0_hz != 0 {
        for (l, row) in grid.iter_mut().enumerate() {
            let p = upconv_comp(a.f0_hz, l).conj();
            row.iter_mut().for_each(|v| *v *= p);
        }
    }
    grid
}

/// A PDSCH scheduled by DCI 1_0 in a common search space.
pub struct CssArgs<'a> {
    /// the lowest subcarrier of the CORESET that carried the DCI: RBs count from it
    pub k_ref: i32,
    /// CORESET#0's size in RBs, which the RIV is over (38.214 §5.1.2.2.2)
    pub n_riv: usize,
    /// the CRB the DM-RS sequence counts from (0 for SI-RNTI in Type0,
    /// 38.211 §7.4.1.1.2)
    pub dmrs_rb0: usize,
    pub fdra: u32,
    /// the time-domain row: first symbol, length
    pub row: (usize, usize),
    pub mcs: u8,
    pub rv: u8,
    /// the TB scaling factor S (1.0 but for P-RNTI and RA-RNTI)
    pub scale: f64,
    pub rnti: u16,
    pub type_a_pos: u8,
    /// n_s,f
    pub slot: usize,
    pub pci: u16,
    pub f0_hz: u64,
    /// REs a CSI-RS holds
    pub skip: &'a [ReSkip],
}

/// What `css_receive` gives: the LLRs, how to decode them, and where they were.
pub struct CssRx {
    pub llr: Vec<f32>,
    pub st: RxStats,
    pub dl: Dlsch,
    pub rb_start: usize,
    pub n_rb: usize,
}

/// Receive a CSS PDSCH up to its LLRs: the RIV, MCS table 1 (38.214
/// §5.1.3.1), DM-RS type A with dmrs-AdditionalPosition pos2, the default
/// before RRC configures it (38.214 §5.1.6.2), and the TBS (§5.1.3.2).
pub fn css_receive(demod: &mut Demod, x: &[C32], a: &CssArgs) -> Result<CssRx, String> {
    let (rb_start, n_rb) = super::pdcch::riv_decode(a.fdra, a.n_riv).ok_or("fdra")?;
    let (s, l) = a.row;
    let (qm, r1024) = mcs1(a.mcs).ok_or("mcs")?;
    let dmrs = dmrs_symbols_type_a(a.type_a_pos as usize, s + l, 2);
    let tbs = tbs_scaled(l, 12 * dmrs.len(), 0, n_rb, qm, r1024, 1, a.scale);
    let al = Alloc {
        k_ref: a.k_ref,
        rb_start,
        n_rb,
        s,
        l,
        dmrs,
        slot: a.slot,
        n_id: a.pci,
        n_rnti: a.rnti,
        qm,
        f0_hz: a.f0_hz,
        dmrs_rb0: a.dmrs_rb0,
        skip: a.skip.to_vec(),
    };
    let (llr, st) = receive(demod, x, &al).ok_or("slot too short")?;
    Ok(CssRx { llr, st, dl: Dlsch { tbs, r1024, qm, rv: a.rv, n_ref: None }, rb_start, n_rb })
}

/// Bits (MSB first) to bytes; the length must be a multiple of 8.
pub fn to_bytes(bits: &[u8]) -> Vec<u8> {
    bits.chunks(8).map(|c| c.iter().fold(0u8, |a, &b| (a << 1) | b)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::ofdm::modulate_slot;

    #[test]
    fn sib1_tdra_dmrs_tbs() {
        let t = default_a(0, 2).unwrap();
        assert_eq!(t, Tdra { k0: 0, s: 2, l: 12 });
        assert_eq!(dmrs_symbols_type_a(2, t.s + t.l, 2), vec![2, 7, 11]);
        assert_eq!(dmrs_symbols_type_a(2, 12, 2), vec![2, 6, 9]);
        assert_eq!(default_a(5, 2), None, "row 6 is type B");
        let (qm, r) = mcs1(5).unwrap();
        assert_eq!((qm, r), (2, 379));
        // 12 symbols, 3 DM-RS symbols with both CDM groups empty: 36 REs per PRB
        assert_eq!(tbs(12, 36, 0, 8, qm, r, 1), 640);
    }

    #[test]
    fn tbs_large_branch() {
        // N_info > 3824: 52 PRB, 12 symbols, 1 DM-RS symbol, MCS 27 (64QAM, 910)
        let (qm, r) = mcs1(27).unwrap();
        let t = tbs(12, 12, 0, 52, qm, r, 1);
        // N_RE = 132*52 = 6864, N_info = 6864*0.8887*6 = 36599 -> n 10, N'_info 36864, C 5
        assert_eq!(t, 36_896);
    }

    #[test]
    fn modulation_unit_energy() {
        for qm in [2, 4, 6] {
            let n = 1 << qm;
            let bits: Vec<u8> = (0..n).flat_map(|v| (0..qm).map(move |i| ((v >> (qm - 1 - i)) & 1) as u8)).collect();
            let s = modulate(&bits, qm);
            let e = s.iter().map(|v| v.norm_sqr()).sum::<f32>() / n as f32;
            assert!((e - 1.0).abs() < 1e-5, "qm {qm}: {e}");
            let mut l = Vec::new();
            for z in &s {
                demap(*z, 1.0, qm, &mut l);
            }
            let hard: Vec<u8> = l.iter().map(|&v| (v < 0.0) as u8).collect();
            assert_eq!(hard, bits, "qm {qm}");
        }
    }

    #[test]
    fn synthetic_sib1_pdsch_through_ofdm() {
        let a = Alloc {
            k_ref: -300,
            rb_start: 0,
            n_rb: 8,
            s: 2,
            l: 12,
            dmrs: vec![2, 7, 11],
            slot: 1,
            n_id: 1,
            n_rnti: 0xFFFF,
            qm: 2,
            f0_hz: 1_842_500_000,
            dmrs_rb0: 0,
            skip: vec![],
        };
        let d = Dlsch { tbs: 640, r1024: 379, qm: 2, rv: 0, n_ref: None };
        assert_eq!(a.g(), 1728);
        let tb: Vec<u8> = (0..640).map(|i| ((i * 13 + i / 7) % 3 == 0) as u8).collect();
        let coded = d.encode(&tb, a.g());
        let grid = synth(&a, &coded);
        let mut x = modulate_slot(&grid, a.k_ref);
        // a gain and phase the estimator must remove
        let g = C32::cis(0.7).scale(0.3);
        x.iter_mut().for_each(|v| *v *= g);
        let (llr, st) = receive(&mut Demod::new(), &x, &a).unwrap();
        assert!(st.dmrs_corr > 0.99, "{st:?}");
        assert_eq!(d.decode(&llr, 20).expect("CRC"), tb);
        // without the phase term the symbols between DM-RS symbols rotate away
        let n = Alloc { f0_hz: 0, ..a.clone() };
        let (llr, _) = receive(&mut Demod::new(), &x, &n).unwrap();
        assert!(d.decode(&llr, 20).is_none());
        // wrong RNTI: CRC fails
        let b = Alloc { n_rnti: 0x1234, ..a.clone() };
        let (llr, _) = receive(&mut Demod::new(), &x, &b).unwrap();
        assert!(d.decode(&llr, 20).is_none());
    }

    #[test]
    fn dmrs_reference_point_offset() {
        // a non-SI PDSCH in CSS: DM-RS indexed from CRB 0, CORESET#0 at CRB 1
        let a = Alloc {
            k_ref: -300,
            rb_start: 2,
            n_rb: 3,
            s: 1,
            l: 13,
            dmrs: vec![2, 7, 11],
            slot: 7,
            n_id: 1,
            n_rnti: 0x39,
            qm: 2,
            f0_hz: 0,
            dmrs_rb0: 1,
            skip: vec![],
        };
        let d = Dlsch { tbs: 80, r1024: 120, qm: 2, rv: 0, n_ref: None };
        let tb: Vec<u8> = (0..80).map(|i| (i % 3 == 0) as u8).collect();
        let x = modulate_slot(&synth(&a, &d.encode(&tb, a.g())), a.k_ref);
        let (llr, st) = receive(&mut Demod::new(), &x, &a).unwrap();
        assert!(st.dmrs_corr > 0.99, "{st:?}");
        assert_eq!(d.decode(&llr, 20).expect("CRC"), tb);
        let (_, st) = receive(&mut Demod::new(), &x, &Alloc { dmrs_rb0: 0, ..a.clone() }).unwrap();
        assert!(st.dmrs_corr < 0.3, "the SI reference point must not fit: {st:?}");
        // a TRS-like CSI-RS in symbols 4 and 8 over CRBs 2..4 (invented): rate matched around
        let skip = vec![ReSkip { l: 4, mask: 0x222, crbs: 2..4 }, ReSkip { l: 8, mask: 0x222, crbs: 2..4 }];
        let c = Alloc { skip, ..a.clone() };
        assert_eq!(a.g() - c.g(), 2 * 2 * 3, "3 REs x 2 CRBs x 2 symbols");
        let x = modulate_slot(&synth(&c, &d.encode(&tb, c.g())), c.k_ref);
        let (llr, _) = receive(&mut Demod::new(), &x, &c).unwrap();
        assert_eq!(d.decode(&llr, 20).expect("CRC"), tb);
        let (llr, _) = receive(&mut Demod::new(), &x, &a).unwrap();
        assert!(d.decode(&llr[..llr.len().min(c.g())], 20).is_none(), "not rate matched");
    }

    #[test]
    fn multi_block_tb_roundtrip() {
        // 64QAM, 2 code blocks of BG1
        let d = Dlsch { tbs: 10_504, r1024: 772, qm: 6, rv: 0, n_ref: None };
        let s = d.segments();
        assert_eq!((s.bg, s.c), (ldpc::Bg::One, 2));
        let g = 6 * 12 * 11 * 25;
        let tb: Vec<u8> = (0..d.tbs).map(|i| ((i * 31 + i / 5) % 2) as u8).collect();
        let coded = d.encode(&tb, g);
        let llr: Vec<f32> = coded.iter().map(|&b| if b == 0 { 1.0 } else { -1.0 }).collect();
        assert_eq!(d.decode(&llr, 10).unwrap(), tb);
    }

    #[test]
    fn harq_combining_decodes_what_neither_rv_does() {
        // MCS 27 of Table 1 (64QAM, 948/1024) on 25 PRB: the rate the gNB
        // retransmits at. The noise is set so that rv 0 alone fails.
        let tbs = tbs(12, 36, 0, 25, 6, 948, 1);
        let g = 6 * 12 * 9 * 25;
        let tb: Vec<u8> = (0..tbs).map(|i| ((i * 7 + i / 3) % 2) as u8).collect();
        let mut seed = 0x5eedu64;
        let mut gauss = || {
            let mut u = || {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                ((seed >> 11) as f64 + 0.5) / (1u64 << 53) as f64
            };
            let (a, b) = (u(), u());
            ((-2.0 * a.ln()).sqrt() * (2.0 * std::f64::consts::PI * b).cos()) as f32
        };
        let sigma = 0.55;
        let mut tx = |rv: u8| {
            let d = Dlsch { tbs, r1024: 948, qm: 6, rv, n_ref: None };
            let llr: Vec<f32> = d
                .encode(&tb, g)
                .iter()
                .map(|&b| 2.0 * (if b == 0 { 1.0 } else { -1.0 } + sigma * gauss()) / (sigma * sigma))
                .collect();
            (d, llr)
        };
        let (d0, l0) = tx(0);
        let (d2, l2) = tx(2);
        assert!(d0.decode(&l0, 25).is_none(), "rv 0 alone");
        assert!(d2.decode(&l2, 25).is_none(), "rv 2 alone");
        let mut soft = Soft::default();
        assert!(d0.decode_soft(&l0, 25, &mut soft).is_none());
        assert_eq!(d2.decode_soft(&l2, 25, &mut soft).expect("rv 0 + rv 2"), tb);
        assert_eq!(soft.n, 2);
        // another TBS starts the buffer again
        let d = Dlsch { tbs: 10_504, r1024: 772, qm: 6, rv: 0, n_ref: None };
        let tb2: Vec<u8> = (0..d.tbs).map(|i| (i % 3 == 0) as u8).collect();
        let llr: Vec<f32> = d.encode(&tb2, g).iter().map(|&b| if b == 0 { 4.0 } else { -4.0 }).collect();
        assert_eq!(d.decode_soft(&llr, 25, &mut soft).unwrap(), tb2);
        assert_eq!(soft.n, 1);
    }

    #[test]
    fn dmrs_snr_is_the_data_re_snr() {
        // the 3 dB offset: β_DMRS² = 2 for DCI 1_0 (38.214 §5.1.6.2), not taken from the code under test
        assert!((BETA_DMRS * BETA_DMRS - 2.0).abs() < 1e-6);
        // 52 PRB, QPSK, 3 DM-RS symbols with both CDM groups empty (3 dB
        // boost); noise at a known Es/N0 per data RE, as rue-bler adds it
        let a = Alloc {
            k_ref: -312,
            rb_start: 0,
            n_rb: 52,
            s: 2,
            l: 12,
            dmrs: vec![2, 7, 11],
            slot: 3,
            n_id: 1,
            n_rnti: 0x4601,
            qm: 2,
            f0_hz: 0,
            dmrs_rb0: 0,
            skip: vec![],
        };
        let coded: Vec<u8> = (0..a.g()).map(|i| ((i * 13 + i / 7) % 2) as u8).collect();
        let clean = modulate_slot(&synth(&a, &coded), a.k_ref);
        let mut seed = 0x5eed_u64;
        let mut u = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((seed >> 11) as f64 + 0.5) / (1u64 << 53) as f64
        };
        for snr in [-6.0f32, 0.0, 6.0, 15.0] {
            let sd = (10f64.powf(-snr as f64 / 10.0) / 2.0).sqrt();
            let x: Vec<C32> = clean
                .iter()
                .map(|&v| {
                    let (p, q) = (u(), u());
                    let r = (-2.0 * p.ln()).sqrt() * sd;
                    let t = 2.0 * std::f64::consts::PI * q;
                    v + C32::new((r * t.cos()) as f32, (r * t.sin()) as f32)
                })
                .collect();
            let (_, st) = receive(&mut Demod::new(), &x, &a).unwrap();
            // it read 10 log10(1 + 2 SNR): +4.8 dB at 0 dB, +7.8 at -6
            assert!((st.snr_db - snr).abs() < 0.7, "snr {snr}: est {:.2}", st.snr_db);
        }
    }

    /// A channel that is one gain turned at a constant rate over frequency
    /// (a timing offset) comes back on every subcarrier, odd and even, for
    /// PRGs cut at any CRB.
    #[test]
    fn prg_smooth_keeps_a_sloped_channel() {
        let (g, slope) = (C32::new(0.6, -0.3), 0.04f32);
        for (n_sc, crb0) in [(36usize, 0usize), (36, 1), (624, 3)] {
            let h: Vec<(usize, C32)> =
                (0..n_sc).step_by(2).map(|k| (k, g * C32::cis(slope as f64 * k as f64))).collect();
            let s = common_slope(&[(2, h.clone())]);
            assert!((s - slope).abs() < 1e-5, "slope {s}");
            let rots = rotations(s, n_sc);
            let f = prg_smooth(&h, &rots, crb0);
            for (k, v) in f.iter().enumerate() {
                let want = g * C32::cis(slope as f64 * k as f64);
                assert!((*v - want).abs() < 1e-4, "n_sc {n_sc} crb0 {crb0} k {k}: {v:?} vs {want:?}");
            }
        }
    }

    /// Flat channel: each PRG reads the mean of its own pilots, and a PRG
    /// cut short by the allocation's edge (odd `crb0`) holds one RB.
    #[test]
    fn prg_smooth_is_the_prg_mean() {
        let h: Vec<(usize, C32)> = (0..36).step_by(2).map(|k| (k, C32::new((k / 12) as f32, 0.0))).collect();
        let f = prg_smooth(&h, &rotations(0.0, 36), 1);
        // CRBs 1 | 2 3: RB 0 alone, RBs 1 and 2 together
        assert!(f[..12].iter().all(|v| (v.re - 0.0).abs() < 1e-6));
        assert!(f[12..].iter().all(|v| (v.re - 1.5).abs() < 1e-6));
    }

    /// Where `receive` spends its time, part by part, on the same
    /// full-band 64QAM slot as `bench_full_band`: run with
    /// `--ignored --nocapture`.
    #[test]
    #[ignore]
    fn bench_receive_parts() {
        use std::time::Instant;
        let a = Alloc {
            k_ref: -312,
            rb_start: 0,
            n_rb: 52,
            s: 2,
            l: 12,
            dmrs: vec![2, 7, 11],
            slot: 3,
            n_id: 1,
            n_rnti: 0x4601,
            qm: 6,
            f0_hz: 0,
            dmrs_rb0: 0,
            skip: vec![],
        };
        let coded: Vec<u8> = (0..a.g()).map(|i| ((i * 37 + i / 11) % 2) as u8).collect();
        let x = modulate_slot(&synth(&a, &coded), a.k_ref);
        let mut dm = Demod::new();
        let n_sc = 12 * a.n_rb;
        let n = 200u32;
        let us = |t: Instant| t.elapsed().as_secs_f64() * 1e6 / n as f64;
        let t = Instant::now();
        for _ in 0..n {
            receive(&mut dm, &x, &a).unwrap();
        }
        let all = us(t);
        let t = Instant::now();
        for _ in 0..n {
            for l in a.s..a.s + a.l {
                std::hint::black_box(a.symbol(&mut dm, &x, l, a.k_ref, n_sc).unwrap());
            }
        }
        let fft = us(t);
        let t = Instant::now();
        for _ in 0..n {
            for &l in &a.dmrs {
                std::hint::black_box(dmrs_seq(a.n_id, a.slot, l, 2 * a.n_rb));
            }
        }
        let dmrs = us(t);
        let h: Vec<(usize, C32)> = (0..n_sc).step_by(2).map(|k| (k, C32::new(1.0, 0.1 * k as f32))).collect();
        let t = Instant::now();
        for _ in 0..n {
            let rots = rotations(common_slope(&[(2, h.clone())]), n_sc);
            for _ in &a.dmrs {
                std::hint::black_box(prg_smooth(&h, &rots, 0));
            }
        }
        let interp_us = us(t);
        let y = a.symbol(&mut dm, &x, 3, a.k_ref, n_sc).unwrap();
        let hs = vec![C32::new(0.9, 0.2); n_sc];
        let data = vec![true; n_sc];
        let t = Instant::now();
        for _ in 0..n {
            let mut llr = Vec::with_capacity(a.qm * n_sc * a.l);
            for _ in 0..a.l - a.dmrs.len() {
                for ((&yk, &h), _) in y.iter().zip(&hs).zip(&data).filter(|x| *x.1) {
                    let w = h.norm_sqr();
                    let z = if w > 0.0 { yk.mul_conj(h).scale(1.0 / w) } else { C32::ZERO };
                    demap(z, w, a.qm, &mut llr);
                }
            }
            std::hint::black_box(llr);
        }
        let demap_us = us(t);
        let t = Instant::now();
        for _ in 0..n {
            std::hint::black_box(scrambling(a.n_rnti, a.n_id, a.g()));
        }
        let scr = us(t);
        println!(
            "bench receive_us={all:.0} fft_extract_us={fft:.0} dmrs_seq_us={dmrs:.0} interp_us={interp_us:.0} \
             equalise_demap_us={demap_us:.0} scrambling_us={scr:.0}"
        );
    }

    /// Wall time of the DL-SCH chain at the test cell's full band (52 PRB,
    /// 12 symbols, MCS 27): not a check, run with `--ignored --nocapture`.
    #[test]
    #[ignore]
    fn bench_full_band() {
        use std::time::Instant;
        let a = Alloc {
            k_ref: -312,
            rb_start: 0,
            n_rb: 52,
            s: 2,
            l: 12,
            dmrs: vec![2, 7, 11],
            slot: 3,
            n_id: 1,
            n_rnti: 0x4601,
            qm: 6,
            f0_hz: 0,
            dmrs_rb0: 0,
            skip: vec![],
        };
        let (qm, r1024) = mcs1(27).unwrap();
        let tbs = tbs(12, 36, 0, 52, qm, r1024, 1);
        let d = Dlsch { tbs, r1024, qm, rv: 0, n_ref: None };
        let tb: Vec<u8> = (0..tbs).map(|i| ((i * 37 + i / 11) % 2) as u8).collect();
        let n = 50;
        d.encode(&tb, a.g()); // builds the core inverse once
        let t = Instant::now();
        let mut coded = vec![];
        for _ in 0..n {
            coded = d.encode(&tb, a.g());
        }
        let enc = t.elapsed() / n;
        let x = modulate_slot(&synth(&a, &coded), a.k_ref);
        let mut dm = Demod::new();
        let t = Instant::now();
        let mut llr = vec![];
        for _ in 0..n {
            llr = receive(&mut dm, &x, &a).unwrap().0;
        }
        let rx = t.elapsed() / n;
        let t = Instant::now();
        for _ in 0..n {
            assert_eq!(d.decode(&llr, 25).as_ref(), Some(&tb));
        }
        let dec = t.elapsed() / n;
        println!(
            "bench tbs={tbs} c={} encode_us={} receive_us={} decode_us={}",
            d.segments().c,
            enc.as_micros(),
            rx.as_micros(),
            dec.as_micros()
        );
    }

    #[test]
    #[ignore]
    fn bench_decode_parts() {
        use std::time::{Duration, Instant};
        let mcs: u8 = std::env::var("MCS").ok().and_then(|v| v.parse().ok()).unwrap_or(17);
        let snr: f64 = std::env::var("SNR").ok().and_then(|v| v.parse().ok()).unwrap_or(11.0);
        let (qm, r1024) = mcs1(mcs).unwrap();
        let dmrs = dmrs_symbols_type_a(2, 14, 2);
        let n_rb: usize = std::env::var("N_RB").ok().and_then(|v| v.parse().ok()).unwrap_or(52);
        let a = Alloc {
            k_ref: -6 * n_rb as i32,
            rb_start: 0,
            n_rb,
            s: 1,
            l: 13,
            dmrs: dmrs.clone(),
            slot: 3,
            n_id: 1,
            n_rnti: 0x4601,
            qm,
            f0_hz: 0,
            dmrs_rb0: 0,
            skip: vec![],
        };
        let tbs = tbs(13, 36, 0, n_rb, qm, r1024, 1);
        let d = Dlsch { tbs, r1024, qm, rv: 0, n_ref: None };
        let mut seed = 7u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let tb: Vec<u8> = (0..tbs).map(|_| (rnd() & 1) as u8).collect();
        let coded = d.encode(&tb, a.g());
        let x0 = modulate_slot(&synth(&a, &coded), a.k_ref);
        let var = 10f64.powf(-snr / 10.0);
        let mut dm = Demod::new();
        let n = 100;
        let (mut t_seg, mut t_rr, mut t_cl, mut t_dec, mut t_crc, mut t_all) =
            (Duration::ZERO, Duration::ZERO, Duration::ZERO, Duration::ZERO, Duration::ZERO, Duration::ZERO);
        let mut iters = 0usize;
        let mut fails = 0;
        let mut ndi = 0u8;
        let mut t_proc = Duration::ZERO;
        let mut proc_ = crate::mac::harq::DlProc::default();
        let mut t_prep = Duration::ZERO;
        let s = d.segments();
        // kept across TBs, as a decoding thread keeps its own
        let mut sc = ldpc::Scratch::default();
        for _ in 0..n {
            let mut x = x0.clone();
            for v in x.iter_mut() {
                let u1 = ((rnd() >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
                let u2 = ((rnd() >> 11) as f64) / (1u64 << 53) as f64;
                let r = (-2.0 * u1.ln()).sqrt() * (var / 2.0).sqrt();
                *v += C32::new(
                    (r * (std::f64::consts::TAU * u2).cos()) as f32,
                    (r * (std::f64::consts::TAU * u2).sin()) as f32,
                );
            }
            let llr = receive(&mut dm, &x, &a).unwrap().0;
            let t0 = Instant::now();
            let ok = d.decode(&llr, max_iter()).as_ref() == Some(&tb);
            t_all += t0.elapsed();
            ndi ^= 1;
            let t0 = Instant::now();
            std::hint::black_box(proc_.receive(ndi, &d, &llr, max_iter()));
            t_proc += t0.elapsed();
            if !ok {
                fails += 1;
            }
            // serial breakdown
            let t = Instant::now();
            let s2 = d.segments();
            let code = ldpc::code(s2.bg, s2.z);
            let n_cb = d.n_cb(&s2);
            let k0 = ldpc::k0(s2.bg, d.rv, n_cb, s2.z);
            let filler = (s2.k_prime - 2 * s2.z)..(s2.k - 2 * s2.z);
            t_seg += t.elapsed();
            let mut at = 0;
            let mut bufs = vec![];
            let t = Instant::now();
            for r in 0..s2.c {
                let e = d.e_r(llr.len(), s2.c, r);
                bufs.push(ldpc::rate_recover(&llr[at..at + e], k0, n_cb, qm, s2.z, code.n_vars(), filler.clone(), 0.0));
                at += e;
            }
            t_rr += t.elapsed();
            for b in &bufs {
                let t = Instant::now();
                let mut buf = b.clone();
                buf[2 * s2.z + filler.start..2 * s2.z + filler.end].fill(1e6);
                t_cl += t.elapsed();
                let t = Instant::now();
                std::hint::black_box(code.decode_with(&buf, 0, &mut sc));
                t_prep += t.elapsed();
                let t = Instant::now();
                let before = sc.counts.iters;
                let c = code.decode_with(&buf, max_iter(), &mut sc);
                t_dec += t.elapsed();
                // both widths, a failed 8-bit attempt included
                iters += (sc.counts.iters - before) as usize;
                let t = Instant::now();
                if let Some((c, _)) = c {
                    std::hint::black_box(crc::check(&c[..s2.k_prime], CRC24B, 24));
                }
                t_crc += t.elapsed();
            }
        }
        let u = |d: Duration| d.as_secs_f64() * 1e6 / n as f64;
        println!("bench parts mcs={mcs} snr={snr} tbs={tbs} c={} z={} fails={fails} iters_per_cb={:.2} decode_wall_us={:.0} harq_new_tb_us={:.0} | serial: seg_us={:.1} rate_recover_us={:.1} clone_us={:.1} ldpc_us={:.1} cbcrc_us={:.1} prep_us={:.1} | {:?}",
            s.c, s.z, iters as f64 / (n * s.c) as f64, u(t_all), u(t_proc), u(t_seg), u(t_rr), u(t_cl), u(t_dec), u(t_crc), u(t_prep), sc.counts);
    }

    /// The pooled decode sums exactly what the per-block rate_recover sums
    /// did: same soft buffers (==) and same decoded bits, over HARQ
    /// sequences, several blocks, and transmissions that wrap the buffer.
    #[test]
    fn decode_soft_matches_rate_recover_sums() {
        let mut seed = 99u64;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut cases = 0;
        for &(mcs, n_rb, n_ref) in &[
            (0u8, 52usize, None),
            (5, 24, None),
            (9, 52, None),
            (17, 52, None),
            (27, 52, None),
            (17, 52, Some(25344usize)),
            (2, 52, Some(3000)),
            (27, 106, Some(30000)),
        ] {
            let (qm, r1024) = mcs1(mcs).unwrap();
            let tbs = tbs(13, 36, 0, n_rb, qm, r1024, 1);
            for &g_scale in &[1usize, 3] {
                let g = (12 * 12 * n_rb * qm) * g_scale / qm * qm;
                let tb: Vec<u8> = (0..tbs).map(|_| (rnd() & 1) as u8).collect();
                let mut soft = Soft::default();
                let mut old: Vec<Vec<f32>> = vec![];
                let mut old_n = 0;
                for (step, &rv) in [0u8, 2, 3, 1, 0].iter().enumerate() {
                    let d = Dlsch { tbs, r1024, qm, rv, n_ref };
                    let coded = d.encode(&tb, g);
                    let llr: Vec<f32> = coded
                        .iter()
                        .map(|&b| {
                            let n = ((rnd() >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * 6.0;
                            (1.0 - 2.0 * b as f32) * 0.4 + n
                        })
                        .collect();
                    // the old sums
                    let s2 = d.segments();
                    let code = ldpc::code(s2.bg, s2.z);
                    let n_cb = d.n_cb(&s2);
                    let k0 = ldpc::k0(s2.bg, rv, n_cb, s2.z);
                    let filler = (s2.k_prime - 2 * s2.z)..(s2.k - 2 * s2.z);
                    if old_n == 0 {
                        old = vec![vec![0.0; code.n_vars()]; s2.c];
                    }
                    let mut at = 0;
                    for (r, cb) in old.iter_mut().enumerate() {
                        let e = d.e_r(llr.len(), s2.c, r);
                        let buf = ldpc::rate_recover(
                            &llr[at..at + e],
                            k0,
                            n_cb,
                            qm,
                            s2.z,
                            code.n_vars(),
                            filler.clone(),
                            0.0,
                        );
                        cb.iter_mut().zip(&buf).for_each(|(x, y)| *x += y);
                        at += e;
                    }
                    old_n += 1;
                    // the old decode of those sums
                    let want = {
                        let blocks: Vec<Option<Vec<u8>>> = old
                            .iter()
                            .map(|cb| {
                                let mut b = cb.clone();
                                b[2 * s2.z + filler.start..2 * s2.z + filler.end].fill(1e6);
                                code.decode(&b, max_iter())
                                    .map(|(c, _)| c)
                                    .filter(|c| s2.c == 1 || crc::check(&c[..s2.k_prime], CRC24B, 24))
                            })
                            .collect();
                        let per = s2.k_prime - s2.l;
                        let mut b = vec![];
                        let mut ok = true;
                        for c in blocks {
                            match c {
                                Some(c) => b.extend_from_slice(&c[..per]),
                                None => ok = false,
                            }
                        }
                        let (poly, l) = d.crc();
                        (ok && crc::check(&b, poly, l as u32)).then(|| {
                            b.truncate(tbs);
                            b
                        })
                    };
                    let got = d.decode_soft(&llr, 25, &mut soft);
                    assert_eq!(soft.n, old_n);
                    assert_eq!(soft.cb, old, "mcs {mcs} n_rb {n_rb} g {g} step {step}");
                    assert_eq!(got, want, "mcs {mcs} step {step}");
                    cases += 1;
                }
            }
        }
        assert_eq!(cases, 80);
    }
}
