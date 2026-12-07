// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! SS/PBCH block receive, TS 38.211 clauses 7.4.2 (PSS, SSS), 7.4.1.4
//! (PBCH DM-RS), 7.3.3 (PBCH scrambling, QPSK) and 7.4.3.1 (block
//! structure, Table 7.4.3.1-1); candidate positions from TS 38.213 clause
//! 4.1, Case A (15 kHz, L_max = 4 at <= 3 GHz).
//!
//! The SSB is 240 subcarriers by 4 symbols. `k0` is the offset from DC,
//! in subcarriers, of SSB subcarrier 0. All four SSB symbols of Case A
//! have the normal CP, so they are FFT_SIZE + 54 samples apart.

use super::cplx::C32;
use super::fft::Fft;
use super::ofdm::{bin, cp_len, symbol_start, Demod, FFT_SIZE, SLOT_SAMPLES};
use super::pbch;
use super::polar::PolarCode;
use super::seq::{gold, pss, sss};

pub const SSB_SC: usize = 240;
/// PSS and SSS occupy subcarriers 56..=182 of the SSB.
pub const SYNC_K: usize = 56;
pub const SYM_STEP: usize = FFT_SIZE + 54;
/// Case A: first symbols {2, 8} + 14 n, n = 0, 1 (TS 38.213 4.1).
pub const CASE_A_FIRST_SYMBOL: [usize; 4] = [2, 8, 16, 22];
pub const HALF_FRAME: usize = 5 * SLOT_SAMPLES;
pub const FRAME: usize = 10 * SLOT_SAMPLES;
/// Below this DM-RS correlation the PBCH is not decoded. Needed because
/// zero LLRs decode to the all-zero word, whose CRC (zero init) is valid:
/// silence would otherwise "pass".
pub const MIN_DMRS_CORR: f32 = 0.2;

/// k0 from the carrier and SSB ARFCNs (TS 38.104 5.4.2.1: 5 kHz raster
/// below 3 GHz). The SSB reference point is subcarrier 0 of its RB 10,
/// i.e. SSB subcarrier 120 (TS 38.101-1 5.4.3.1); DC is the carrier
/// centre, which the test gNB puts at `dl_arfcn`.
pub fn k0_from_arfcn(dl_arfcn: u32, ssb_arfcn: u32) -> Result<i32, String> {
    let diff_hz = (ssb_arfcn as i64 - dl_arfcn as i64) * 5_000;
    if diff_hz % 15_000 != 0 {
        return Err(format!("SSB is {diff_hz} Hz from DC, not a whole 15 kHz subcarrier"));
    }
    Ok((diff_hz / 15_000) as i32 - 120)
}

/// Offset of the first useful sample of SSB `i`'s first symbol (its PSS)
/// from the start of its half frame.
pub fn pss_offset_in_half_frame(i_ssb: usize) -> usize {
    let s = CASE_A_FIRST_SYMBOL[i_ssb];
    (s / 14) * SLOT_SAMPLES + symbol_start(s % 14)
}

#[derive(Clone, Copy, Debug)]
pub struct PssPeak {
    /// first useful sample of the PSS symbol
    pub pos: usize,
    pub n_id2: u16,
    pub k0: i32,
    /// |corr|^2 / (|x|^2 |p|^2), in 0..1
    pub metric: f32,
}

/// Time-domain PSS replica (one useful symbol, unit energy) at `k0`.
fn pss_replica(fft: &mut Fft, n_id2: u16, k0: i32) -> Vec<C32> {
    let mut g = vec![C32::ZERO; FFT_SIZE];
    for (n, &d) in pss(n_id2).iter().enumerate() {
        g[bin(k0 + (SYNC_K + n) as i32)] = C32::new(d, 0.0);
    }
    fft.inverse(&mut g);
    let e: f32 = g.iter().map(|v| v.norm_sqr()).sum();
    let k = 1.0 / e.sqrt();
    g.iter().map(|v| v.scale(k)).collect()
}

/// Search `x` for PSS at each of `k0s`, by FFT correlation (overlap-save,
/// block 3072). Returns the peaks above `threshold`, at least FFT_SIZE
/// apart (the best one wins), in sample order.
pub fn pss_search(x: &[C32], k0s: &[i32], threshold: f32) -> Vec<PssPeak> {
    const L: usize = 4 * FFT_SIZE;
    const STEP: usize = L - FFT_SIZE + 1;
    let mut fft_l = Fft::new(L).unwrap();
    let mut fft_s = Fft::new(FFT_SIZE).unwrap();
    // conj(FFT_L(replica)) for each hypothesis
    let mut hyps = Vec::new();
    for &k0 in k0s {
        for n_id2 in 0..3u16 {
            let r = pss_replica(&mut fft_s, n_id2, k0);
            let mut p = vec![C32::ZERO; L];
            p[..FFT_SIZE].copy_from_slice(&r);
            fft_l.forward(&mut p);
            hyps.push((n_id2, k0, p.into_iter().map(|v| v.conj()).collect::<Vec<_>>()));
        }
    }
    // prefix sum of |x|^2 for the window energy
    let mut cum = vec![0f64; x.len() + 1];
    for (i, v) in x.iter().enumerate() {
        cum[i + 1] = cum[i] + v.norm_sqr() as f64;
    }
    let n_out = x.len().saturating_sub(FFT_SIZE - 1);
    let mut best = vec![(0f32, 0usize); n_out];
    let (mut blk, mut tmp) = (vec![C32::ZERO; L], vec![C32::ZERO; L]);
    let mut b = 0;
    while b < n_out {
        for (i, v) in blk.iter_mut().enumerate() {
            *v = x.get(b + i).copied().unwrap_or(C32::ZERO);
        }
        fft_l.forward(&mut blk);
        for (h, (_, _, p)) in hyps.iter().enumerate() {
            for i in 0..L {
                tmp[i] = blk[i] * p[i];
            }
            fft_l.inverse(&mut tmp);
            for t in 0..STEP.min(n_out - b) {
                let e = (cum[b + t + FFT_SIZE] - cum[b + t]) as f32;
                if e > 0.0 {
                    let m = tmp[t].norm_sqr() / e;
                    if m > best[b + t].0 {
                        best[b + t] = (m, h);
                    }
                }
            }
        }
        b += STEP;
    }
    // peaks: above threshold and the maximum within +-FFT_SIZE
    let mut peaks = Vec::new();
    let mut t = 0;
    while t < n_out {
        let (m, h) = best[t];
        if m >= threshold {
            let hi = (t + FFT_SIZE).min(n_out);
            let lo = t.saturating_sub(FFT_SIZE);
            if best[lo..hi].iter().all(|&(o, _)| o <= m) {
                let (n_id2, k0, _) = &hyps[h];
                peaks.push(PssPeak { pos: t, n_id2: *n_id2, k0: *k0, metric: m });
                t += FFT_SIZE;
                continue;
            }
        }
        t += 1;
    }
    peaks
}

#[derive(Clone, Debug)]
pub struct Cell {
    pub n_id1: u16,
    pub n_id2: u16,
    pub pci: u16,
    /// best SSS correlation over the second best
    pub sss_ratio: f32,
}

#[derive(Clone, Debug)]
pub struct PbchRx {
    /// i_SSB + 4 n_hf (L_max = 4)
    pub i_ssb_bar: u8,
    /// best DM-RS correlation over the second best hypothesis
    pub dmrs_ratio: f32,
    /// DM-RS SNR estimate, dB
    pub snr_db: f32,
    /// sum_l |sum_m y conj(r)|^2 / sum_l (N_l sum_m |y|^2) for the best
    /// hypothesis: 1 for a clean DM-RS, about 1/N_l for noise, 0 for silence
    pub dmrs_corr: f32,
    pub payload: Option<pbch::Payload>,
}

/// Receives SS/PBCH blocks at known positions.
pub struct SsbRx {
    demod: Demod,
    pub k0: i32,
    code: PolarCode,
    grid: [[C32; SSB_SC]; 4],
}

impl SsbRx {
    pub fn new(k0: i32) -> Self {
        SsbRx { demod: Demod::new(), k0, code: pbch::code(), grid: [[C32::ZERO; SSB_SC]; 4] }
    }

    /// Demodulate the 4 SSB symbols whose PSS starts at `pos`.
    fn load(&mut self, x: &[C32], pos: usize) -> bool {
        for l in 0..4 {
            let Some(y) = self.demod.symbol(x, pos + l * SYM_STEP) else { return false };
            for k in 0..SSB_SC {
                self.grid[l][k] = y[bin(self.k0 + k as i32)];
            }
        }
        true
    }

    /// PSS-based channel at the sync subcarriers, then the SSS search over
    /// all 336 N_ID1 for this N_ID2.
    pub fn detect_cell(&mut self, x: &[C32], pos: usize, n_id2: u16) -> Option<Cell> {
        if !self.load(x, pos) {
            return None;
        }
        let p = pss(n_id2);
        let z: Vec<C32> = (0..127)
            .map(|n| {
                let h = self.grid[0][SYNC_K + n].scale(p[n]);
                self.grid[2][SYNC_K + n].mul_conj(h)
            })
            .collect();
        let (mut best, mut second, mut arg) = (f32::MIN, f32::MIN, 0u16);
        for n_id1 in 0..336u16 {
            let s = sss(n_id1, n_id2);
            let c: f32 = z.iter().zip(s.iter()).map(|(v, &d)| v.re * d).sum();
            if c > best {
                second = best;
                best = c;
                arg = n_id1;
            } else if c > second {
                second = c;
            }
        }
        (best > 0.0).then(|| Cell {
            n_id1: arg,
            n_id2,
            pci: 3 * arg + n_id2,
            sss_ratio: if second > 0.0 { best / second } else { f32::INFINITY },
        })
    }

    /// The PBCH of the SSB at `pos` for cell `pci`: DM-RS hypothesis
    /// search (i_SSB_bar), channel estimate, LLRs, descrambling, decode.
    pub fn decode_pbch(&mut self, x: &[C32], pos: usize, pci: u16) -> Option<PbchRx> {
        if !self.load(x, pos) {
            return None;
        }
        let v = (pci % 4) as usize;
        let dm = dmrs_positions(v);
        // DM-RS hypotheses: c_init = 2^11 (i+1)(floor(N_ID/4)+1) + 2^6 (i+1) + (N_ID mod 4)
        let mut scores = [0f32; 8];
        let mut seqs = Vec::with_capacity(8);
        for (i, sc) in scores.iter_mut().enumerate() {
            let r = dmrs_seq(pci, i as u32);
            // coherent per symbol, then summed in power
            let mut acc = [C32::ZERO; 4];
            for (m, &(l, k)) in dm.iter().enumerate() {
                acc[l] += self.grid[l][k].mul_conj(r[m]);
            }
            *sc = acc.iter().map(|a| a.norm_sqr()).sum();
            seqs.push(r);
        }
        let mut order: Vec<usize> = (0..8).collect();
        order.sort_by(|&a, &b| scores[b].total_cmp(&scores[a]));
        let ib = order[0];
        let mut denom = 0f32;
        for l in 1..4 {
            let ks: Vec<usize> = dm.iter().filter(|&&(dl, _)| dl == l).map(|&(_, k)| k).collect();
            let e: f32 = ks.iter().map(|&k| self.grid[l][k].norm_sqr()).sum();
            denom += ks.len() as f32 * e;
        }
        let dmrs_corr = if denom > 0.0 { scores[ib] / denom } else { 0.0 };
        let dmrs_ratio = if scores[order[1]] > 0.0 { scores[ib] / scores[order[1]] } else { f32::INFINITY };
        if dmrs_corr < MIN_DMRS_CORR {
            return Some(PbchRx { i_ssb_bar: ib as u8, dmrs_ratio, snr_db: f32::NAN, dmrs_corr, payload: None });
        }
        let r = &seqs[ib];
        // channel at the DM-RS, per symbol
        let mut h_dm: [Vec<(usize, C32)>; 4] = Default::default();
        for (m, &(l, k)) in dm.iter().enumerate() {
            h_dm[l].push((k, self.grid[l][k].mul_conj(r[m])));
        }
        // SNR: neighbour differences of the DM-RS channel estimate
        let (mut sig, mut noise, mut nn) = (0f32, 0f32, 0usize);
        for hs in &h_dm[1..] {
            for w in hs.windows(2) {
                if w[1].0 - w[0].0 == 4 {
                    sig += w[0].1.norm_sqr();
                    noise += (w[1].1 - w[0].1).norm_sqr() / 2.0;
                    nn += 1;
                }
            }
        }
        let snr_db = if noise > 0.0 && nn > 0 { 10.0 * (sig / noise).log10() } else { 99.0 };
        // data REs in mapping order (k first, then l), LLRs from y conj(h)
        let mut llr = Vec::with_capacity(pbch::E);
        for (l, hl) in h_dm.iter().enumerate().skip(1) {
            for k in 0..SSB_SC {
                if !pbch_re(l, k) || k % 4 == v {
                    continue;
                }
                let h = interp(hl, k);
                let z = self.grid[l][k].mul_conj(h);
                llr.push(z.re);
                llr.push(z.im);
            }
        }
        debug_assert_eq!(llr.len(), pbch::E);
        // scale to unit mean magnitude (min-sum does not need it; logs do)
        let mean = llr.iter().map(|v| v.abs()).sum::<f32>() / llr.len() as f32;
        if mean > 0.0 {
            llr.iter_mut().for_each(|v| *v /= mean);
        }
        // descramble: c_init = N_ID, offset v_ssb * M_bit, v_ssb = 2 LSBs of i_SSB
        let v_ssb = ib % 4;
        let c = gold(pci as u32, pbch::E * (v_ssb + 1));
        for (i, l) in llr.iter_mut().enumerate() {
            if c[i + v_ssb * pbch::E] == 1 {
                *l = -*l;
            }
        }
        let payload = pbch::decode(&self.code, &llr, pci);
        Some(PbchRx { i_ssb_bar: ib as u8, dmrs_ratio, snr_db, dmrs_corr, payload })
    }
}

/// Whether (l, k) of the SSB carries PBCH or its DM-RS (Table 7.4.3.1-1).
fn pbch_re(l: usize, k: usize) -> bool {
    match l {
        1 | 3 => true,
        2 => !(48..192).contains(&k),
        _ => false,
    }
}

/// DM-RS REs (l, k) in mapping order: k = 0 + v, 4 + v, ...
fn dmrs_positions(v: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(144);
    for l in 1..4 {
        for k in (v..SSB_SC).step_by(4) {
            if pbch_re(l, k) {
                out.push((l, k));
            }
        }
    }
    out
}

/// r(m), m = 0..143, TS 38.211 7.4.1.4.1, for hypothesis i_bar = i_SSB + 4 n_hf.
fn dmrs_seq(pci: u16, i_bar: u32) -> Vec<C32> {
    let n = pci as u32;
    let c_init = (1 << 11) * (i_bar + 1) * (n / 4 + 1) + (1 << 6) * (i_bar + 1) + (n % 4);
    let c = gold(c_init, 288);
    let a = std::f32::consts::FRAC_1_SQRT_2;
    (0..144).map(|m| C32::new(a * (1.0 - 2.0 * c[2 * m] as f32), a * (1.0 - 2.0 * c[2 * m + 1] as f32))).collect()
}

/// Linear interpolation along k between DM-RS at most 4 apart; nearest
/// otherwise (edges, and the gap around the SSS in symbol 2).
pub(crate) fn interp(h: &[(usize, C32)], k: usize) -> C32 {
    let i = h.partition_point(|&(hk, _)| hk < k);
    match (i.checked_sub(1).map(|j| h[j]), h.get(i).copied()) {
        (Some((ka, a)), Some((kb, b))) if kb - ka <= 4 => {
            let t = (k - ka) as f32 / (kb - ka) as f32;
            a.scale(1.0 - t) + b.scale(t)
        }
        (Some((ka, a)), Some((kb, b))) => {
            if k - ka <= kb - k {
                a
            } else {
                b
            }
        }
        (Some((_, a)), None) => a,
        (None, Some((_, b))) => b,
        (None, None) => C32::ZERO,
    }
}

/// Build the time-domain samples of one SSB (4 symbols with CPs) for
/// tests and loopback: PSS, SSS, DM-RS and the PBCH of `payload`.
pub fn synth(pci: u16, i_ssb_bar: u8, payload: &pbch::Payload, k0: i32) -> Vec<C32> {
    let mut grid = [[C32::ZERO; SSB_SC]; 4];
    let (n_id1, n_id2) = (pci / 3, pci % 3);
    for (n, (&p, &s)) in pss(n_id2).iter().zip(sss(n_id1, n_id2).iter()).enumerate() {
        grid[0][SYNC_K + n] = C32::new(p, 0.0);
        grid[2][SYNC_K + n] = C32::new(s, 0.0);
    }
    let v = (pci % 4) as usize;
    let r = dmrs_seq(pci, i_ssb_bar as u32);
    for (m, &(l, k)) in dmrs_positions(v).iter().enumerate() {
        grid[l][k] = r[m];
    }
    let code = pbch::code();
    let mut e = code.encode(&pbch::pack(payload, pci));
    let v_ssb = (i_ssb_bar % 4) as usize;
    let c = gold(pci as u32, pbch::E * (v_ssb + 1));
    for (i, b) in e.iter_mut().enumerate() {
        *b ^= c[i + v_ssb * pbch::E];
    }
    let a = std::f32::consts::FRAC_1_SQRT_2;
    let mut q = e.chunks(2).map(|b| C32::new(a * (1.0 - 2.0 * b[0] as f32), a * (1.0 - 2.0 * b[1] as f32)));
    for (l, row) in grid.iter_mut().enumerate().skip(1) {
        for (k, re) in row.iter_mut().enumerate() {
            if pbch_re(l, k) && k % 4 != v {
                *re = q.next().unwrap();
            }
        }
    }
    let mut fft = Fft::new(FFT_SIZE).unwrap();
    let mut out = Vec::with_capacity(4 * SYM_STEP);
    let cp = cp_len(2);
    for row in &grid {
        let mut t = vec![C32::ZERO; FFT_SIZE];
        for (k, &v) in row.iter().enumerate() {
            t[bin(k0 + k as i32)] = v;
        }
        fft.inverse(&mut t);
        let s = (FFT_SIZE as f32).sqrt();
        t.iter_mut().for_each(|v| *v = v.scale(s));
        out.extend_from_slice(&t[FFT_SIZE - cp..]);
        out.extend_from_slice(&t);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rrc::mib::Mib;

    #[test]
    fn lab_cell_k0_and_offsets() {
        // dl_arfcn 368500, ssb 368410: -450 kHz = -30 subcarriers
        assert_eq!(k0_from_arfcn(368500, 368410).unwrap(), -150);
        assert!(k0_from_arfcn(368500, 368411).is_err());
        assert_eq!(pss_offset_in_half_frame(0), symbol_start(2));
        assert_eq!(pss_offset_in_half_frame(2), SLOT_SAMPLES + symbol_start(2));
        assert_eq!(dmrs_positions(1).len(), 144);
        let data: usize = (1..4).map(|l| (0..240).filter(|&k| pbch_re(l, k) && k % 4 != 3).count()).sum();
        assert_eq!(data * 2, pbch::E);
    }

    fn noise(n: usize, sigma: f32, seed: u64) -> Vec<C32> {
        // Box-Muller on a small LCG: deterministic test noise
        let mut s = seed;
        let mut u = || {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((s >> 11) as f64 + 0.5) / (1u64 << 53) as f64
        };
        (0..n)
            .map(|_| {
                let (a, b) = (u(), u());
                let r = (-2.0 * a.ln()).sqrt() * sigma as f64 / std::f64::consts::SQRT_2;
                let t = 2.0 * std::f64::consts::PI * b;
                C32::new((r * t.cos()) as f32, (r * t.sin()) as f32)
            })
            .collect()
    }

    #[test]
    fn synthetic_ssb_end_to_end() {
        let (pci, k0, i_bar) = (1u16, -150, 5u8);
        let m = Mib {
            sfn_msb6: 0b010110,
            scs30or120: false,
            ssb_subcarrier_offset: 0,
            dmrs_type_a_position: 2,
            coreset0: 6,
            search_space0: 0,
            cell_barred: false,
            intra_freq_reselection_allowed: true,
            spare: 0,
        };
        let sfn = (0b010110 << 4) | 0b1001;
        let p = pbch::Payload { mib: m.encode(), sfn, hrf: 1, k_ssb_msb: 0 };
        let ssb = synth(pci, i_bar, &p, k0);
        // place it 3000 samples into noise, with a gain and a phase
        let mut x = noise(12_000, 0.05, 7);
        let g = C32::cis(0.7).scale(0.3);
        let at = 3000;
        for (i, v) in ssb.iter().enumerate() {
            x[at + i] += *v * g;
        }
        let peaks = pss_search(&x, &[k0 - 1, k0, k0 + 1], 0.2);
        assert_eq!(peaks.len(), 1, "{peaks:?}");
        let pk = peaks[0];
        assert_eq!((pk.pos, pk.n_id2, pk.k0), (at + cp_len(2), 1, k0));
        let mut rx = SsbRx::new(pk.k0);
        let cell = rx.detect_cell(&x, pk.pos, pk.n_id2).unwrap();
        assert_eq!(cell.pci, pci);
        let r = rx.decode_pbch(&x, pk.pos, cell.pci).unwrap();
        assert_eq!(r.i_ssb_bar, i_bar);
        let got = r.payload.expect("CRC");
        assert_eq!(got, p);
        assert_eq!(Mib::decode(&got.mib).unwrap(), m);
        assert!(r.dmrs_corr > 0.8, "{}", r.dmrs_corr);
        // silence and noise must not decode (all-zero word has a valid CRC)
        let zeros = vec![C32::ZERO; 4 * SYM_STEP];
        assert!(rx.decode_pbch(&zeros, 0, pci).unwrap().payload.is_none());
        let n = noise(4 * SYM_STEP, 0.05, 9);
        let rn = rx.decode_pbch(&n, 0, pci).unwrap();
        assert!(rn.payload.is_none() && rn.dmrs_corr < MIN_DMRS_CORR, "{}", rn.dmrs_corr);
    }
}
