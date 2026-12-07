// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! CSI-RS resource elements, for PDSCH rate matching: TS 38.211 V15.10.0
//! §7.4.1.5.3 (Table 7.4.1.5.3-1 locations, the frequencyDomainAllocation
//! bitmap rule, the periodic slot rule). Rows 1, 2 and 4 only.
//! Which CSI-RS a PDSCH skips: 38.211 §7.3.1.6 (periodic NZP CSI-RS, for
//! C-RNTI) and TS 38.214 V15.16.0 §5.1.4 (p-ZP-CSI-RS-ResourceSet).
//! The NZP sequence and its RE mapping, for the CQI's channel measurement:
//! 38.211 §7.4.1.5.2 and §7.4.1.5.3 (m'), TS 38.214 §5.2.2.1.

use std::ops::Range;

use super::cplx::C32;
use super::ofdm::Demod;
use super::seq::gold;

/// One CSI-RS resource as RRC gives it (NZP or ZP alike for rate matching).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsiRs {
    /// row of Table 7.4.1.5.3-1
    pub row: usize,
    /// frequencyDomainAllocation, as sent: the first bit is the highest b_i
    pub bitmap: Vec<bool>,
    pub l0: usize,
    /// density ρ: 1 or 3 (0.5 is not handled)
    pub density: usize,
    pub period: u32,
    pub offset: u32,
    /// freqBand: CRBs (relative to CRB 0)
    pub crbs: Range<usize>,
    /// scramblingID n_ID of an NZP resource (0 for ZP)
    pub n_id: u16,
    /// powerControlOffset of an NZP resource: the PDSCH EPRE over this
    /// resource's EPRE in dB (TS 38.214 §5.2.2.3.1), 0 for ZP
    pub pc_offset_db: i8,
}

/// REs of one symbol a PDSCH must skip: subcarriers `mask` (bit k for
/// subcarrier k of a CRB) in each CRB of `crbs`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReSkip {
    pub l: usize,
    pub mask: u16,
    pub crbs: Range<usize>,
}

impl CsiRs {
    /// k_i of the bitmap rule: the bit numbers set, lowest first, times 1, 1, 4 for rows 1, 2, 4.
    fn ks(&self) -> Vec<usize> {
        let n = self.bitmap.len();
        let mut f: Vec<usize> = (0..n).filter(|&i| self.bitmap[i]).map(|i| n - 1 - i).collect();
        f.sort_unstable();
        let m = if self.row == 4 { 4 } else { 1 };
        f.into_iter().map(|x| m * x).collect()
    }

    /// The REs of this resource in one CRB.
    pub fn res(&self) -> Result<ReSkip, String> {
        let want = match self.row {
            1 => (4, 3),
            2 => (12, 1),
            4 => (3, 1),
            r => return Err(format!("CSI-RS row {r} not handled")),
        };
        if (self.bitmap.len(), self.density) != want {
            return Err(format!("CSI-RS row {} with {} bits, density {}", self.row, self.bitmap.len(), self.density));
        }
        let ks = self.ks();
        let k0 = *ks.first().ok_or("CSI-RS bitmap empty")?;
        let sc: Vec<usize> = match self.row {
            1 => vec![k0, k0 + 4, k0 + 8],
            2 => vec![k0],
            // (k0, l0), (k0 + 2, l0), each with k' = 0, 1
            _ => vec![k0, k0 + 1, k0 + 2, k0 + 3],
        };
        if sc.iter().any(|&k| k > 11) || self.l0 > 13 {
            return Err("CSI-RS outside the RB".into());
        }
        Ok(ReSkip { l: self.l0, mask: sc.iter().fold(0, |m, &k| m | 1 << k), crbs: self.crbs.clone() })
    }

    /// Periodic: present in slot `n` (absolute, μ = 0 counted as 10 n_f + n_s) when (n - offset) mod period = 0.
    pub fn in_slot(&self, n: u32) -> bool {
        self.period > 0 && (n + self.period - self.offset % self.period).is_multiple_of(self.period)
    }
}

impl CsiRs {
    /// r(m), m = 0 .. len, of symbol `l` in slot `n_s` of the frame
    /// (38.211 §7.4.1.5.2: c_init = (2^10 (14 n_s + l + 1)(2 n_ID + 1) + n_ID) mod 2^31).
    pub fn seq(&self, n_s: usize, l: usize, len: usize) -> Vec<C32> {
        let n_id = self.n_id as u64;
        let c_init = (((1u64 << 10) * (14 * n_s as u64 + l as u64 + 1) * (2 * n_id + 1) + n_id) % (1u64 << 31)) as u32;
        let c = gold(c_init, 2 * len);
        let a = std::f32::consts::FRAC_1_SQRT_2;
        (0..len).map(|m| C32::new(a * (1.0 - 2.0 * c[2 * m] as f32), a * (1.0 - 2.0 * c[2 * m + 1] as f32))).collect()
    }

    /// The resource's REs in CRB order: (subcarrier from CRB 0's subcarrier 0, m').
    /// One port: α = ρ, k' = 0, m' = ⌊n α⌋ + ⌊k̄ ρ / 12⌋ (38.211 §7.4.1.5.3).
    fn res_m(&self) -> Result<Vec<(usize, usize)>, String> {
        if self.row == 4 {
            return Err("CSI-RS row 4 (4 ports) not measured".into());
        }
        let x = self.res()?;
        let mut out = Vec::new();
        for n in self.crbs.clone() {
            for kb in (0..12).filter(|k| x.mask >> k & 1 == 1) {
                out.push((12 * n + kb, n * self.density + kb * self.density / 12));
            }
        }
        Ok(out)
    }

    /// Signal and noise sums of this NZP resource in the slot whose samples
    /// start at `slot` (frame slot `n_s`; `point_a` = CRB 0's subcarrier 0
    /// from DC). Same estimate as the PDSCH DM-RS: the channel at each RE,
    /// its power against half the squared difference of neighbours (a flat
    /// channel is assumed between them).
    pub fn sums(&self, demod: &mut Demod, slot: &[C32], point_a: i32, n_s: usize) -> Option<(f32, f32)> {
        let res = self.res_m().ok()?;
        let (&(k_lo, _), &(k_hi, _)) = (res.first()?, res.last()?);
        let y = demod.extract(slot, self.l0, point_a + k_lo as i32, k_hi - k_lo + 1)?;
        let r = self.seq(n_s, self.l0, res.iter().map(|x| x.1).max()? + 1);
        let h: Vec<C32> = res.iter().map(|&(k, m)| y[k - k_lo].mul_conj(r[m])).collect();
        let (mut sig, mut noise) = (0f32, 0f32);
        for w in h.windows(2) {
            sig += w[0].norm_sqr();
            noise += (w[1] - w[0]).norm_sqr() / 2.0;
        }
        (noise > 0.0).then_some((sig, noise))
    }

    /// The SNR of a PDSCH RE from sums of this resource: pilot SNR plus
    /// powerControlOffset (the PDSCH SNR the CQI assumes).
    pub fn snr_of(&self, sig: f32, noise: f32) -> f32 {
        super::data_snr_db(sig, noise, -(self.pc_offset_db as f32))
    }

    /// The SNR in dB of one occasion of this NZP resource, as a PDSCH RE's.
    pub fn snr_db(&self, demod: &mut Demod, slot: &[C32], point_a: i32, n_s: usize) -> Option<f32> {
        self.sums(demod, slot, point_a, n_s).map(|(s, n)| self.snr_of(s, n))
    }
}

/// The CQI's channel measurement over the last `k` occasions of one NZP
/// CSI-RS: the signal and noise sums added linearly, then one SNR. One
/// occasion of a 52-RE resource spreads about ±1.7 dB at 0 dB, enough to
/// flip the CQI near its edges each report. Averaging is allowed when
/// timeRestrictionForChannelMeasurements is notConfigured (TS 38.214
/// §5.2.2.1); with it configured, `k` = 1.
#[derive(Clone, Debug)]
pub struct CsiAvg {
    k: usize,
    sums: std::collections::VecDeque<(f32, f32)>,
}

impl CsiAvg {
    pub fn new(k: usize) -> CsiAvg {
        CsiAvg { k: k.max(1), sums: Default::default() }
    }

    /// Add one occasion's sums; the SNR over the occasions held.
    pub fn push(&mut self, r: &CsiRs, sig: f32, noise: f32) -> f32 {
        if self.sums.len() == self.k {
            self.sums.pop_front();
        }
        self.sums.push_back((sig, noise));
        let (s, n) = self.sums.iter().fold((0.0, 0.0), |a, x| (a.0 + x.0, a.1 + x.1));
        r.snr_of(s, n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bm(s: &str) -> Vec<bool> {
        s.chars().map(|c| c == '1').collect()
    }

    #[test]
    fn rows_and_bitmaps() {
        // invented resources
        let r1 = CsiRs {
            row: 1,
            bitmap: bm("0100"),
            l0: 5,
            density: 3,
            period: 10,
            offset: 3,
            crbs: 0..24,
            n_id: 0,
            pc_offset_db: 0,
        };
        assert_eq!(r1.res().unwrap(), ReSkip { l: 5, mask: (1 << 2) | (1 << 6) | (1 << 10), crbs: 0..24 });
        let r2 = CsiRs { row: 2, bitmap: bm("000000001000"), density: 1, ..r1.clone() };
        assert_eq!(r2.res().unwrap().mask, 1 << 3);
        let r4 = CsiRs { row: 4, bitmap: bm("100"), density: 1, ..r1.clone() };
        assert_eq!(r4.res().unwrap().mask, 0xf00);
        assert!(CsiRs { row: 3, ..r1.clone() }.res().is_err());
        assert!(CsiRs { density: 1, ..r1.clone() }.res().is_err(), "row 1 is density 3");
        assert!(r1.in_slot(13) && r1.in_slot(23) && !r1.in_slot(14));
    }

    fn noise(n: usize, sigma: f32, seed: u64) -> Vec<C32> {
        // Box-Muller on a small LCG: deterministic test noise, E|n|² = σ²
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
    fn nzp_snr_follows_the_noise() {
        use crate::phy::ofdm::modulate_slot;
        // invented: a row 2 resource on 52 CRBs, CRB 0 at 26 RBs below DC
        let r = CsiRs {
            row: 2,
            bitmap: bm("000000000010"),
            l0: 4,
            density: 1,
            period: 20,
            offset: 2,
            crbs: 0..52,
            n_id: 7,
            pc_offset_db: 0,
        };
        let point_a = -12 * 26;
        let n_s = 2;
        let mut grid = vec![vec![]; 14];
        let mut row = vec![C32::ZERO; 12 * 52];
        let h = C32::new(0.3, -0.4); // |h|² = 0.25
        for (k, m) in r.res_m().unwrap() {
            row[k] = r.seq(n_s, 4, 52)[m] * h;
        }
        grid[4] = row;
        let clean = modulate_slot(&grid, point_a);
        let mut demod = Demod::new();
        let mut last = f32::INFINITY;
        for (i, snr_db) in [25.0f32, 15.0, 5.0, 0.0].into_iter().enumerate() {
            let sigma = (0.25 / 10f32.powf(snr_db / 10.0)).sqrt();
            // 52 REs: one estimate spreads ~±1.7 dB at 0 dB, so average 8 draws
            let mut est = 0.0;
            for j in 0..8 {
                let seed = 1 + 8 * i as u64 + j;
                let x: Vec<C32> = clean.iter().zip(noise(clean.len(), sigma, seed)).map(|(&a, b)| a + b).collect();
                let e = r.snr_db(&mut demod, &x, point_a, n_s).unwrap();
                // powerControlOffset 6: a PDSCH RE has 6 dB more than this resource's
                let up = CsiRs { pc_offset_db: 6, ..r.clone() }.snr_db(&mut demod, &x, point_a, n_s).unwrap();
                assert!((up - e - 6.0).abs() < 0.01, "offset: {up:.2} vs {e:.2}");
                est += e / 8.0;
            }
            // the SNR itself, not (S + N) / N (which read 3 dB high at 0 dB)
            assert!((est - snr_db).abs() < 1.0, "snr {snr_db}: est {est:.2}");
            assert!(est < last);
            last = est;
        }
        // another scrambling ID does not fit: no signal seen
        let other = CsiRs { n_id: 8, ..r.clone() };
        assert!(other.snr_db(&mut demod, &clean, point_a, n_s).unwrap() < 3.0);
        // nor does another slot's sequence
        assert!(r.snr_db(&mut demod, &clean, point_a, n_s + 1).unwrap() < 3.0);
    }

    #[test]
    fn averaging_occasions_narrows_the_spread() {
        // invented sums: equal noise each occasion, signal 1x noise (0 dB)
        let r = CsiRs {
            row: 2,
            bitmap: vec![false; 12],
            l0: 0,
            density: 1,
            period: 20,
            offset: 0,
            crbs: 0..1,
            n_id: 0,
            pc_offset_db: 3,
        };
        let mut a = CsiAvg::new(4);
        // one occasion: (S + N) / N - 1 = 1 -> 0 dB, plus 3 dB powerControlOffset
        assert!((a.push(&r, 2.0, 1.0) - 3.0).abs() < 1e-4);
        // a high and a low occasion average linearly, not in dB
        let x = a.push(&r, 4.0, 1.0); // sums 6 / 2: 3 - 1 = 2 -> 3.01 + 3
        assert!((x - 6.01).abs() < 0.01, "{x}");
        a.push(&r, 2.0, 1.0);
        a.push(&r, 2.0, 1.0);
        // the fifth drops the first: 4 + 2 + 2 + 2 over 4 -> 10/4 - 1 = 1.5
        let y = a.push(&r, 2.0, 1.0);
        assert!((y - (10f32 * 1.5f32.log10() + 3.0)).abs() < 0.01, "{y}");
        // k = 1 (time restriction configured): only the last occasion
        let mut one = CsiAvg::new(1);
        one.push(&r, 9.0, 1.0);
        assert!((one.push(&r, 2.0, 1.0) - 3.0).abs() < 1e-4);
    }
}
