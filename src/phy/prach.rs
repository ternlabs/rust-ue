// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! PRACH preamble, long sequence (L_RA = 839, Δf_RA = 1.25 kHz), format 0,
//! TS 38.211 V15.10.0:
//! - §6.3.3.1: x_u(i) = e^(-jπ u i (i+1) / L_RA), x_{u,v}(n) = x_u((n + C_v)
//!   mod L_RA), y_{u,v}(n) = Σ_m x_{u,v}(m) e^(-j2π m n / L_RA). The 64
//!   preambles of an occasion go by increasing cyclic shift C_v of a
//!   logical root, then by increasing logical root (Table 6.3.3.1-3, cyclic
//!   after 837) from prach-RootSequenceIndex. Unrestricted set: C_v = v N_CS,
//!   v = 0 .. ⌊L_RA / N_CS⌋ - 1, and C_v = 0 when N_CS = 0 (Table 6.3.3.1-5).
//! - Table 6.3.3.1-1, format 0: N_u = 24576κ, N_CP^RA = 3168κ (κ = 64).
//! - §5.3.2: subcarrier k of the preamble sits at (k + K k1 + k̄) Δf_RA from
//!   the centre of the carrier's resource grid, K = Δf / Δf_RA,
//!   k1 = k0 + (N_BWP^start - N_grid^start) N_sc + n_RA^start N_sc
//!   \+ n_RA N_RB^RA N_sc - N_grid^size N_sc / 2. For Δf_RA = 1.25 kHz μ = 0 is
//!   assumed, n = 0 (no 16κ insertions) and, with starting symbol 0,
//!   t_start^RA = 0: the preamble starts at the subframe start (before
//!   N_TA,offset, which the caller applies).
//! - Table 6.3.3.2-1: k̄ = 7 and N_RB^RA = 6 for L_RA = 839, Δf_RA = 1.25 kHz,
//!   PUSCH at 15 kHz. Occasions: Table 6.3.3.2-2 (FR1, paired spectrum).
//! - RA-RNTI = 1 + s_id + 14 t_id + 14·80 f_id + 14·80·8 ul_carrier_id
//!   (TS 38.321 V15.14.0 §5.1.3).
//!
//! The constant phase of the upconversion (§5.4) is left out.

use super::cplx::C32;
use super::fft::Fft;
use super::prach_tables::{RachRow, NCS_1P25_UNRESTRICTED, RACH_FR1_PAIRED, ROOT_839};
use std::f64::consts::PI;

pub const L_RA: usize = 839;
/// K = Δf / Δf_RA for PUSCH at 15 kHz
pub const K: i32 = 12;
/// k̄ of Table 6.3.3.2-1 (839, 1.25 kHz, PUSCH 15 kHz)
pub const K_BAR: i32 = 7;
/// N_RB^RA of Table 6.3.3.2-1 (839, 1.25 kHz, PUSCH 15 kHz)
pub const N_RB_RA: i32 = 6;

/// T_c units (1 / (480 kHz · 4096)) to samples at `srate`; None when not whole.
fn tc_to_samples(tc: u64, srate: u64) -> Option<usize> {
    let d = 480_000 * 4096;
    (tc * srate).is_multiple_of(d).then_some((tc * srate / d) as usize)
}

/// Format 0 lengths in samples at `srate`: (N_u, N_CP^RA).
pub fn format0(srate: u64) -> Option<(usize, usize)> {
    Some((tc_to_samples(24576 * 64, srate)?, tc_to_samples(3168 * 64, srate)?))
}

/// The SIB1 parameters a preamble needs (RACH-ConfigCommon and the UL BWP).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RachConfig {
    pub config_index: u8,
    /// prach-RootSequenceIndex (l839)
    pub root: u16,
    pub zero_correlation_zone: u8,
    /// msg1-FrequencyStart, RBs from the initial UL BWP's first RB
    pub msg1_frequency_start: i32,
    /// N_BWP^start - N_grid^start, RBs
    pub bwp_from_grid: i32,
    /// N_grid^size, RBs (UL carrierBandwidth)
    pub grid_rbs: i32,
    pub restricted: bool,
}

impl RachConfig {
    /// The table row; only preamble format 0 is handled.
    fn row(&self) -> Result<&'static RachRow, String> {
        let r = RACH_FR1_PAIRED.get(self.config_index as usize).ok_or("prach-ConfigurationIndex out of range")?;
        if r.1 != "0" {
            return Err(format!("preamble format {} (only format 0)", r.1));
        }
        Ok(r)
    }

    /// N_CS (unrestricted set only).
    pub fn n_cs(&self) -> Result<usize, String> {
        if self.restricted {
            return Err("restricted sets not handled".into());
        }
        NCS_1P25_UNRESTRICTED
            .get(self.zero_correlation_zone as usize)
            .map(|&v| v as usize)
            .ok_or("zeroCorrelationZoneConfig".into())
    }

    /// (u, C_v) of preamble `index` (0..64).
    pub fn sequence(&self, index: u8) -> Result<(u16, usize), String> {
        if index >= 64 || self.root as usize >= ROOT_839.len() {
            return Err("preamble index or root out of range".into());
        }
        let n_cs = self.n_cs()?;
        let per_root = if n_cs == 0 { 1 } else { L_RA / n_cs };
        let logical = (self.root as usize + index as usize / per_root) % ROOT_839.len();
        Ok((ROOT_839[logical], (index as usize % per_root) * n_cs))
    }

    /// k1 in 15 kHz subcarriers from the grid centre, FDM occasion `n_ra`
    /// (one numerology: k0 = 0).
    pub fn k1(&self, n_ra: i32) -> i32 {
        12 * (self.bwp_from_grid + self.msg1_frequency_start + n_ra * N_RB_RA) - 12 * self.grid_rbs / 2
    }

    /// Δf_RA bin of preamble subcarrier 0 from the grid centre: K k1 + k̄.
    pub fn first_bin(&self, n_ra: i32) -> i32 {
        K * self.k1(n_ra) + K_BAR
    }

    /// The occasion's s_id (its starting symbol) when (SFN, subframe) holds one.
    pub fn occasion(&self, sfn: u16, subframe: u8) -> Result<Option<u8>, String> {
        let r = self.row()?;
        Ok((r.3.contains(&(sfn % r.2)) && r.4.contains(&subframe)).then_some(r.5))
    }
}

/// RA-RNTI of an occasion (38.321 §5.1.3).
pub fn ra_rnti(s_id: u8, t_id: u8, f_id: u8, ul_carrier: u8) -> u16 {
    1 + s_id as u16 + 14 * t_id as u16 + 14 * 80 * f_id as u16 + 14 * 80 * 8 * ul_carrier as u16
}

/// x_u(i), i = 0 .. L_RA - 1.
pub fn zadoff_chu(u: u16) -> Vec<(f64, f64)> {
    (0..L_RA as u64)
        .map(|i| {
            // u i (i+1) mod 2L keeps the phase argument small and exact
            let p = (u as u64 * i * (i + 1)) % (2 * L_RA as u64);
            let a = -PI * p as f64 / L_RA as f64;
            (a.cos(), a.sin())
        })
        .collect()
}

/// y_{u,v}(n), the preamble in the frequency domain, by the DFT of §6.3.3.1.
pub fn freq(u: u16, c_v: usize) -> Vec<C32> {
    let x = zadoff_chu(u);
    let tw: Vec<(f64, f64)> = (0..L_RA)
        .map(|k| ((-2.0 * PI * k as f64 / L_RA as f64).cos(), (-2.0 * PI * k as f64 / L_RA as f64).sin()))
        .collect();
    (0..L_RA)
        .map(|n| {
            let (mut re, mut im) = (0.0, 0.0);
            for m in 0..L_RA {
                let (a, b) = x[(m + c_v) % L_RA];
                let (c, d) = tw[(m * n) % L_RA];
                re += a * c - b * d;
                im += a * d + b * c;
            }
            C32::new(re as f32, im as f32)
        })
        .collect()
}

/// The baseband preamble: N_CP^RA + N_u samples, the bins of `y` from
/// `first_bin` (Δf_RA units from DC) on an N_u-point grid, scaled to an RMS
/// of `rms`. N_u Δf_RA must equal the sample rate.
pub fn waveform(y: &[C32], first_bin: i32, n_u: usize, n_cp: usize, rms: f32) -> Vec<C32> {
    let mut g = vec![C32::ZERO; n_u];
    for (k, &v) in y.iter().enumerate() {
        g[(first_bin + k as i32).rem_euclid(n_u as i32) as usize] = v;
    }
    Fft::new(n_u).expect("N_u is 2^a 3^b").inverse(&mut g);
    let p = (g.iter().map(|v| v.norm_sqr() as f64).sum::<f64>() / n_u as f64).sqrt() as f32;
    let k = if p > 0.0 { rms / p } else { 0.0 };
    let mut out: Vec<C32> = g[n_u - n_cp..].iter().map(|v| v.scale(k)).collect();
    out.extend(g.iter().map(|v| v.scale(k)));
    out
}

/// A loopback detector for tests and self-checks: the N_u samples after
/// the CP, their preamble bins times conj(y), back to the 839 lags.
/// Returns (lag of the peak, peak power / mean power).
pub fn detect(rx: &[C32], y: &[C32], first_bin: i32, n_u: usize, n_cp: usize) -> (usize, f32) {
    let mut g = rx[n_cp..n_cp + n_u].to_vec();
    Fft::new(n_u).expect("N_u").forward(&mut g);
    let z: Vec<(f64, f64)> = (0..L_RA)
        .map(|k| {
            let v = g[(first_bin + k as i32).rem_euclid(n_u as i32) as usize].mul_conj(y[k]);
            (v.re as f64, v.im as f64)
        })
        .collect();
    let pw: Vec<f64> = (0..L_RA)
        .map(|n| {
            let (mut re, mut im) = (0.0, 0.0);
            for (k, &(a, b)) in z.iter().enumerate() {
                let t = 2.0 * PI * ((k * n) % L_RA) as f64 / L_RA as f64;
                re += a * t.cos() - b * t.sin();
                im += a * t.sin() + b * t.cos();
            }
            re * re + im * im
        })
        .collect();
    let (i, &m) = pw.iter().enumerate().max_by(|a, b| a.1.total_cmp(b.1)).expect("839 lags");
    let mean = pw.iter().sum::<f64>() / L_RA as f64;
    (i, (m / mean.max(1e-30)) as f32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// invented: index 2 is format 0 at SFN mod 16 = 1, subframe 7
    fn cfg() -> RachConfig {
        RachConfig {
            config_index: 2,
            root: 836,
            zero_correlation_zone: 0,
            msg1_frequency_start: 3,
            bwp_from_grid: 0,
            grid_rbs: 52,
            restricted: false,
        }
    }

    #[test]
    fn lengths_at_11_52_msps() {
        assert_eq!(format0(11_520_000), Some((9216, 1188)));
        // the bins are Δf_RA apart
        assert_eq!(11_520_000 / 9216, 1250);
        assert_eq!(format0(11_520_001), None);
    }

    #[test]
    fn preamble_numbering() {
        let mut c = cfg();
        // N_CS = 0: one shift per root, so index p is logical root + p, cyclic after 837
        assert_eq!(c.sequence(0).unwrap(), (ROOT_839[836], 0));
        assert_eq!(c.sequence(1).unwrap(), (ROOT_839[837], 0));
        assert_eq!(c.sequence(2).unwrap(), (ROOT_839[0], 0));
        // zeroCorrelationZoneConfig 10: N_CS 76, 11 shifts per root
        c.zero_correlation_zone = 10;
        assert_eq!(c.sequence(10).unwrap(), (ROOT_839[836], 760));
        assert_eq!(c.sequence(11).unwrap(), (ROOT_839[837], 0));
        assert!(c.sequence(64).is_err());
        c.restricted = true;
        assert!(c.sequence(0).is_err());
    }

    #[test]
    fn occasions_and_ra_rnti() {
        let c = cfg();
        assert_eq!(c.occasion(17, 7).unwrap(), Some(0));
        assert_eq!(c.occasion(17, 4).unwrap(), None);
        assert_eq!(c.occasion(18, 7).unwrap(), None);
        assert_eq!(ra_rnti(0, 7, 0, 0), 99);
        let mut f = cfg();
        f.config_index = 200; // a format A/B row
        assert!(f.occasion(1, 1).is_err());
    }

    #[test]
    fn frequency_position() {
        let c = cfg();
        // k1 = 12 * 3 - 12 * 26 = -276 subcarriers; K k1 + k̄ = -3305
        assert_eq!(c.k1(0), -276);
        assert_eq!(c.first_bin(0), -3305);
        assert_eq!(c.first_bin(1), -3305 + 12 * 12 * 6);
    }

    #[test]
    fn zc_is_flat_in_both_domains() {
        let y = freq(129, 0);
        let x = zadoff_chu(129);
        assert!(x.iter().all(|&(a, b)| (a * a + b * b - 1.0).abs() < 1e-9));
        let want = (L_RA as f32).sqrt();
        assert!(y.iter().all(|v| (v.abs() - want).abs() < 1e-2 * want), "|y| = sqrt(L) for prime L");
    }

    #[test]
    fn waveform_has_only_its_bins_and_a_cyclic_prefix() {
        let (n_u, n_cp) = (9216, 1188);
        let y = freq(710, 0);
        let w = waveform(&y, -2585, n_u, n_cp, 0.1);
        assert_eq!(w.len(), n_u + n_cp);
        for i in 0..n_cp {
            assert!((w[i] - w[i + n_u]).abs() < 1e-6);
        }
        let rms = (w[n_cp..].iter().map(|v| v.norm_sqr()).sum::<f32>() / n_u as f32).sqrt();
        assert!((rms - 0.1).abs() < 1e-4);
        let mut g = w[n_cp..].to_vec();
        Fft::new(n_u).unwrap().forward(&mut g);
        let inside: f32 = (0..L_RA).map(|k| g[(k as i32 - 2585).rem_euclid(n_u as i32) as usize].norm_sqr()).sum();
        let all: f32 = g.iter().map(|v| v.norm_sqr()).sum();
        assert!(inside / all > 0.999_999);
    }

    #[test]
    fn loopback_detection_and_lag() {
        let (n_u, n_cp) = (9216, 1188);
        let c = cfg();
        let (u, cv) = c.sequence(5).unwrap();
        let y = freq(u, cv);
        let fb = c.first_bin(0);
        let w = waveform(&y, fb, n_u, n_cp, 0.1);
        // a deterministic noise, about 10 dB below the preamble
        let mut s = 12345u64;
        let mut noise = || {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((s >> 40) as f32 / (1u64 << 24) as f32 - 0.5) * 0.11
        };
        let mut rx: Vec<C32> = w.iter().map(|&v| v + C32::new(noise(), noise())).collect();
        let (lag, ratio) = detect(&rx, &y, fb, n_u, n_cp);
        assert_eq!(lag, 0);
        assert!(ratio > 100.0, "ratio {ratio}");
        // another root sees no peak
        let (u2, _) = c.sequence(6).unwrap();
        let (_, r2) = detect(&rx, &freq(u2, 0), fb, n_u, n_cp);
        assert!(r2 < 20.0, "wrong-root ratio {r2}");
        // 110 samples late (inside the CP): the peak moves to lag 110 * 839 / 9216
        rx.rotate_right(110);
        let (lag, ratio) = detect(&rx, &y, fb, n_u, n_cp);
        let want = (110.0 * L_RA as f64 / n_u as f64).round() as usize;
        assert!(lag.abs_diff(want) <= 1, "lag {lag} want {want}");
        assert!(ratio > 50.0);
    }
}
