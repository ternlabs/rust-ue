// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! OFDM numerology of the test cell: 15 kHz SCS (mu = 0), FFT 768 at
//! 11.52e6 samples/s. TS 38.211 clause 5.3.1: N_CP = 144 kappa 2^-mu Ts
//! for most symbols, plus 16 kappa Ts for symbols l = 0 and l = 7 * 2^mu
//! of each half subframe. At this rate (Tc scale 2048 -> 768) that is 54
//! and 60 samples. One slot = 14 symbols = 11520 samples.

use super::cplx::C32;
use super::fft::Fft;

pub const FFT_SIZE: usize = 768;
pub const SYMBOLS_PER_SLOT: usize = 14;
pub const SLOT_SAMPLES: usize = 11_520;
pub const SUBCARRIER_HZ: f64 = 15_000.0;

/// Cyclic prefix length of symbol `l` (0..14) of a slot.
pub const fn cp_len(l: usize) -> usize {
    if l == 0 || l == 7 {
        60
    } else {
        54
    }
}

/// Offset of the first useful (post-CP) sample of symbol `l` from the
/// start of its slot.
pub const fn symbol_start(l: usize) -> usize {
    let mut off = 0;
    let mut i = 0;
    while i < l {
        off += cp_len(i) + FFT_SIZE;
        i += 1;
    }
    off + cp_len(l)
}

/// TS 38.211 §5.4 modulation and upconversion: the transmitter's
/// upconversion term e^{j2πf0(t - t_start,l - N_CP,l T_c)} leaves symbol l
/// rotated by e^{-jθ_l} at baseband, θ_l = 2π f0 (t_start,l + N_CP,l T_c),
/// t_start restarting every subframe. Returns e^{+jθ_l}, which a
/// receiver multiplies symbol l by. 15 kHz, normal CP; f0 in Hz.
pub fn upconv_comp(f0_hz: u64, l: usize) -> C32 {
    // in T_c units (κ = 64): N_u = 2048 κ, N_CP = 144 κ, +16 κ at l = 0 and 7
    let cp = |i: usize| if i == 0 || i == 7 { 160 * 64 } else { 144 * 64 };
    let n: u64 = (0..l).map(|i| 2048 * 64 + cp(i)).sum::<u64>() + cp(l);
    const TC_HZ: u128 = 480_000 * 4096;
    let frac = (f0_hz as u128 * n as u128) % TC_HZ;
    C32::cis(2.0 * std::f64::consts::PI * frac as f64 / TC_HZ as f64)
}

/// FFT bin of a subcarrier `k` offset from DC (negative = below).
pub fn bin(k_from_dc: i32) -> usize {
    k_from_dc.rem_euclid(FFT_SIZE as i32) as usize
}

/// Demodulates one OFDM symbol: the FFT of the FFT_SIZE samples starting
/// at the first useful sample. The bins are scaled by 1/sqrt(N).
pub struct Demod {
    fft: Fft,
    buf: Vec<C32>,
}

impl Default for Demod {
    fn default() -> Self {
        Self::new()
    }
}

impl Demod {
    pub fn new() -> Self {
        Demod { fft: Fft::new(FFT_SIZE).unwrap(), buf: vec![C32::ZERO; FFT_SIZE] }
    }

    /// The symbol's bins, or None when it runs past the end of `x`.
    pub fn symbol(&mut self, x: &[C32], start: usize) -> Option<&[C32]> {
        self.unscaled(x, start)?;
        let k = 1.0 / (FFT_SIZE as f32).sqrt();
        for v in self.buf.iter_mut() {
            *v = v.scale(k);
        }
        Some(&self.buf)
    }

    /// The FFT into `buf` without the 1/sqrt(N) scale.
    fn unscaled(&mut self, x: &[C32], start: usize) -> Option<()> {
        let s = x.get(start..start + FFT_SIZE)?;
        self.buf.copy_from_slice(s);
        self.fft.forward(&mut self.buf);
        Some(())
    }
}

impl Demod {
    /// Subcarriers `k_start .. k_start + n` (offsets from DC) of symbol
    /// `l` of the slot whose first sample is `slot[0]`.
    pub fn extract(&mut self, slot: &[C32], l: usize, k_start: i32, n: usize) -> Option<Vec<C32>> {
        // scale only the n bins kept, and copy them as at most two runs
        // (below DC, at the top of the FFT, then from bin 0 up)
        self.unscaled(slot, symbol_start(l))?;
        let sc = 1.0 / (FFT_SIZE as f32).sqrt();
        let mut out = Vec::with_capacity(n);
        let mut k = 0;
        while k < n {
            let b = bin(k_start + k as i32);
            let run = (n - k).min(FFT_SIZE - b);
            out.extend(self.buf[b..b + run].iter().map(|v| v.scale(sc)));
            k += run;
        }
        Some(out)
    }
}

/// One slot of samples from a resource grid: `grid[l]` holds the
/// subcarriers `k_start ..` (offsets from DC) of symbol l; missing rows are
/// silent. The inverse of `Demod::extract` (same 1/sqrt(N) scaling). A
/// row that is missing or all zero is left as zero samples without an
/// inverse FFT (the transform of zeros), and the FFT is built once per
/// thread.
pub fn modulate_slot(grid: &[Vec<C32>], k_start: i32) -> Vec<C32> {
    thread_local! {
        static FFT: std::cell::RefCell<Fft> = std::cell::RefCell::new(Fft::new(FFT_SIZE).unwrap());
    }
    let mut out = vec![C32::ZERO; SLOT_SAMPLES];
    let s = (FFT_SIZE as f32).sqrt();
    let mut t = vec![C32::ZERO; FFT_SIZE];
    let mut pos = 0;
    FFT.with_borrow_mut(|fft| {
        for l in 0..SYMBOLS_PER_SLOT {
            let cp = cp_len(l);
            if let Some(row) = grid.get(l).filter(|r| r.iter().any(|&v| v != C32::ZERO)) {
                t.fill(C32::ZERO);
                for (k, &v) in row.iter().enumerate() {
                    t[bin(k_start + k as i32)] = v;
                }
                fft.inverse(&mut t);
                t.iter_mut().for_each(|v| *v = v.scale(s));
                out[pos..pos + cp].copy_from_slice(&t[FFT_SIZE - cp..]);
                out[pos + cp..pos + cp + FFT_SIZE].copy_from_slice(&t);
            }
            pos += cp + FFT_SIZE;
        }
    });
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn upconv_steps() {
        use super::upconv_comp;
        // f0 1842.5 MHz: (N_u + N_CP) T_c f0 = 131470.052 cycles, 18.75 degrees a symbol
        let f0 = 1_842_500_000;
        let step = |a: usize, b: usize| {
            let d = upconv_comp(f0, b).mul_conj(upconv_comp(f0, a)).arg().to_degrees();
            (d + 360.0) % 360.0
        };
        assert!((step(2, 3) - 18.75).abs() < 0.01);
        // 6 -> 7 spans N_u + the long CP of symbol 7: 141312 T_c f0 = 132429.6875 cycles
        assert!((step(6, 7) - 247.5).abs() < 0.01, "{}", step(6, 7));
        // f0 on a multiple of 15 kHz times 2^n: whole cycles every symbol
        assert!((upconv_comp(1_966_080_000, 5).arg()).abs() < 1e-6);
    }

    use super::*;

    #[test]
    fn slot_adds_up() {
        assert_eq!(symbol_start(13) + FFT_SIZE, SLOT_SAMPLES);
        assert_eq!(symbol_start(0), 60);
        assert_eq!(symbol_start(1), 60 + 768 + 54);
        assert_eq!(symbol_start(8), 2 * (60 + 768) + 6 * (54 + 768) + 54);
        assert_eq!(bin(-1), 767);
        assert_eq!(bin(5), 5);
    }

    #[test]
    fn tone_lands_in_its_bin() {
        // a tone at subcarrier -30 with a CP in front
        let k = -30i32;
        let x: Vec<C32> = (0..2000)
            .map(|n| C32::cis(2.0 * std::f64::consts::PI * k as f64 * (n as f64 - 54.0) / FFT_SIZE as f64))
            .collect();
        let mut d = Demod::new();
        let y = d.symbol(&x, 54).unwrap();
        let (best, _) = y.iter().enumerate().max_by(|a, b| a.1.norm_sqr().total_cmp(&b.1.norm_sqr())).unwrap();
        assert_eq!(best, bin(k));
        assert!((y[bin(k)].re - (FFT_SIZE as f32).sqrt()).abs() < 1e-2);
    }

    #[test]
    fn modulate_matches_a_fresh_fft_per_symbol() {
        // the plain form: a new FFT, every row transformed, zeros included
        let plain = |grid: &[Vec<C32>], k_start: i32| {
            let mut fft = Fft::new(FFT_SIZE).unwrap();
            let mut out = Vec::new();
            for l in 0..SYMBOLS_PER_SLOT {
                let mut t = vec![C32::ZERO; FFT_SIZE];
                if let Some(row) = grid.get(l) {
                    for (k, &v) in row.iter().enumerate() {
                        t[bin(k_start + k as i32)] = v;
                    }
                }
                fft.inverse(&mut t);
                t.iter_mut().for_each(|v| *v = v.scale((FFT_SIZE as f32).sqrt()));
                out.extend_from_slice(&t[FFT_SIZE - cp_len(l)..]);
                out.extend_from_slice(&t);
            }
            out
        };
        let row = |seed: usize| {
            (0..624).map(|i| C32::new(((i * seed) % 5) as f32 - 2.0, ((i * 3) % 7) as f32 - 3.0)).collect()
        };
        // full, with zero and missing rows, and short
        let full: Vec<Vec<C32>> = (0..14).map(|l| row(l + 1)).collect();
        let mut gaps = full.clone();
        gaps[3] = vec![C32::ZERO; 624];
        gaps[9] = Vec::new();
        let short: Vec<Vec<C32>> = full[..5].to_vec();
        for (g, k) in [(&full, -312), (&gaps, -312), (&short, 10)] {
            let a = modulate_slot(g, k);
            assert_eq!(a.len(), SLOT_SAMPLES);
            assert_eq!(a, plain(g, k));
        }
    }

    #[test]
    #[ignore]
    fn bench_modulate() {
        let row: Vec<C32> =
            (0..624).map(|i| C32::new(((i * 7) % 3) as f32 - 1.0, ((i * 5) % 3) as f32 - 1.0)).collect();
        let full: Vec<Vec<C32>> = (0..14).map(|_| row.clone()).collect();
        // a PUCCH-like slot: two symbols of 12 subcarriers
        let mut pucch: Vec<Vec<C32>> = vec![vec![C32::ZERO; 624]; 14];
        pucch[12][..12].copy_from_slice(&row[..12]);
        pucch[13][..12].copy_from_slice(&row[..12]);
        let n = 200;
        for (name, g) in [("full", &full), ("pucch", &pucch)] {
            let t = std::time::Instant::now();
            for _ in 0..n {
                std::hint::black_box(modulate_slot(std::hint::black_box(g), -312));
            }
            println!("bench modulate {name}_us={:.1}", t.elapsed().as_secs_f64() * 1e6 / n as f64);
        }
    }
}
