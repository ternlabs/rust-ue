// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! The FFT as it was before the split real/imaginary layout (rust-ue
//! 7cdac1b), kept for tests only: the new one must give the same bits.

use super::cplx::C32;

pub struct RefFft {
    n: usize,
    radices: Vec<usize>,
    /// Per stage, its twiddles in the order the stage reads them:
    /// tw[i][k * (p - 1) + r - 1] = e^(-j 2 pi k r / len) for stage i of
    /// radix p and length len.
    tw: Vec<Vec<C32>>,
    tmp: Vec<C32>,
}

impl RefFft {
    /// None when `n` is not 2^a * 3^b (or is 0).
    pub fn new(n: usize) -> Option<Self> {
        let (mut m, mut radices) = (n, Vec::new());
        if n == 0 {
            return None;
        }
        while m % 4 == 0 {
            radices.push(4);
            m /= 4;
        }
        while m % 3 == 0 {
            radices.push(3);
            m /= 3;
        }
        while m % 2 == 0 {
            radices.push(2);
            m /= 2;
        }
        if m != 1 {
            return None;
        }
        let mut tw = Vec::with_capacity(radices.len());
        let mut len = n;
        for &p in &radices {
            let m = len / p;
            let t = (0..m)
                .flat_map(|k| (1..p).map(move |r| (k * r) as f64 / len as f64))
                .map(|f| C32::cis(-2.0 * std::f64::consts::PI * f))
                .collect();
            tw.push(t);
            len = m;
        }
        Some(RefFft { n, radices, tw, tmp: vec![C32::ZERO; n] })
    }

    /// In-place forward DFT (no scaling).
    pub fn forward(&mut self, x: &mut [C32]) {
        assert_eq!(x.len(), self.n);
        let RefFft { n, radices, tw, tmp } = self;
        let n = *n;
        // Stage invariant: the sub-transforms of length `len` (stride `s`)
        // are split into `p` interleaved parts of length m = len / p.
        let (mut len, mut s) = (n, 1usize);
        let mut in_x = true;
        for (&p, w) in radices.iter().zip(tw.iter()) {
            let m = len / p;
            let (src, dst): (&[C32], &mut [C32]) = if in_x { (&*x, &mut tmp[..]) } else { (&tmp[..], &mut *x) };
            match p {
                4 => stage::<4>(src, dst, m, s, w),
                3 => stage::<3>(src, dst, m, s, w),
                _ => stage::<2>(src, dst, m, s, w),
            }
            in_x = !in_x;
            len = m;
            s *= p;
        }
        if !in_x {
            x.copy_from_slice(tmp);
        }
    }

    /// In-place inverse DFT scaled by 1/n.
    pub fn inverse(&mut self, x: &mut [C32]) {
        for v in x.iter_mut() {
            *v = v.conj();
        }
        self.forward(x);
        let k = 1.0 / self.n as f32;
        for v in x.iter_mut() {
            *v = v.conj().scale(k);
        }
    }
}

/// One radix-`P` Stockham stage: `m` sub-transforms, each `s` wide. The
/// twiddles depend on `k` only and come from the stage's own table (`w`,
/// see `RefFft::tw`), and the radix is a constant, so the butterfly is fixed
/// at compile time. Input part j of sub-transform k is the row
/// src[s (k + j m) ..][..s]; output r is the row dst[s (P k + r) ..][..s].
/// The rows are cut as slices of known length so the loops carry no bounds
/// checks: the compiler then vectorises the loop over q, and for s = 1
/// (the first stage, where that loop is one long) the loop over k.
#[inline(always)]
fn stage<const P: usize>(src: &[C32], dst: &mut [C32], m: usize, s: usize, w: &[C32]) {
    let w = &w[..m * (P - 1)];
    if s == 1 {
        let ins: [&[C32]; P] = std::array::from_fn(|j| &src[j * m..][..m]);
        let dst = &mut dst[..P * m];
        for (k, (out, wk)) in dst.chunks_exact_mut(P).zip(w.chunks_exact(P - 1)).enumerate() {
            let mut a = [C32::ZERO; 4];
            for j in 0..P {
                a[j] = ins[j][k];
            }
            let b = butterfly(P, &a);
            out[0] = b[0];
            for r in 1..P {
                out[r] = b[r] * wk[r - 1];
            }
        }
        return;
    }
    for (k, wk) in w.chunks_exact(P - 1).enumerate() {
        let ins: [&[C32]; P] = std::array::from_fn(|j| &src[s * (k + j * m)..][..s]);
        let mut rows = dst[s * P * k..][..s * P].chunks_exact_mut(s);
        let outs: [&mut [C32]; P] = std::array::from_fn(|_| rows.next().unwrap());
        for q in 0..s {
            let mut a = [C32::ZERO; 4];
            for j in 0..P {
                a[j] = ins[j][q];
            }
            let b = butterfly(P, &a);
            outs[0][q] = b[0];
            for r in 1..P {
                outs[r][q] = b[r] * wk[r - 1];
            }
        }
    }
}

/// Length-p DFT of a[0..p], p in {2, 3, 4}.
#[inline(always)]
fn butterfly(p: usize, a: &[C32; 4]) -> [C32; 4] {
    match p {
        2 => [a[0] + a[1], a[0] - a[1], C32::ZERO, C32::ZERO],
        3 => {
            // W3 = e^(-j 2 pi / 3) = -1/2 - j sqrt(3)/2
            let s = a[1] + a[2];
            let d = a[1] - a[2];
            let h = a[0] - s.scale(0.5);
            const R3: f32 = 0.866_025_4; // sqrt(3)/2
            let jd = C32::new(d.im * R3, -d.re * R3); // -j * sqrt(3)/2 * d
            [a[0] + s, h + jd, h - jd, C32::ZERO]
        }
        4 => {
            let s02 = a[0] + a[2];
            let d02 = a[0] - a[2];
            let s13 = a[1] + a[3];
            let d13 = a[1] - a[3];
            let mj = C32::new(d13.im, -d13.re); // -j * d13
            [s02 + s13, d02 + mj, s02 - s13, d02 - mj]
        }
        _ => unreachable!(),
    }
}
