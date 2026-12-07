// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Discrete Fourier transform for sizes 2^a * 3^b (768 for the 52-PRB cell,
//! 3072 for the PSS search), as a Stockham autosort FFT with radix 4, 3 and 2
//! stages. Own code from the DFT definition
//! X[k] = sum_n x[n] e^(-j 2 pi n k / N); no outside implementation.
//!
//! Inside, the real and imaginary parts live in separate arrays, so one
//! SIMD register holds the same part of several numbers and the stages need
//! no shuffles. Each output takes the same float operations in the same
//! order as the plain complex form, so the results are the same bits.

use super::cplx::C32;

pub struct Fft {
    n: usize,
    radices: Vec<usize>,
    /// Per stage of radix p over length len (m = len / p), its twiddles as
    /// p - 1 rows of m: tw_re[i][(r - 1) m + k] + j tw_im[..] =
    /// e^(-j 2 pi k r / len).
    tw_re: Vec<Vec<f32>>,
    tw_im: Vec<Vec<f32>>,
    /// two buffers, ping-pong between stages
    xr: Vec<f32>,
    xi: Vec<f32>,
    yr: Vec<f32>,
    yi: Vec<f32>,
}

impl Fft {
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
        let (mut tw_re, mut tw_im) = (Vec::new(), Vec::new());
        let mut len = n;
        for &p in &radices {
            let m = len / p;
            let t: Vec<C32> = (1..p)
                .flat_map(|r| (0..m).map(move |k| (k * r) as f64 / len as f64))
                .map(|f| C32::cis(-2.0 * std::f64::consts::PI * f))
                .collect();
            tw_re.push(t.iter().map(|v| v.re).collect());
            tw_im.push(t.iter().map(|v| v.im).collect());
            len = m;
        }
        let z = vec![0.0; n];
        Some(Fft { n, radices, tw_re, tw_im, xr: z.clone(), xi: z.clone(), yr: z.clone(), yi: z })
    }

    pub fn len(&self) -> usize {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// In-place forward DFT (no scaling).
    pub fn forward(&mut self, x: &mut [C32]) {
        self.run(x, false);
    }

    /// In-place inverse DFT scaled by 1/n: the forward transform of the
    /// conjugate, conjugated and scaled, with the conjugates and the scale
    /// done on the way in and out.
    pub fn inverse(&mut self, x: &mut [C32]) {
        self.run(x, true);
    }

    fn run(&mut self, x: &mut [C32], inv: bool) {
        assert_eq!(x.len(), self.n);
        let Fft { n, radices, tw_re, tw_im, xr, xi, yr, yi } = self;
        let n = *n;
        let sign = if inv { -1.0 } else { 1.0 };
        for ((r, i), v) in xr.iter_mut().zip(xi.iter_mut()).zip(x.iter()) {
            *r = v.re;
            *i = sign * v.im;
        }
        // Stage invariant: the sub-transforms of length `len` (stride `s`)
        // are split into `p` interleaved parts of length m = len / p.
        let (mut len, mut s) = (n, 1usize);
        let mut in_x = true;
        for ((&p, wr), wi) in radices.iter().zip(tw_re.iter()).zip(tw_im.iter()) {
            let m = len / p;
            let (sr, si, dr, di): (&[f32], &[f32], &mut [f32], &mut [f32]) =
                if in_x { (xr, xi, yr, yi) } else { (yr, yi, xr, xi) };
            match p {
                4 => stage::<4>(sr, si, dr, di, m, s, wr, wi),
                3 => stage::<3>(sr, si, dr, di, m, s, wr, wi),
                _ => stage::<2>(sr, si, dr, di, m, s, wr, wi),
            }
            in_x = !in_x;
            len = m;
            s *= p;
        }
        let (or, oi) = if in_x { (&xr[..], &xi[..]) } else { (&yr[..], &yi[..]) };
        if inv {
            let k = 1.0 / n as f32;
            for (v, (r, i)) in x.iter_mut().zip(or.iter().zip(oi)) {
                *v = C32 { re: r * k, im: -i * k };
            }
        } else {
            for (v, (r, i)) in x.iter_mut().zip(or.iter().zip(oi)) {
                *v = C32 { re: *r, im: *i };
            }
        }
    }
}

/// One radix-`P` Stockham stage: `m` sub-transforms, each `s` wide. Input
/// part j of sub-transform k is the row src[s (k + j m) ..][..s]; output r
/// is the row dst[s (P k + r) ..][..s], times the twiddle of (k, r). Every
/// path does the same float operations in the same order (so the result is
/// bit for bit that of `C32` arithmetic); they differ only in how the loops
/// are cut, so that the compiler vectorises them. Common row widths go to
/// `fixed`, with the width known at compile time; radix 3's wide rows run
/// fastest on the plain row loop here.
///
/// Kept out of line: inlined into `Fft::run`, the 768-point transform ran
/// about twice as slow (release bench, AVX2 build). Where the row slices
/// are cut is also measured: cut here, before the width is chosen, instead
/// of inside `fixed`, the transform ran ~40% slower.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn stage<const P: usize>(
    sr: &[f32],
    si: &[f32],
    dr: &mut [f32],
    di: &mut [f32],
    m: usize,
    s: usize,
    wr: &[f32],
    wi: &[f32],
) {
    let twr: [&[f32]; 4] = std::array::from_fn(|r| &wr[(r.max(1) - 1).min(P - 2) * m..][..m]);
    let twi: [&[f32]; 4] = std::array::from_fn(|r| &wi[(r.max(1) - 1).min(P - 2) * m..][..m]);
    if s < 8 {
        match s {
            1 => fixed::<P, 1>(sr, si, dr, di, m, s, &twr, &twi),
            3 => fixed::<P, 3>(sr, si, dr, di, m, s, &twr, &twi),
            4 => fixed::<P, 4>(sr, si, dr, di, m, s, &twr, &twi),
            _ => fixed::<P, 0>(sr, si, dr, di, m, s, &twr, &twi),
        }
        return;
    }
    match s {
        _ if P == 3 => {}
        8 => return fixed::<P, 8>(sr, si, dr, di, m, s, &twr, &twi),
        16 => return fixed::<P, 16>(sr, si, dr, di, m, s, &twr, &twi),
        32 => return fixed::<P, 32>(sr, si, dr, di, m, s, &twr, &twi),
        64 => return fixed::<P, 64>(sr, si, dr, di, m, s, &twr, &twi),
        128 => return fixed::<P, 128>(sr, si, dr, di, m, s, &twr, &twi),
        256 => return fixed::<P, 256>(sr, si, dr, di, m, s, &twr, &twi),
        _ => {}
    }
    for k in 0..m {
        let inr: [&[f32]; P] = std::array::from_fn(|j| &sr[s * (k + j * m)..][..s]);
        let ini: [&[f32]; P] = std::array::from_fn(|j| &si[s * (k + j * m)..][..s]);
        let mut rr = dr[s * P * k..][..s * P].chunks_exact_mut(s);
        let mut ri = di[s * P * k..][..s * P].chunks_exact_mut(s);
        let outr: [&mut [f32]; P] = std::array::from_fn(|_| rr.next().unwrap());
        let outi: [&mut [f32]; P] = std::array::from_fn(|_| ri.next().unwrap());
        let wkr: [f32; 4] = std::array::from_fn(|r| twr[r][k]);
        let wki: [f32; 4] = std::array::from_fn(|r| twi[r][k]);
        for q in 0..s {
            let mut ar = [0.0f32; 4];
            let mut ai = [0.0f32; 4];
            for j in 0..P {
                ar[j] = inr[j][q];
                ai[j] = ini[j][q];
            }
            let (br, bi) = butterfly::<P>(&ar, &ai);
            outr[0][q] = br[0];
            outi[0][q] = bi[0];
            for r in 1..P {
                outr[r][q] = br[r] * wkr[r] - bi[r] * wki[r];
                outi[r][q] = br[r] * wki[r] + bi[r] * wkr[r];
            }
        }
    }
}

/// A stage whose row width `S` is known at compile time (0: below 8 and
/// not 1, 3 or 4, `s` at run time). Rows 8 or more wide go 8 lanes at a
/// time (`block8`); narrower ones compute a sub-transform's butterflies
/// first, then its twiddled rows.
#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn fixed<const P: usize, const S: usize>(
    sr: &[f32],
    si: &[f32],
    dr: &mut [f32],
    di: &mut [f32],
    m: usize,
    s: usize,
    twr: &[&[f32]; 4],
    twi: &[&[f32]; 4],
) {
    let s = if S == 0 { s } else { S };
    let n = m * s;
    let inr: [&[f32]; P] = std::array::from_fn(|j| &sr[j * n..][..n]);
    let ini: [&[f32]; P] = std::array::from_fn(|j| &si[j * n..][..n]);
    let dr = &mut dr[..P * n];
    let di = &mut di[..P * n];
    if S >= 8 {
        for (k, (or, oi)) in dr.chunks_exact_mut(S * P).zip(di.chunks_exact_mut(S * P)).enumerate() {
            let w: ([f32; 4], [f32; 4]) = (std::array::from_fn(|r| twr[r][k]), std::array::from_fn(|r| twi[r][k]));
            for c in (0..S).step_by(8) {
                let xr: [&[f32; 8]; P] = std::array::from_fn(|j| inr[j][S * k + c..][..8].try_into().unwrap());
                let xi: [&[f32; 8]; P] = std::array::from_fn(|j| ini[j][S * k + c..][..8].try_into().unwrap());
                let (br, bi) = block8::<P>(&xr, &xi);
                or[c..c + 8].copy_from_slice(&br[0]);
                oi[c..c + 8].copy_from_slice(&bi[0]);
                for r in 1..P {
                    let rr: &mut [f32; 8] = (&mut or[S * r + c..][..8]).try_into().unwrap();
                    let ri: &mut [f32; 8] = (&mut oi[S * r + c..][..8]).try_into().unwrap();
                    twiddle8(&br[r], &bi[r], w.0[r], w.1[r], rr, ri);
                }
            }
        }
        return;
    }
    if S != 0 {
        for (k, (or, oi)) in dr.chunks_exact_mut(S * P).zip(di.chunks_exact_mut(S * P)).enumerate() {
            let mut tr = [[0.0f32; S]; 4];
            let mut ti = [[0.0f32; S]; 4];
            let xr: [&[f32]; P] = std::array::from_fn(|j| &inr[j][S * k..][..S]);
            let xi: [&[f32]; P] = std::array::from_fn(|j| &ini[j][S * k..][..S]);
            for q in 0..S {
                let mut ar = [0.0f32; 4];
                let mut ai = [0.0f32; 4];
                for j in 0..P {
                    ar[j] = xr[j][q];
                    ai[j] = xi[j][q];
                }
                let (br, bi) = butterfly::<P>(&ar, &ai);
                for r in 0..P {
                    tr[r][q] = br[r];
                    ti[r][q] = bi[r];
                }
            }
            or[..S].copy_from_slice(&tr[0]);
            oi[..S].copy_from_slice(&ti[0]);
            for r in 1..P {
                let (wr, wi) = (twr[r][k], twi[r][k]);
                let rr = &mut or[S * r..][..S];
                let ri = &mut oi[S * r..][..S];
                for q in 0..S {
                    rr[q] = tr[r][q] * wr - ti[r][q] * wi;
                    ri[q] = tr[r][q] * wi + ti[r][q] * wr;
                }
            }
        }
        return;
    }
    for k in 0..m {
        let wkr: [f32; 4] = std::array::from_fn(|r| twr[r][k]);
        let wki: [f32; 4] = std::array::from_fn(|r| twi[r][k]);
        for q in 0..s {
            let i = s * k + q;
            let mut ar = [0.0f32; 4];
            let mut ai = [0.0f32; 4];
            for j in 0..P {
                ar[j] = inr[j][i];
                ai[j] = ini[j][i];
            }
            let (br, bi) = butterfly::<P>(&ar, &ai);
            let o = s * P * k + q;
            dr[o] = br[0];
            di[o] = bi[0];
            for r in 1..P {
                dr[o + s * r] = br[r] * wkr[r] - bi[r] * wki[r];
                di[o + s * r] = br[r] * wki[r] + bi[r] * wkr[r];
            }
        }
    }
}

/// The butterfly on 8 lanes at once: lane q of the result is
/// `butterfly` of lane q of the inputs.
#[inline(always)]
fn block8<const P: usize>(xr: &[&[f32; 8]; P], xi: &[&[f32; 8]; P]) -> ([[f32; 8]; 4], [[f32; 8]; 4]) {
    let mut br = [[0.0f32; 8]; 4];
    let mut bi = [[0.0f32; 8]; 4];
    for q in 0..8 {
        let mut ar = [0.0f32; 4];
        let mut ai = [0.0f32; 4];
        for j in 0..P {
            ar[j] = xr[j][q];
            ai[j] = xi[j][q];
        }
        let (yr, yi) = butterfly::<P>(&ar, &ai);
        for r in 0..P {
            br[r][q] = yr[r];
            bi[r][q] = yi[r];
        }
    }
    (br, bi)
}

/// (br + j bi) times (wr + j wi), 8 lanes, the order of `C32` multiplication.
#[inline(always)]
fn twiddle8(br: &[f32; 8], bi: &[f32; 8], wr: f32, wi: f32, or: &mut [f32; 8], oi: &mut [f32; 8]) {
    for q in 0..8 {
        or[q] = br[q] * wr - bi[q] * wi;
        oi[q] = br[q] * wi + bi[q] * wr;
    }
}

/// Length-P DFT of (ar + j ai)[0..P], P in {2, 3, 4}; the same operations
/// as on `C32` values.
#[inline(always)]
fn butterfly<const P: usize>(ar: &[f32; 4], ai: &[f32; 4]) -> ([f32; 4], [f32; 4]) {
    match P {
        2 => ([ar[0] + ar[1], ar[0] - ar[1], 0.0, 0.0], [ai[0] + ai[1], ai[0] - ai[1], 0.0, 0.0]),
        3 => {
            // W3 = e^(-j 2 pi / 3) = -1/2 - j sqrt(3)/2
            let (sr, si) = (ar[1] + ar[2], ai[1] + ai[2]);
            let (dr, di) = (ar[1] - ar[2], ai[1] - ai[2]);
            let (hr, hi) = (ar[0] - sr * 0.5, ai[0] - si * 0.5);
            const R3: f32 = 0.866_025_4; // sqrt(3)/2
            let (jr, ji) = (di * R3, -dr * R3); // -j * sqrt(3)/2 * d
            ([ar[0] + sr, hr + jr, hr - jr, 0.0], [ai[0] + si, hi + ji, hi - ji, 0.0])
        }
        4 => {
            let (s02r, s02i) = (ar[0] + ar[2], ai[0] + ai[2]);
            let (d02r, d02i) = (ar[0] - ar[2], ai[0] - ai[2]);
            let (s13r, s13i) = (ar[1] + ar[3], ai[1] + ai[3]);
            let (d13r, d13i) = (ar[1] - ar[3], ai[1] - ai[3]);
            let (mr, mi) = (d13i, -d13r); // -j * d13
            ([s02r + s13r, d02r + mr, s02r - s13r, d02r - mr], [s02i + s13i, d02i + mi, s02i - s13i, d02i - mi])
        }
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Speed of one 768-point forward transform (run by hand with
    /// --include-ignored --nocapture; numbers depend on the machine).
    #[test]
    #[ignore]
    fn bench_forward_768() {
        use crate::phy::fft_ref::RefFft;
        let x0: Vec<C32> = (0..768).map(|i| C32::new((i as f32 * 0.37).sin(), (i as f32 * 0.11).cos())).collect();
        let mut x = x0.clone();
        let n = 50_000;
        let mut f = Fft::new(768).unwrap();
        let mut g = RefFft::new(768).unwrap();
        let mut time = |name: &str, run: &mut dyn FnMut(&mut [C32])| {
            for _ in 0..1000 {
                run(&mut x);
            }
            let t = std::time::Instant::now();
            for _ in 0..n {
                x.copy_from_slice(&x0);
                run(std::hint::black_box(&mut x));
            }
            println!("bench {name}_us={:.2}", t.elapsed().as_secs_f64() * 1e6 / n as f64);
        };
        time("fft768", &mut |x| f.forward(x));
        time("ifft768", &mut |x| f.inverse(x));
        time("ref_fft768", &mut |x| g.forward(x));
        time("ref_ifft768", &mut |x| g.inverse(x));
    }

    fn dft(x: &[C32]) -> Vec<C32> {
        let n = x.len();
        (0..n)
            .map(|k| {
                let mut acc = (0.0f64, 0.0f64);
                for (i, v) in x.iter().enumerate() {
                    let ph = -2.0 * std::f64::consts::PI * ((i * k) % n) as f64 / n as f64;
                    acc.0 += v.re as f64 * ph.cos() - v.im as f64 * ph.sin();
                    acc.1 += v.re as f64 * ph.sin() + v.im as f64 * ph.cos();
                }
                C32::new(acc.0 as f32, acc.1 as f32)
            })
            .collect()
    }

    fn signal(n: usize) -> Vec<C32> {
        // deterministic, non-symmetric test data
        (0..n).map(|i| C32::new(((i * 7 + 3) % 11) as f32 - 5.0, ((i * 5 + 1) % 13) as f32 * 0.5 - 3.0)).collect()
    }

    #[test]
    fn matches_direct_dft() {
        for n in [1, 2, 3, 4, 6, 8, 12, 16, 24, 48, 96, 192, 768] {
            let x = signal(n);
            let mut y = x.clone();
            Fft::new(n).unwrap().forward(&mut y);
            let d = dft(&x);
            let err = y.iter().zip(&d).map(|(a, b)| (*a - *b).abs()).fold(0.0, f32::max);
            let mag = d.iter().map(|v| v.abs()).fold(1.0, f32::max);
            assert!(err / mag < 1e-5, "n={n} rel err {}", err / mag);
        }
    }

    /// The split layout gives the same bits as the complex form it
    /// replaced, forward and inverse, at every size the PHY uses and more.
    #[test]
    fn same_bits_as_the_complex_form() {
        use crate::phy::fft_ref::RefFft;
        for n in [1, 2, 3, 4, 6, 8, 9, 12, 16, 18, 24, 32, 36, 48, 54, 96, 128, 139, 192, 256, 768, 1024, 1536, 3072] {
            let Some(mut f) = Fft::new(n) else {
                assert!(RefFft::new(n).is_none());
                continue;
            };
            let mut g = RefFft::new(n).unwrap();
            for seed in 0..3u32 {
                let x: Vec<C32> = (0..n)
                    .map(|i| {
                        let h = (i as u32).wrapping_mul(2_654_435_761).wrapping_add(seed.wrapping_mul(40_503));
                        C32::new((h % 1000) as f32 / 37.0 - 13.0, ((h >> 10) % 1000) as f32 / 53.0 - 9.0)
                    })
                    .collect();
                let (mut a, mut b) = (x.clone(), x.clone());
                f.forward(&mut a);
                g.forward(&mut b);
                assert!(
                    a.iter().zip(&b).all(|(u, v)| u.re.to_bits() == v.re.to_bits() && u.im.to_bits() == v.im.to_bits()),
                    "forward n={n}"
                );
                let (mut a, mut b) = (x.clone(), x);
                f.inverse(&mut a);
                g.inverse(&mut b);
                assert!(
                    a.iter().zip(&b).all(|(u, v)| u.re.to_bits() == v.re.to_bits() && u.im.to_bits() == v.im.to_bits()),
                    "inverse n={n}"
                );
            }
        }
    }

    #[test]
    fn inverse_round_trip_and_bad_sizes() {
        let x = signal(3072);
        let mut y = x.clone();
        let mut f = Fft::new(3072).unwrap();
        f.forward(&mut y);
        f.inverse(&mut y);
        let err = y.iter().zip(&x).map(|(a, b)| (*a - *b).abs()).fold(0.0, f32::max);
        assert!(err < 1e-4, "{err}");
        assert!(Fft::new(5).is_none());
        assert!(Fft::new(0).is_none());
        assert!(Fft::new(10).is_none());
    }
}
