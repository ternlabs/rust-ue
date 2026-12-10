// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! Polar code, TS 38.212 clauses 5.3.1 (input interleaving, encoding) and
//! 5.4.1 (sub-block interleaving, bit selection), for the case with no
//! parity-check bits (n_PC = 0) and no coded-bit interleaving (I_BIL = 0):
//! PBCH and the DCI formats. The decoders work on LLRs (log P(0)/P(1)),
//! min-sum: successive cancellation (SC), and CRC-aided SC list
//! (Tal-Vardy, IEEE Trans. IT 61(5) 2015; path metric of Balatsoukas-
//! Stimming et al., IEEE Trans. SP 63(19) 2015), both written from the
//! encoder's recursion d = u G_N, G_N = [[1,0],[1,1]]^(kron n).
//! Tables: `super::tables`.
//!
//! PBCH (E > N) uses repetition only. The puncturing and shortening paths
//! are for the DCI; so far they are checked only by round trips
//! through our own encoder, not against a gNB.

use super::tables::{PI_IL_MAX, POLAR_Q, SUBBLOCK_P};

/// The parameters of one polar code block.
#[derive(Clone, Debug)]
pub struct PolarCode {
    /// payload bits including CRC
    pub k: usize,
    /// rate-matched length
    pub e: usize,
    /// mother code length
    pub n: usize,
    /// input interleaving (I_IL) on
    pub il: bool,
    /// info[i]: u_i carries an information bit
    info: Vec<bool>,
    /// Pi(k) of clause 5.3.1.1 (identity when !il)
    pi: Vec<usize>,
    /// cnt[i]: information bits among u_0 .. u_(i-1), N + 1 entries, so
    /// that a decoder node knows in O(1) whether it is frozen-only or
    /// information-only
    cnt: Vec<u16>,
    /// rate recovery, clauses 5.4.1.1-2 backwards: emap[m] is the
    /// position in d of rate-matched bit m
    emap: Vec<u16>,
    /// d before any received LLR goes in: +inf (1e9) at shortened
    /// positions, known zeros; 0 elsewhere
    d0: Vec<f32>,
}

/// N of clause 5.3.1 (n_min = 5, R_min = 1/8).
pub fn mother_length(k: usize, e: usize, n_max: u32) -> usize {
    let ceil_log2 = |x: usize| usize::BITS - (x - 1).leading_zeros();
    let le = ceil_log2(e);
    let n1 = if (e as f64) <= (9.0 / 8.0) * (1usize << (le - 1)) as f64 && (k as f64 / e as f64) < 9.0 / 16.0 {
        le - 1
    } else {
        le
    };
    let n2 = ceil_log2(8 * k); // ceil(log2(K / R_min))
    let n = n1.min(n2).min(n_max).max(5);
    1 << n
}

impl PolarCode {
    /// A code with n_PC = 0. `n_max` is 9 for DL, 10 for UL.
    pub fn new(k: usize, e: usize, n_max: u32, il: bool) -> Self {
        let n = mother_length(k, e, n_max);
        assert!(k <= n && k <= e, "K={k} E={e} N={n}");
        // Q_F,tmp of clause 5.4.1.1: the bits that rate matching removes.
        let mut frozen_tmp = vec![false; n];
        if e < n {
            let sb = n / 32;
            // J(n): position in d of output bit n of the sub-block interleaver
            let j = |m: usize| SUBBLOCK_P[32 * m / n] as usize * sb + m % sb;
            if (k as f64 / e as f64) <= 7.0 / 16.0 {
                // puncturing: the first N - E outputs
                for m in 0..n - e {
                    frozen_tmp[j(m)] = true;
                }
                let (nf, ef) = (n as f64, e as f64);
                let t = if ef >= 0.75 * nf { (0.75 * nf - ef / 2.0).ceil() } else { (0.5625 * nf - ef / 4.0).ceil() };
                let t = t.max(0.0) as usize;
                for f in frozen_tmp.iter_mut().take(t) {
                    *f = true;
                }
            } else {
                // shortening: the last N - E outputs
                for m in e..n {
                    frozen_tmp[j(m)] = true;
                }
            }
        }
        // Q_0^(N-1) in ascending reliability; Q_I = the K most reliable not in Q_F,tmp
        let mut info = vec![false; n];
        let mut left = k;
        for &q in POLAR_Q.iter().rev() {
            let q = q as usize;
            if left == 0 {
                break;
            }
            if q < n && !frozen_tmp[q] {
                info[q] = true;
                left -= 1;
            }
        }
        assert_eq!(left, 0);
        let pi = if il {
            let kmax = PI_IL_MAX.len();
            PI_IL_MAX.iter().map(|&p| p as usize).filter(|&p| p >= kmax - k).map(|p| p - (kmax - k)).collect()
        } else {
            (0..k).collect()
        };
        let cnt = std::iter::once(0)
            .chain(info.iter().scan(0u16, |c, &b| {
                *c += b as u16;
                Some(*c)
            }))
            .collect();
        // y_m = d_J(m) (sub-block interleaving), then bit selection
        let sb = n / 32;
        let j = |m: usize| SUBBLOCK_P[32 * m / n] as usize * sb + m % sb;
        let shorten = e < n && (k as f64 / e as f64) > 7.0 / 16.0;
        let emap = (0..e)
            .map(|m| {
                let y = if e >= n {
                    m % n // repetition
                } else if shorten {
                    m
                } else {
                    m + n - e // puncturing
                };
                j(y) as u16
            })
            .collect();
        let mut d0 = vec![0.0; n];
        if shorten {
            for m in e..n {
                d0[j(m)] = 1e9;
            }
        }
        PolarCode { k, e, n, il, info, pi, cnt, emap, d0 }
    }

    /// Encode c (K bits, CRC included) to the rate-matched e (E bits).
    pub fn encode(&self, c: &[u8]) -> Vec<u8> {
        assert_eq!(c.len(), self.k);
        // c'_k = c_Pi(k); u_n = c'_k for n in Q_I, in increasing n
        let mut u = vec![0u8; self.n];
        let mut it = self.pi.iter().map(|&p| c[p]);
        for (i, ui) in u.iter_mut().enumerate() {
            if self.info[i] {
                *ui = it.next().unwrap();
            }
        }
        // d = u G_N, in place
        let mut h = 1;
        while h < self.n {
            for blk in (0..self.n).step_by(2 * h) {
                for i in blk..blk + h {
                    u[i] ^= u[i + h];
                }
            }
            h *= 2;
        }
        let d = u;
        // sub-block interleaving y_n = d_J(n), then bit selection
        let sb = self.n / 32;
        let y: Vec<u8> = (0..self.n).map(|m| d[SUBBLOCK_P[32 * m / self.n] as usize * sb + m % sb]).collect();
        let ku = self.k as f64 / self.e as f64;
        (0..self.e)
            .map(|m| {
                if self.e >= self.n {
                    y[m % self.n]
                } else if ku <= 7.0 / 16.0 {
                    y[m + self.n - self.e] // puncturing
                } else {
                    y[m] // shortening
                }
            })
            .collect()
    }

    /// Decode E LLRs to K hard bits (CRC still attached), successive
    /// cancellation. LLR > 0 means bit 0.
    pub fn decode(&self, llr_e: &[f32]) -> Vec<u8> {
        let mut c = Vec::new();
        self.decode_into(llr_e, &mut c);
        c
    }

    /// `decode` into the caller's buffer, which ends up K long.
    pub fn decode_into(&self, llr_e: &[f32], c: &mut Vec<u8>) {
        SCRATCH.with_borrow_mut(|s| {
            s.fit(self.n, 1);
            self.d_llr(llr_e, &mut s.llr[..self.n]);
            sc(&mut s.llr, &mut s.bits, &self.cnt, &mut s.u[..self.n]);
            c.clear();
            c.resize(self.k, 0);
            let cp = self.info.iter().zip(&s.u).filter(|(&i, _)| i).map(|(_, &b)| b);
            for (&p, b) in self.pi.iter().zip(cp) {
                c[p] = b;
            }
        })
    }

    /// CRC-aided successive-cancellation list decoding: keep the `l` most
    /// likely paths (min-sum path metric, the sum of |LLR| over decisions
    /// against an LLR's sign), then return the most likely one that
    /// `accept` takes (the caller's CRC check), or None. With `l` = 1 it
    /// is SC. Each accepted candidate beyond the first costs the CRC
    /// about log2(l) bits of protection against a false decode.
    pub fn decode_list(&self, llr_e: &[f32], l: usize, accept: impl Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
        let l = l.max(1);
        assert!(l <= u16::MAX as usize);
        SCRATCH.with_borrow_mut(|s| {
            s.fit(self.n, l);
            self.d_llr(llr_e, &mut s.llr[..self.n]);
            let Scratch { llr, bits, par, ls, .. } = s;
            ls.pm.clear();
            ls.pm.push(0.0);
            ls.hist.clear();
            let np = scl(llr, bits, par, &self.cnt, 1, l, ls);
            let mut order: Vec<usize> = (0..np).collect();
            order.sort_by(|&a, &b| ls.pm[a].total_cmp(&ls.pm[b]));
            let mut c = vec![0u8; self.k];
            for i in order {
                // the path's info bits, back through the forks that made it
                let mut p = i;
                for j in (0..self.k).rev() {
                    let (q, b) = ls.hist[j * l + p];
                    c[self.pi[j]] = b;
                    p = q as usize;
                }
                if accept(&c) {
                    return Some(c);
                }
            }
            None
        })
    }

    /// The decoder's input: E LLRs back to the N LLRs of d, into `d`.
    /// Repeated bits add up in received order.
    fn d_llr(&self, llr_e: &[f32], d: &mut [f32]) {
        assert_eq!(llr_e.len(), self.e);
        d.copy_from_slice(&self.d0);
        if self.e >= self.n {
            for (&p, &l) in self.emap.iter().zip(llr_e) {
                d[p as usize] += l;
            }
        } else {
            for (&p, &l) in self.emap.iter().zip(llr_e) {
                d[p as usize] = l;
            }
        }
    }
}

thread_local! {
    static SCRATCH: std::cell::RefCell<Scratch> = std::cell::RefCell::new(Scratch::default());
}

/// The decoders' buffers, kept per thread so that a decode allocates only
/// its result. Laid out per tree level, root first: level d holds subtrees
/// of m = N >> d bits, and every level sits after the one above it, so a
/// node splits off its children's space with one `split_at_mut`.
#[derive(Default)]
struct Scratch {
    /// per level: L paths x m LLRs
    llr: Vec<f32>,
    /// per level: L x m output code bits, then L x m/2 saved left-child bits
    bits: Vec<u8>,
    /// per level: L output parents, then L saved left-child parents
    par: Vec<u16>,
    ls: ListState,
    u: Vec<u8>,
}

/// Path state of the list decoder, outside the tree.
#[derive(Default)]
struct ListState {
    /// path metrics, by current path index
    pm: Vec<f32>,
    /// pm being rebuilt at a fork
    pm_next: Vec<f32>,
    /// fork candidates: (metric, parent, bit)
    cand: Vec<(f32, u16, u8)>,
    /// per information bit, in u order: for each path after the fork, its
    /// parent before it and the bit it took; L entries per bit
    hist: Vec<(u16, u8)>,
}

impl Scratch {
    fn fit(&mut self, n: usize, l: usize) {
        fn need<T: Default + Clone>(x: &mut Vec<T>, len: usize) {
            if x.len() < len {
                x.resize(len, T::default());
            }
        }
        need(&mut self.llr, 2 * l * n);
        need(&mut self.bits, 3 * l * n);
        need(&mut self.par, 2 * l * (n.trailing_zeros() as usize + 1));
        need(&mut self.u, n);
    }
}

/// The f (check-node) step, min-sum.
#[inline]
fn f_min(a: f32, b: f32) -> f32 {
    a.signum() * b.signum() * a.abs().min(b.abs())
}

/// The g (variable-node) step given the left half's code bit.
#[inline]
fn g_step(a: f32, b: f32, v: u8) -> f32 {
    b + if v == 0 { a } else { -a }
}

/// List decoding over one subtree of m = `cnt.len() - 1` bits. On entry,
/// `llr[p m .. (p+1) m]` are the subtree's code-bit LLRs on path p, for
/// the `np` current paths; `llr`, `bits` and `par` past this level's part
/// are the children's. Paths may fork and die inside (`ls` tracks them).
/// Returns the path count after it; for each path r of those,
/// `bits[r m ..]` are its re-encoded code bits and `par[r]` the entry path
/// it came from.
fn scl(
    llr: &mut [f32],
    bits: &mut [u8],
    par: &mut [u16],
    cnt: &[u16],
    np: usize,
    lmax: usize,
    ls: &mut ListState,
) -> usize {
    let m = cnt.len() - 1;
    if cnt[m] == cnt[0] {
        // frozen subtree: the all-zero word; its metric is the cost of
        // every code bit that the LLRs say is a one (exact for min-sum)
        for p in 0..np {
            ls.pm[p] += llr[p * m..(p + 1) * m].iter().filter(|&&v| v < 0.0).map(|v| -v).sum::<f32>();
            par[p] = p as u16;
        }
        bits[..np * m].fill(0);
        return np;
    }
    if m == 1 {
        // an information bit: every path forks, the best lmax survive;
        // ties keep bit 0 first, as SC does (the sort is stable)
        ls.cand.clear();
        for (p, (&v, &pm)) in llr[..np].iter().zip(&ls.pm[..np]).enumerate() {
            ls.cand.push((pm + if v < 0.0 { -v } else { 0.0 }, p as u16, 0));
            ls.cand.push((pm + if v > 0.0 { v } else { 0.0 }, p as u16, 1));
        }
        ls.cand.sort_by(|a, b| a.0.total_cmp(&b.0));
        ls.cand.truncate(lmax);
        ls.pm_next.clear();
        for (r, &(pm, p, b)) in ls.cand.iter().enumerate() {
            ls.pm_next.push(pm);
            bits[r] = b;
            par[r] = p;
            ls.hist.push((p, b));
        }
        ls.hist.resize(ls.hist.len() + lmax - ls.cand.len(), (0, 0));
        std::mem::swap(&mut ls.pm, &mut ls.pm_next);
        return ls.cand.len();
    }
    let h = m / 2;
    let (lnode, lchild) = llr.split_at_mut(lmax * m);
    let (bnode, bchild) = bits.split_at_mut(lmax * m + lmax * h);
    let (bout, bva) = bnode.split_at_mut(lmax * m);
    let (pnode, pchild) = par.split_at_mut(2 * lmax);
    let (pout, pa) = pnode.split_at_mut(lmax);
    for p in 0..np {
        let l = &lnode[p * m..(p + 1) * m];
        for (o, (&a, &b)) in lchild[p * h..(p + 1) * h].iter_mut().zip(l[..h].iter().zip(&l[h..])) {
            *o = f_min(a, b);
        }
    }
    let na = scl(lchild, bchild, pchild, &cnt[..=h], np, lmax, ls);
    bva[..na * h].copy_from_slice(&bchild[..na * h]);
    pa[..na].copy_from_slice(&pchild[..na]);
    for q in 0..na {
        let l = &lnode[pa[q] as usize * m..(pa[q] as usize + 1) * m];
        let v = &bva[q * h..(q + 1) * h];
        for (i, o) in lchild[q * h..(q + 1) * h].iter_mut().enumerate() {
            *o = g_step(l[i], l[h + i], v[i]);
        }
    }
    let nb = scl(lchild, bchild, pchild, &cnt[h..], na, lmax, ls);
    for r in 0..nb {
        let q = pchild[r] as usize;
        let vb = &bchild[r * h..(r + 1) * h];
        let o = &mut bout[r * m..(r + 1) * m];
        for i in 0..h {
            o[i] = bva[q * h + i] ^ vb[i];
        }
        o[h..].copy_from_slice(vb);
        pout[r] = pa[q];
    }
    nb
}

/// Successive cancellation over one subtree of m = `cnt.len() - 1` bits:
/// `llr[..m]` are its code-bit LLRs (the rest is its children's space,
/// as `bits[m..]` is), `cnt` its information-bit prefix counts (m + 1
/// entries, see `PolarCode::cnt`). Writes the decided u
/// bits to `u` and the subtree's re-encoded code bits to `bits[..m]`.
fn sc(llr: &mut [f32], bits: &mut [u8], cnt: &[u16], u: &mut [u8]) {
    let n = cnt.len() - 1;
    let k = (cnt[n] - cnt[0]) as usize;
    // a frozen-only subtree decodes to zeros; an information-only one to
    // the hard decisions of its LLRs (SC decides the same bits there), and
    // its u bits are their polar transform (the transform is its own
    // inverse). An LLR of exactly 0 breaks the tie differently in the
    // two forms, so such a node takes the long way.
    if k == 0 {
        u.fill(0);
        bits[..n].fill(0);
        return;
    }
    if k == n && llr[..n].iter().all(|&v| v != 0.0) {
        for (b, &v) in bits[..n].iter_mut().zip(&llr[..n]) {
            *b = (v < 0.0) as u8;
        }
        u.copy_from_slice(&bits[..n]);
        let mut h = 1;
        while h < n {
            for blk in (0..n).step_by(2 * h) {
                for i in blk..blk + h {
                    u[i] ^= u[i + h];
                }
            }
            h *= 2;
        }
        return;
    }
    if n == 1 {
        u[0] = (llr[0] < 0.0) as u8;
        bits[0] = u[0];
        return;
    }
    let h = n / 2;
    let (l, lc) = llr.split_at_mut(n);
    let (b, bc) = bits.split_at_mut(n);
    let (ua, ub) = u.split_at_mut(h);
    if cnt[h] == cnt[0] {
        // a frozen-only left half is zeros, whatever its LLRs
        ua.fill(0);
        b[..h].fill(0);
    } else {
        // d = (vA xor vB, vB): LLR of vA is the box-plus of both halves
        for (o, (&a, &c)) in lc[..h].iter_mut().zip(l[..h].iter().zip(&l[h..])) {
            *o = f_min(a, c);
        }
        sc(lc, bc, &cnt[..=h], ua);
        b[..h].copy_from_slice(&bc[..h]);
    }
    // given vA: vB is seen twice, as d2 and as d1 xor vA
    for (i, o) in lc[..h].iter_mut().enumerate() {
        *o = g_step(l[i], l[h + i], b[i]);
    }
    sc(lc, bc, &cnt[h..], ub);
    let (b1, b2) = b.split_at_mut(h);
    for (x, &y) in b1.iter_mut().zip(&bc[..h]) {
        *x ^= y;
    }
    b2.copy_from_slice(&bc[..h]);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plain SC to the leaves, the form before the subtree shortcuts.
    fn sc_ref(l: &[f32], info: &[bool], u: &mut [u8]) -> Vec<u8> {
        let n = l.len();
        if n == 1 {
            let b = if info[0] { (l[0] < 0.0) as u8 } else { 0 };
            u[0] = b;
            return vec![b];
        }
        let h = n / 2;
        let (l1, l2) = l.split_at(h);
        let la: Vec<f32> = l1.iter().zip(l2).map(|(&a, &b)| a.signum() * b.signum() * a.abs().min(b.abs())).collect();
        let (ua, ub) = u.split_at_mut(h);
        let va = sc_ref(&la, &info[..h], ua);
        let lb: Vec<f32> = l1.iter().zip(l2).zip(&va).map(|((&a, &b), &v)| b + if v == 0 { a } else { -a }).collect();
        let vb = sc_ref(&lb, &info[h..], ub);
        let mut out: Vec<u8> = va.iter().zip(&vb).map(|(a, b)| a ^ b).collect();
        out.extend_from_slice(&vb);
        out
    }

    /// Rate recovery as clauses 5.4.1.1-2 read, bit selection then
    /// sub-block interleaving undone in turn.
    fn d_llr_ref(code: &PolarCode, llr_e: &[f32]) -> Vec<f32> {
        let (n, e) = (code.n, code.e);
        let mut y = vec![0.0f32; n];
        if e >= n {
            for (m, &l) in llr_e.iter().enumerate() {
                y[m % n] += l;
            }
        } else if code.k as f64 / e as f64 <= 7.0 / 16.0 {
            for (m, &l) in llr_e.iter().enumerate() {
                y[m + n - e] = l;
            }
        } else {
            for (m, v) in y.iter_mut().enumerate() {
                *v = if m < e { llr_e[m] } else { 1e9 };
            }
        }
        let sb = n / 32;
        let mut d = vec![0.0; n];
        for (m, &v) in y.iter().enumerate() {
            d[SUBBLOCK_P[32 * m / n] as usize * sb + m % sb] = v;
        }
        d
    }

    #[test]
    fn d_llr_matches_the_clauses() {
        let mut seed = 7u32;
        // repetition, puncturing, shortening; DCI and PBCH sizes
        for (k, e) in
            [(63, 108), (63, 216), (63, 432), (63, 864), (63, 1728), (56, 864), (40, 100), (200, 300), (30, 400)]
        {
            let code = PolarCode::new(k, e, 9, true);
            let l: Vec<f32> = (0..e).map(|_| gauss(&mut seed)).collect();
            let mut d = vec![0.0; code.n];
            code.d_llr(&l, &mut d);
            let r = d_llr_ref(&code, &l);
            assert!(d.iter().zip(&r).all(|(a, b)| a.to_bits() == b.to_bits()), "K={k} E={e}");
        }
    }

    #[test]
    fn sc_shortcuts_match_plain_sc() {
        let mut s = 99u32;
        for (k, e) in [(63usize, 108usize), (63, 216), (63, 432), (64, 864), (36, 432)] {
            let code = PolarCode::new(k, e, 9, true);
            for _ in 0..200 {
                let l: Vec<f32> = (0..code.n)
                    .map(|_| {
                        s = s.wrapping_mul(1103515245).wrapping_add(12345);
                        (s >> 8) as f32 / (1u32 << 23) as f32 - 1.0
                    })
                    .collect();
                let (mut u1, mut u2) = (vec![0u8; code.n], vec![0u8; code.n]);
                let (mut lb, mut bb) = (vec![0f32; 2 * code.n], vec![0u8; 2 * code.n]);
                lb[..code.n].copy_from_slice(&l);
                sc(&mut lb, &mut bb, &code.cnt, &mut u1);
                assert_eq!(bb[..code.n], sc_ref(&l, &code.info, &mut u2)[..]);
                assert_eq!(u1, u2, "k {k} e {e}");
            }
        }
    }

    /// The list decoder before it kept its buffers: one Vec per node and a
    /// full u copy per path. The new one must decide exactly as it did.
    struct Path {
        pm: f32,
        u: Vec<u8>,
    }

    fn scl_ref(
        ls: Vec<Vec<f32>>,
        info: &[bool],
        off: usize,
        lmax: usize,
        paths: &mut Vec<Path>,
    ) -> (Vec<Vec<u8>>, Vec<usize>) {
        let n = info.len();
        let np = ls.len();
        if !info.iter().any(|&b| b) {
            for (p, l) in ls.iter().enumerate() {
                paths[p].pm += l.iter().filter(|&&v| v < 0.0).map(|v| -v).sum::<f32>();
                paths[p].u[off..off + n].fill(0);
            }
            return (vec![vec![0; n]; np], (0..np).collect());
        }
        if n == 1 {
            let mut c: Vec<(f32, usize, u8)> = Vec::new();
            for (p, l) in ls.iter().enumerate() {
                let (v, pm) = (l[0], paths[p].pm);
                c.push((pm + if v < 0.0 { -v } else { 0.0 }, p, 0));
                c.push((pm + if v > 0.0 { v } else { 0.0 }, p, 1));
            }
            c.sort_by(|a, b| a.0.total_cmp(&b.0));
            c.truncate(lmax);
            let mut next = Vec::new();
            let (mut bits, mut parent) = (Vec::new(), Vec::new());
            for &(pm, p, b) in &c {
                let mut u = paths[p].u.clone();
                u[off] = b;
                next.push(Path { pm, u });
                bits.push(vec![b]);
                parent.push(p);
            }
            *paths = next;
            return (bits, parent);
        }
        let h = n / 2;
        let la: Vec<Vec<f32>> = ls.iter().map(|l| (0..h).map(|i| f_min(l[i], l[h + i])).collect()).collect();
        let (va, pa) = scl_ref(la, &info[..h], off, lmax, paths);
        let lb: Vec<Vec<f32>> =
            va.iter().zip(&pa).map(|(v, &p)| (0..h).map(|i| g_step(ls[p][i], ls[p][h + i], v[i])).collect()).collect();
        let (vb, pb) = scl_ref(lb, &info[h..], off + h, lmax, paths);
        let out = vb
            .iter()
            .zip(&pb)
            .map(|(b, &q)| {
                let mut o: Vec<u8> = va[q].iter().zip(b).map(|(x, y)| x ^ y).collect();
                o.extend_from_slice(b);
                o
            })
            .collect();
        (out, pb.iter().map(|&q| pa[q]).collect())
    }

    /// Every path of the reference list decoder, most likely first, as c.
    fn list_ref(code: &PolarCode, llr_e: &[f32], l: usize) -> Vec<Vec<u8>> {
        let d = d_llr_ref(code, llr_e);
        let mut paths = vec![Path { pm: 0.0, u: vec![0u8; code.n] }];
        scl_ref(vec![d], &code.info, 0, l, &mut paths);
        let mut order: Vec<usize> = (0..paths.len()).collect();
        order.sort_by(|&a, &b| paths[a].pm.total_cmp(&paths[b].pm));
        order
            .into_iter()
            .map(|i| {
                let cp: Vec<u8> = paths[i].u.iter().zip(&code.info).filter(|(_, &f)| f).map(|(&b, _)| b).collect();
                let mut c = vec![0u8; code.k];
                for (kk, &p) in code.pi.iter().enumerate() {
                    c[p] = cp[kk];
                }
                c
            })
            .collect()
    }

    #[test]
    fn list_matches_the_reference() {
        // the accepted path for each rank the CRC stand-in may pick, on
        // noisy and on coarse (tie-prone) LLRs, at the sizes PDCCH uses
        let mut s = 5u32;
        for (k, e) in [(63usize, 108usize), (63, 216), (64, 864), (36, 432), (60, 72), (56, 864)] {
            let code = PolarCode::new(k, e, 9, true);
            for t in 0..60 {
                let c = bits(k, t + 1);
                let l: Vec<f32> = code
                    .encode(&c)
                    .iter()
                    .map(|&b| {
                        let v = (1.0 - 2.0 * b as f32) + 1.2 * gauss(&mut s);
                        if t % 3 == 0 {
                            (v * 2.0).round()
                        } else {
                            v
                        }
                    })
                    .collect();
                for lmax in [1usize, 2, 8] {
                    let all = list_ref(&code, &l, lmax);
                    for pick in &all {
                        let got = code.decode_list(&l, lmax, |x| x == &pick[..]);
                        assert_eq!(got.as_deref(), Some(&pick[..]), "k {k} e {e} t {t} l {lmax}");
                    }
                    // and the order: the first path accepted is the reference's first
                    let got = code.decode_list(&l, lmax, |_| true);
                    assert_eq!(got.as_ref(), all.first(), "k {k} e {e} t {t} l {lmax}");
                    let seen = std::cell::RefCell::new(Vec::new());
                    assert!(code
                        .decode_list(&l, lmax, |x| {
                            seen.borrow_mut().push(x.to_vec());
                            false
                        })
                        .is_none());
                    assert_eq!(seen.into_inner(), all, "order k {k} e {e} t {t} l {lmax}");
                }
            }
        }
    }

    /// A unit-variance Gaussian from a xorshift state (Box-Muller).
    fn gauss(s: &mut u32) -> f32 {
        let mut u = || {
            *s ^= *s << 13;
            *s ^= *s >> 17;
            *s ^= *s << 5;
            (*s as f32 + 1.0) / (u32::MAX as f32 + 2.0)
        };
        let (a, b) = (u(), u());
        (-2.0 * a.ln()).sqrt() * (std::f32::consts::TAU * b).cos()
    }

    #[test]
    fn list_of_one_is_sc() {
        let mut s = 7u32;
        for (k, e) in [(63usize, 108usize), (63, 216), (64, 864), (36, 432), (60, 72)] {
            let code = PolarCode::new(k, e, 9, true);
            for _ in 0..100 {
                let l: Vec<f32> = (0..e).map(|_| gauss(&mut s)).collect();
                assert_eq!(code.decode_list(&l, 1, |_| true), Some(code.decode(&l)), "k {k} e {e}");
            }
        }
    }

    #[test]
    fn list_decoding_beats_sc() {
        // DCI 1_0 at AL 2 (39 bits + CRC on 216 code bits), Es/N0 -1 dB;
        // a CRC stand-in: the decode must equal what was sent
        let code = PolarCode::new(63, 216, 9, true);
        let sigma = 10f32.powf(1.0 / 20.0) / 2f32.sqrt();
        let (mut s, mut e_sc, mut e_list) = (11u32, 0, 0);
        for seed in 1..300 {
            let c = bits(63, seed);
            let l: Vec<f32> =
                code.encode(&c).iter().map(|&b| (1.0 - 2.0 * b as f32) / 2f32.sqrt() + sigma * gauss(&mut s)).collect();
            e_sc += (code.decode(&l) != c) as u32;
            let found = code.decode_list(&l, 8, |x| x == &c[..]);
            assert!(found.is_none() || found.as_deref() == Some(&c[..]));
            e_list += found.is_none() as u32;
        }
        assert!(e_list * 2 < e_sc, "list {e_list} sc {e_sc}");
    }

    fn bits(k: usize, seed: u32) -> Vec<u8> {
        let mut s = seed.wrapping_mul(2_654_435_761).max(1);
        (0..k)
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 17;
                s ^= s << 5;
                (s & 1) as u8
            })
            .collect()
    }

    #[test]
    fn pbch_sizes() {
        // TS 38.212 7.1.4: K = 56, E = 864, n_max = 9, I_IL = 1 -> N = 512
        assert_eq!(mother_length(56, 864, 9), 512);
        let c = PolarCode::new(56, 864, 9, true);
        assert_eq!(c.pi.len(), 56);
        let mut p = c.pi.clone();
        p.sort();
        assert_eq!(p, (0..56).collect::<Vec<_>>());
        assert_eq!(c.info.iter().filter(|&&b| b).count(), 56);
    }

    #[test]
    fn round_trip_clean_and_noisy() {
        // repetition (PBCH), puncturing and shortening (DCI-like sizes)
        for (k, e, il) in [(56, 864, true), (40, 108, true), (60, 72, true), (39, 54, false)] {
            let code = PolarCode::new(k, e, 9, il);
            for seed in 1..20 {
                let c = bits(k, seed);
                let enc = code.encode(&c);
                assert_eq!(enc.len(), e);
                let llr: Vec<f32> = enc.iter().map(|&b| if b == 0 { 1.0 } else { -1.0 }).collect();
                assert_eq!(code.decode(&llr), c, "clean K={k} E={e}");
                // flip a few code bits with weak LLRs; repetition fixes them
                if e >= code.n {
                    let mut noisy = llr.clone();
                    for i in (0..e).step_by(97) {
                        noisy[i] *= -0.3;
                    }
                    assert_eq!(code.decode(&noisy), c, "noisy K={k} E={e}");
                }
            }
        }
    }
}
