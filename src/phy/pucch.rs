// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! PUCCH format 1 (TS 38.211 §6.3.2.2, §6.3.2.4, §6.4.1.3.1) and the
//! PUCCH resources a UE uses before its dedicated configuration
//! (TS 38.213 §9.2.1). One bit only: a HARQ-ACK (b = 1 is ACK) or a
//! positive SR (b(0) = 0, 38.213 §9.2.4). Group and sequence hopping
//! "neither": u = n_ID mod 30, v = 0.
//!
//! PUCCH format 2 (TS 38.211 §6.3.2.5, §6.4.1.3.2) for 3..11 UCI bits:
//! Reed-Muller coded (`uci`), scrambled with c_init = n_RNTI 2^15 + n_ID,
//! QPSK, on the REs of its PRBs other than the DM-RS ones (subcarriers
//! 1, 4, 7, 10 of each PRB, k = 3m + 1 from CRB 0), frequency first. The
//! number of PRBs is the least that carries the bits at maxCodeRate
//! (TS 38.213 §9.2.5.2). No intra-slot hopping.

use super::cplx::C32;
use super::ofdm::upconv_comp;
use super::pucch_tables::{OCC, PHI_12, PUCCH_COMMON};
use super::seq::gold;
use std::f64::consts::PI;

/// One PUCCH format 1 resource, PRBs counted from the UL BWP's first RB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Format1 {
    /// PRB of the first hop and of the second (equal without hopping)
    pub prb: [usize; 2],
    /// intra-slot frequency hopping (38.211 §6.3.2.4.1: assumed whenever configured)
    pub hop: bool,
    pub first_sym: usize,
    pub n_sym: usize,
    /// initial cyclic shift m_0
    pub m0: u8,
    /// orthogonal sequence index i (timeDomainOCC)
    pub occ: u8,
    /// n_ID of §6.3.2.2: hoppingId, else N_ID^cell
    pub n_id: u16,
}

/// 38.213 §9.2.1: the common resource `r_pucch` (0..15) of row `row` of
/// Table 9.2.1-1 in a BWP of `n_bwp` RBs; hopping always, OCC index 0.
/// r_PUCCH = floor(2 n_CCE,0 / N_CCE) + 2 Δ_PRI is the caller's.
pub fn common(row: u8, r_pucch: usize, n_bwp: usize, n_id: u16) -> Result<Format1, String> {
    let &(_, fmt, first, n, off, cs) = PUCCH_COMMON.get(row as usize).ok_or("pucch-ResourceCommon > 15")?;
    if fmt != 1 {
        return Err(format!("pucch-ResourceCommon {row} is format {fmt} (only format 1)"));
    }
    if r_pucch > 15 {
        return Err("r_PUCCH > 15".into());
    }
    let off = off.map_or(n_bwp / 4, |o| o as usize);
    let n_cs = cs.len();
    let (r, low_first) = if r_pucch < 8 { (r_pucch, true) } else { (r_pucch - 8, false) };
    let (lo, hi) = (off + r / n_cs, n_bwp - 1 - off - r / n_cs);
    Ok(Format1 {
        prb: if low_first { [lo, hi] } else { [hi, lo] },
        hop: true,
        first_sym: first as usize,
        n_sym: n as usize,
        m0: cs[r % n_cs],
        occ: 0,
        n_id,
    })
}

/// 38.211 §6.3.2.2.2: n_cs(n_s, l) for symbol `l` of slot `n_s` (in the frame).
fn n_cs(c: &[u8], n_s: usize, l: usize) -> usize {
    (0..8).map(|m| (c[8 * 14 * n_s + 8 * l + m] as usize) << m).sum()
}

/// r_{u,v}^{α}(n) = e^{jαn} r̄_{u,v}(n), M_ZC = 12 (38.211 §5.2.2, §5.2.2.2).
fn low_papr(u: usize, alpha: f64) -> [C32; 12] {
    let mut r = [C32::ZERO; 12];
    for (n, v) in r.iter_mut().enumerate() {
        *v = C32::cis(alpha * n as f64 + PHI_12[u][n] as f64 * PI / 4.0);
    }
    r
}

impl Format1 {
    /// Symbols of hop 0 (38.211 §6.3.2.4.1: floor(N/2) with hopping).
    fn hop0_len(&self) -> usize {
        if self.hop {
            self.n_sym / 2
        } else {
            self.n_sym
        }
    }

    /// The PRB of PUCCH symbol `l` (0 = the first PUCCH symbol).
    pub fn prb_of(&self, l: usize) -> usize {
        self.prb[usize::from(l >= self.hop0_len())]
    }

    /// The 12 REs of each PUCCH symbol: `(slot symbol, PRB, values)`.
    /// DM-RS on the even PUCCH symbols, data d(0) r on the odd ones, each
    /// spread by w_i(m) over the symbols of its hop (§6.3.2.4.1, §6.4.1.3.1).
    pub fn res(&self, slot: usize, bit: u8) -> Result<Vec<(usize, usize, [C32; 12])>, String> {
        if !(4..=14).contains(&self.n_sym) || self.first_sym + self.n_sym > 14 {
            return Err("PUCCH format 1 is 4..14 symbols inside the slot".into());
        }
        let u = (self.n_id % 30) as usize;
        let c = gold(self.n_id as u32, 8 * 14 * 10);
        let s = std::f64::consts::FRAC_1_SQRT_2 as f32;
        // 5.1.2 BPSK
        let d = C32::new(s * (1.0 - 2.0 * bit as f32), s * (1.0 - 2.0 * bit as f32));
        let h0 = self.hop0_len();
        let mut out = Vec::with_capacity(self.n_sym);
        for l in 0..self.n_sym {
            let (start, len) = if l < h0 { (0, h0) } else { (h0, self.n_sym - h0) };
            let dmrs = l % 2 == 0;
            // the symbols of this kind in this hop; m is l's place among them
            let kind: Vec<usize> = (start..start + len).filter(|&x| (x % 2 == 0) == dmrs).collect();
            let n_sf = kind.len();
            let m = kind.iter().position(|&x| x == l).expect("l in its hop");
            let phases = OCC[n_sf - 1].get(self.occ as usize).ok_or("timeDomainOCC >= N_SF")?;
            let w = C32::cis(2.0 * PI * phases[m] as f64 / n_sf as f64);
            let ls = self.first_sym + l;
            let alpha = 2.0 * PI / 12.0 * ((self.m0 as usize + n_cs(&c, slot % 10, ls)) % 12) as f64;
            let mut r = low_papr(u, alpha);
            let k = if dmrs { w } else { w * d };
            r.iter_mut().for_each(|v| *v *= k);
            out.push((ls, self.prb_of(l), r));
        }
        Ok(out)
    }

    /// Resource grid rows (14 symbols, `12 n_bwp` subcarriers from the
    /// BWP's first RB) with the §5.4 phase of carrier `f0_hz` (0 = none)
    /// put in, the inverse of what a receiver takes out; amplitude `amp`.
    pub fn grid(&self, slot: usize, bit: u8, n_bwp: usize, amp: f32, f0_hz: u64) -> Result<Vec<Vec<C32>>, String> {
        let mut g = vec![vec![C32::ZERO; 12 * n_bwp]; 14];
        for (l, prb, v) in self.res(slot, bit)? {
            let p = if f0_hz != 0 { upconv_comp(f0_hz, l).conj() } else { C32::new(1.0, 0.0) };
            let row = g[l].get_mut(12 * prb..12 * prb + 12).ok_or("PUCCH PRB outside the BWP")?;
            for (x, y) in row.iter_mut().zip(v) {
                *x = (y * p).scale(amp);
            }
        }
        Ok(g)
    }
}

/// One PUCCH format 2 resource, PRBs counted from the UL BWP's first RB.
#[derive(Clone, Debug, PartialEq)]
pub struct Format2 {
    pub prb: usize,
    /// nrofPRBs: the most it may use
    pub n_prb: usize,
    pub first_sym: usize,
    /// 1 or 2
    pub n_sym: usize,
    /// maxCodeRate r (TS 38.213 Table 9.2.5.2-1)
    pub max_rate: f32,
    /// data scrambling n_ID: dataScramblingIdentityPUSCH, else N_ID^cell
    pub n_id: u16,
    /// DM-RS N_ID^0: scramblingID0, else N_ID^cell
    pub n_id0: u16,
    /// the C-RNTI (n_RNTI)
    pub rnti: u16,
}

/// The DM-RS subcarriers of a PRB (§6.4.1.3.2.2: k = 3m + 1).
const DMRS_SC: [usize; 4] = [1, 4, 7, 10];
const DATA_SC: [usize; 8] = [0, 2, 3, 5, 6, 8, 9, 11];

impl Format2 {
    /// TS 38.213 §9.2.5.2: the least M_RB with A ≤ M 8 N_symb 2 r (no CRC
    /// for A ≤ 11).
    pub fn prbs_for(&self, a_len: usize) -> Result<usize, String> {
        (1..=self.n_prb)
            .find(|m| a_len as f32 <= (m * 8 * self.n_sym * 2) as f32 * self.max_rate)
            .ok_or(format!("{a_len} UCI bits do not fit {} PRBs of format 2", self.n_prb))
    }

    /// `(slot symbol, PRB, values)` for each PRB of each symbol, carrying
    /// UCI bits `a` in slot `slot` of the frame; `bwp_crb` is the CRB of
    /// the BWP's RB 0.
    pub fn res(&self, slot: usize, a: &[u8], bwp_crb: usize) -> Result<Vec<(usize, usize, [C32; 12])>, String> {
        if !(1..=2).contains(&self.n_sym) || self.first_sym + self.n_sym > 14 {
            return Err("PUCCH format 2 is 1 or 2 symbols inside the slot".into());
        }
        let m_rb = self.prbs_for(a.len())?;
        let e_tot = 16 * self.n_sym * m_rb; // 38.212 Table 6.3.1.4-1
        let e = super::uci::rate_match(&super::uci::rm_encode(a)?, e_tot);
        let c = gold(((self.rnti as u32) << 15) + self.n_id as u32, e_tot);
        let s = std::f64::consts::FRAC_1_SQRT_2 as f32;
        let q = |b0: u8, b1: u8| C32::new(s * (1.0 - 2.0 * b0 as f32), s * (1.0 - 2.0 * b1 as f32));
        let mut d = (0..e_tot / 2).map(|i| q(e[2 * i] ^ c[2 * i], e[2 * i + 1] ^ c[2 * i + 1]));
        let top = 4 * (bwp_crb + self.prb + m_rb);
        let mut out = vec![];
        for l in self.first_sym..self.first_sym + self.n_sym {
            let n0 = self.n_id0 as u64;
            let ci = ((1u64 << 17) * (14 * (slot % 10) as u64 + l as u64 + 1) * (2 * n0 + 1) + 2 * n0) % (1 << 31);
            let r = gold(ci as u32, 2 * top);
            for p in self.prb..self.prb + m_rb {
                let mut v = [C32::ZERO; 12];
                for (i, &k) in DMRS_SC.iter().enumerate() {
                    let m = 4 * (bwp_crb + p) + i;
                    v[k] = q(r[2 * m], r[2 * m + 1]);
                }
                for &k in &DATA_SC {
                    v[k] = d.next().ok_or("format 2 symbols short")?;
                }
                out.push((l, p, v));
            }
        }
        Ok(out)
    }

    /// Resource grid rows as [`Format1::grid`] does them.
    pub fn grid(
        &self,
        slot: usize,
        a: &[u8],
        bwp_crb: usize,
        n_bwp: usize,
        amp: f32,
        f0_hz: u64,
    ) -> Result<Vec<Vec<C32>>, String> {
        let mut g = vec![vec![C32::ZERO; 12 * n_bwp]; 14];
        for (l, prb, v) in self.res(slot, a, bwp_crb)? {
            let p = if f0_hz != 0 { upconv_comp(f0_hz, l).conj() } else { C32::new(1.0, 0.0) };
            let row = g[l].get_mut(12 * prb..12 * prb + 12).ok_or("PUCCH PRB outside the BWP")?;
            for (x, y) in row.iter_mut().zip(v) {
                *x = (y * p).scale(amp);
            }
        }
        Ok(g)
    }
}

/// The `a_len` UCI bits a received format 2 carries: a channel estimate
/// per PRB and symbol from its DM-RS, then the best Reed-Muller word.
/// For tests and the loopback check.
pub fn detect2(
    p: &Format2,
    slot: usize,
    a_len: usize,
    bwp_crb: usize,
    grid: &[Vec<C32>],
    f0_hz: u64,
) -> Result<Vec<u8>, String> {
    let m_rb = p.prbs_for(a_len)?;
    let e_tot = 16 * p.n_sym * m_rb;
    // the references for the all-zero word give the DM-RS and the scrambling
    let zero = p.res(slot, &vec![0; a_len], bwp_crb)?;
    let mut soft = Vec::with_capacity(e_tot);
    for (l, prb, r) in &zero {
        let comp = if f0_hz != 0 { upconv_comp(f0_hz, *l) } else { C32::new(1.0, 0.0) };
        let y: Vec<C32> = grid[*l]
            .get(12 * prb..12 * prb + 12)
            .ok_or("PUCCH PRB outside the grid")?
            .iter()
            .map(|v| *v * comp)
            .collect();
        let h = DMRS_SC.iter().fold(C32::ZERO, |s, &k| s + y[k].mul_conj(r[k]));
        for &k in &DATA_SC {
            // equalized, signed against the all-zero word's symbol: + where e_k = 0
            let x = y[k].mul_conj(h);
            soft.push(x.re * r[k].re.signum());
            soft.push(x.im * r[k].im.signum());
        }
    }
    // soft > 0: the bit equals the all-zero word's coded bit (0) after descrambling
    super::uci::rm_decode(&soft, a_len)
}

/// The bit a received format 1 carries: correlate each data RE with the
/// DM-RS of its hop (no OCC other than index 0); returns (bit, |metric|).
/// For tests and the loopback check.
pub fn detect(p: &Format1, slot: usize, grid: &[Vec<C32>], f0_hz: u64) -> Result<(u8, f32), String> {
    let refs = p.res(slot, 0)?;
    // per hop: (DM-RS sum, data sum)
    let mut hops = [(C32::ZERO, C32::ZERO); 2];
    for (i, (l, prb, r)) in refs.iter().enumerate() {
        let comp = if f0_hz != 0 { upconv_comp(f0_hz, *l) } else { C32::new(1.0, 0.0) };
        let y = grid[*l].get(12 * prb..12 * prb + 12).ok_or("PUCCH PRB outside the grid")?;
        let z = y.iter().zip(r).fold(C32::ZERO, |s, (a, b)| s + (*a * comp).mul_conj(*b));
        let h = &mut hops[usize::from(p.hop && i >= p.hop0_len())];
        if i % 2 == 0 {
            h.0 += z;
        } else {
            h.1 += z;
        }
    }
    let acc = hops.iter().fold(C32::ZERO, |s, (dm, da)| s + da.mul_conj(*dm));
    // reference built for b = 0: data / DM-RS = 1 for b = 0, -1 for b = 1
    Ok((u8::from(acc.re < 0.0), acc.abs()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn common_row_11_matches_the_cell() {
        // pucch-ResourceCommon 11, N_BWP 52: r = 0 is PRB 0 then 51, CS 0 (the gNB log's prb1=0 prb2=51 cs=0)
        let p = common(11, 0, 52, 1).unwrap();
        assert_eq!((p.prb, p.m0, p.first_sym, p.n_sym, p.hop), ([0, 51], 0, 0, 14, true));
        assert_eq!(common(11, 1, 52, 1).unwrap().m0, 6);
        assert_eq!(common(11, 2, 52, 1).unwrap().prb, [1, 50]);
        // r >= 8 starts at the top
        assert_eq!(common(11, 8, 52, 1).unwrap().prb, [51, 0]);
        // row 15: floor(N_BWP / 4)
        assert_eq!(common(15, 0, 52, 1).unwrap().prb, [13, 38]);
        assert!(common(0, 0, 52, 1).is_err(), "format 0");
    }

    #[test]
    fn spreading_lengths_follow_the_tables() {
        // 14 symbols: no hopping 7 data + 7 DM-RS; hopping 3 + 4 data, 4 + 3 DM-RS
        let p = Format1 { prb: [4, 4], hop: false, first_sym: 0, n_sym: 14, m0: 0, occ: 6, n_id: 1 };
        assert!(p.res(0, 1).is_ok(), "occ 6 < N_SF 7");
        let h = Format1 { hop: true, prb: [0, 51], ..p.clone() };
        assert!(h.res(0, 1).is_err(), "occ 6 >= N_SF 3 with hopping");
        let h = Format1 { occ: 0, ..h };
        let r = h.res(3, 1).unwrap();
        assert_eq!(r.iter().filter(|x| x.1 == 0).count(), 7);
        assert_eq!(r[6].1, 0);
        assert_eq!(r[7].1, 51);
    }

    #[test]
    fn base_sequences_are_unit_and_shifts_orthogonal() {
        let a = low_papr(1, 0.0);
        let b = low_papr(1, 2.0 * PI / 12.0 * 6.0);
        let z: C32 = a.iter().zip(&b).fold(C32::ZERO, |s, (x, y)| s + x.mul_conj(*y));
        assert!(z.abs() < 1e-4, "cyclic shifts 0 and 6");
        assert!(a.iter().all(|v| (v.abs() - 1.0).abs() < 1e-6));
    }

    #[test]
    fn ack_and_sr_round_trip() {
        let f0 = 1_747_500_000;
        for (p, slot) in [(common(11, 0, 52, 1).unwrap(), 7usize), (common(11, 3, 52, 1).unwrap(), 2)] {
            for bit in [0u8, 1] {
                let g = p.grid(slot, bit, 52, 0.3, f0).unwrap();
                let (b, m) = detect(&p, slot, &g, f0).unwrap();
                assert_eq!(b, bit);
                assert!(m > 1.0);
                // another slot's cyclic shift hopping does not match
                let (_, m2) = detect(&p, slot + 1, &g, f0).unwrap();
                assert!(m2 < 0.5 * m, "{m2} vs {m}");
            }
        }
    }

    fn f2() -> Format2 {
        Format2 { prb: 7, n_prb: 1, first_sym: 4, n_sym: 2, max_rate: 0.35, n_id: 1, n_id0: 1, rnti: 0x4601 }
    }

    #[test]
    fn format2_round_trip_and_layout() {
        let f0 = 1_747_500_000;
        let p = f2();
        for a in [vec![1u8, 0, 1, 1], vec![0, 1, 1, 1, 1], vec![1; 11]] {
            let g = p.grid(6, &a, 0, 52, 0.3, f0).unwrap();
            assert_eq!(detect2(&p, 6, a.len(), 0, &g, f0).unwrap(), a);
            // only PRB 7 of symbols 4 and 5 carry anything
            for (l, row) in g.iter().enumerate() {
                for (k, v) in row.iter().enumerate() {
                    assert_eq!(v.abs() > 0.0, (4..6).contains(&l) && k / 12 == 7, "l={l} k={k}");
                }
            }
            // another RNTI scrambles the data REs otherwise (a 4-bit word can
            // still decode by chance, so compare the symbols, not the word)
            let q = Format2 { rnti: 0x4602, ..p.clone() };
            let (x, y) = (p.res(6, &a, 0).unwrap(), q.res(6, &a, 0).unwrap());
            let differ = x.iter().zip(&y).flat_map(|(u, v)| DATA_SC.map(|k| u.2[k] != v.2[k])).filter(|&d| d).count();
            assert!(differ >= 4, "{differ} of 16");
        }
        // the DM-RS counts from CRB 0: a BWP that starts higher moves its m
        let a = [1u8, 1, 0, 0];
        let lo = p.res(6, &a, 0).unwrap();
        let hi = p.res(6, &a, 3).unwrap();
        assert_ne!(lo[0].2[1], hi[0].2[1]);
        assert_eq!(lo[0].2[0], hi[0].2[0], "data REs do not depend on the BWP start");
        // 11 bits at r = 0.35 need 1 PRB of 2 symbols (11 <= 11.2); 1 symbol does not fit
        assert_eq!(p.prbs_for(11).unwrap(), 1);
        assert!(Format2 { n_sym: 1, ..p.clone() }.prbs_for(11).is_err());
        assert_eq!(Format2 { n_sym: 1, n_prb: 4, ..p }.prbs_for(11).unwrap(), 2);
    }

    #[test]
    fn n_cs_uses_the_slot_and_symbol() {
        // c_init = n_ID; n_cs is 8 bits of c from 8 (14 n_s + l)
        let c = gold(1, 8 * 14 * 10);
        let v: usize = (0..8).map(|m| (c[8 * (14 * 3 + 5) + m] as usize) << m).sum();
        assert_eq!(n_cs(&c, 3, 5), v);
        assert!(n_cs(&c, 9, 13) < 256);
    }
}
