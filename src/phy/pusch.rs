// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! PUSCH transmitter, CP-OFDM (transform precoding disabled), one layer,
//! mapping type A, no intra-slot hopping, no PT-RS; UCI on PUSCH with
//! UL-SCH for up to 2 HARQ-ACK bits and up to 11 CSI part 1 bits.
//!
//! The chain is the PDSCH one of `pdsch.rs` with the uplink's parameters:
//! - UL-SCH coding, TS 38.212 §6.2: CRC, LDPC base graph, segmentation,
//!   rate matching and bit interleaving as §7.2 for DL-SCH; I_LBRM = 0
//!   unless rateMatching is configured (it is not here), so N_cb = N.
//! - Scrambling, TS 38.211 §6.3.1.1: c_init = n_RNTI 2^15 + n_ID with
//!   n_ID = N_ID^cell when dataScramblingIdentityPUSCH is absent (always
//!   for Msg3 and TC-RNTI). UCI placeholders x and y as that clause says
//!   (`pdsch::synth`).
//! - DM-RS, §6.4.1.1.1.1 and §6.4.1.1.3: the same Gold sequence as the
//!   PDSCH DM-RS, N_ID^0 = N_ID^cell, n_SCID = 0, configuration type 1,
//!   port 0; reference point subcarrier 0 of CRB 0; positions from
//!   Table 6.4.1.1.3-3 (equal to the PDSCH table for l_d >= 4).
//! - Two DM-RS CDM groups without data and β_DMRS = -3 dB for Msg3 and
//!   DCI 0_0 (TS 38.214 §6.2.2), so DM-RS symbols carry no data.
//! - TBS, TS 38.214 §6.1.4.2: the PDSCH procedure with the same N_RE.
//! - UCI on PUSCH (`PuschUci`, `layout`): coding by §6.3.2.3.2 (§5.3.3),
//!   rate matching by §6.3.2.4.2 with Q' of §6.3.2.4.1.1 / .2 (L = 0,
//!   K_r = K with filler bits, §5.2.2), β offsets of TS 38.213 §9.3
//!   Tables 9.3-1 / 9.3-2 (semiStatic, or the 38.331 defaults 11 and 13)
//!   and scaling α of uci-OnPUSCH; multiplexing by §6.2.7 without
//!   hopping: REs for 2 HARQ-ACK bits are reserved from the first symbol
//!   after the first DM-RS (step 1), CSI part 1 takes REs from the first
//!   non-DM-RS symbol around them (step 3, UL-SCH rate-matched around
//!   it), UL-SCH fills the rest including the reserved REs (step 4), and
//!   the HARQ-ACK punctures the reserved REs (step 5). No CSI part 2, no
//!   UCI without UL-SCH.

use super::cplx::C32;
use super::pdsch::{self, Alloc, Dlsch};
use super::uci;

/// The UL carrier as the UE sees it, from SIB1.
#[derive(Clone, Copy, Debug)]
pub struct UlCell {
    /// subcarrier of the UL BWP's RB 0, counted from the UL grid's centre (DC)
    pub k_bwp: i32,
    /// CRB of the UL BWP's RB 0 (the DM-RS reference point is CRB 0)
    pub bwp_crb: usize,
    /// UL BWP size in RBs
    pub n_bwp: usize,
    /// UL carrier f0 in Hz for the §5.4 phase term (0 = none)
    pub f0_hz: u64,
    /// dmrs-TypeA-Position, 2 or 3
    pub type_a_pos: u8,
    pub pci: u16,
}

/// One scheduled PUSCH.
#[derive(Clone, Copy, Debug)]
pub struct Grant {
    /// first PRB and PRB count in the BWP
    pub rb_start: usize,
    pub n_rb: usize,
    /// start symbol S and length L of the TDRA row
    pub s: usize,
    pub l: usize,
    /// MCS index, table 1 (qam64, the only one before dedicated configuration)
    pub mcs: u8,
    pub rv: u8,
    pub rnti: u16,
    /// slot in the frame
    pub slot: usize,
    /// dmrs-AdditionalPosition (2 when no DMRS-UplinkConfig)
    pub add_pos: u8,
}

impl Grant {
    pub fn alloc(&self, c: &UlCell) -> Result<Alloc, String> {
        if self.rb_start + self.n_rb > c.n_bwp || self.n_rb == 0 {
            return Err(format!("PUSCH RBs {}+{} outside the {}-RB BWP", self.rb_start, self.n_rb, c.n_bwp));
        }
        if self.l < 4 || self.s + self.l > 14 {
            return Err(format!("PUSCH type A S={} L={} unsupported", self.s, self.l));
        }
        let (qm, _) = pdsch::mcs1(self.mcs).ok_or("MCS > 28")?;
        Ok(Alloc {
            k_ref: c.k_bwp,
            rb_start: self.rb_start,
            n_rb: self.n_rb,
            s: self.s,
            l: self.l,
            dmrs: pdsch::dmrs_symbols_type_a(c.type_a_pos as usize, self.s + self.l, self.add_pos),
            slot: self.slot,
            n_id: c.pci,
            n_rnti: self.rnti,
            qm,
            f0_hz: c.f0_hz,
            dmrs_rb0: c.bwp_crb,
            skip: vec![],
        })
    }

    /// The UL-SCH coder for this grant and its TBS in bits.
    pub fn ulsch(&self, c: &UlCell) -> Result<Dlsch, String> {
        let a = self.alloc(c)?;
        let (qm, r1024) = pdsch::mcs1(self.mcs).ok_or("MCS > 28")?;
        let tbs = pdsch::tbs(self.l, 12 * a.dmrs.len(), 0, self.n_rb, qm, r1024, 1);
        Ok(Dlsch { tbs, r1024, qm, rv: self.rv, n_ref: None })
    }

    /// TBS in bytes.
    pub fn tbs_bytes(&self, c: &UlCell) -> Result<usize, String> {
        Ok(self.ulsch(c)?.tbs / 8)
    }

    /// Resource grid rows of the PUSCH, 14 symbols of `12 n_bwp` subcarriers
    /// from the BWP's RB 0, scaled by `amp`, for `ofdm::modulate_slot` at
    /// `c.k_bwp`. `tb` is the transport block, exactly TBS / 8 bytes; `uci`
    /// the UCI multiplexed on it, if any.
    pub fn grid(&self, c: &UlCell, tb: &[u8], uci: Option<&PuschUci>, amp: f32) -> Result<Vec<Vec<C32>>, String> {
        let a = self.alloc(c)?;
        let d = self.ulsch(c)?;
        if tb.len() * 8 != d.tbs {
            return Err(format!("TB is {} bytes, TBS {} bits", tb.len(), d.tbs));
        }
        let bits: Vec<u8> = tb.iter().flat_map(|b| (0..8).rev().map(move |i| (b >> i) & 1)).collect();
        let coded = match uci.filter(|u| !u.is_empty()) {
            None => d.encode(&bits, a.g()),
            Some(u) => {
                let lay = layout(&a, &d, u.ack.len(), u.csi1.len(), &u.cfg)?;
                let ul = d.encode(&bits, lay.g_ulsch);
                let ack = if u.ack.is_empty() { vec![] } else { uci::small_encode(&u.ack, a.qm)? };
                let csi = if u.csi1.is_empty() { vec![] } else { uci::small_encode(&u.csi1, a.qm)? };
                lay.mux(&ul, &uci::repeat(&ack, lay.e_ack), &uci::repeat(&csi, lay.e_csi1))
            }
        };
        let mut g = pdsch::synth(&a, &coded);
        for row in &mut g {
            row.resize(12 * c.n_bwp, C32::ZERO);
            row.iter_mut().for_each(|v| *v = v.scale(amp));
        }
        Ok(g)
    }
}

/// β_offset^HARQ-ACK of TS 38.213 Table 9.3-1, times 1000, by index.
const BETA_ACK: [u32; 16] =
    [1000, 2000, 2500, 3125, 4000, 5000, 6250, 8000, 10000, 12625, 15875, 20000, 31000, 50000, 80000, 126000];
/// β_offset^CSI-1 / CSI-2 of TS 38.213 Table 9.3-2, times 1000, by index.
const BETA_CSI: [u32; 19] = [
    1125, 1250, 1375, 1625, 1750, 2000, 2250, 2500, 2875, 3125, 3500, 4000, 5000, 6250, 8000, 10000, 12625, 15875,
    20000,
];

/// uci-OnPUSCH (TS 38.331) as the UE applies it to a PUSCH scheduled by
/// DCI 0_0: the β offsets for up to 2 HARQ-ACK bits and up to 11 CSI
/// part 1 bits (times 1000) and the scaling α (times 100).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct UciOnPusch {
    pub beta_ack: u32,
    pub beta_csi1: u32,
    pub alpha: u32,
}

impl UciOnPusch {
    /// From betaOffsetACK-Index1, betaOffsetCSI-Part1-Index1 (38.331:
    /// absent means 11 and 13) and scaling (f0p5, f0p65, f0p8, f1).
    pub fn new(ack_index: Option<i64>, csi1_index: Option<i64>, scaling: &str) -> Result<Self, String> {
        let pick = |t: &[u32], i: i64, what: &str| {
            usize::try_from(i).ok().and_then(|i| t.get(i).copied()).ok_or(format!("{what} index {i} reserved"))
        };
        let alpha = match scaling {
            "f0p5" => 50,
            "f0p65" => 65,
            "f0p8" => 80,
            "f1" => 100,
            x => return Err(format!("scaling {x}")),
        };
        Ok(UciOnPusch {
            beta_ack: pick(&BETA_ACK, ack_index.unwrap_or(11), "betaOffsetACK")?,
            beta_csi1: pick(&BETA_CSI, csi1_index.unwrap_or(13), "betaOffsetCSI-Part1")?,
            alpha,
        })
    }
}

/// The UCI to multiplex on one PUSCH.
#[derive(Clone, Debug, PartialEq)]
pub struct PuschUci {
    /// HARQ-ACK bits, 0..=2, o_0 first
    pub ack: Vec<u8>,
    /// CSI part 1 bits, 0 or 1..=11, a_0 first
    pub csi1: Vec<u8>,
    pub cfg: UciOnPusch,
}

impl PuschUci {
    pub fn is_empty(&self) -> bool {
        self.ack.is_empty() && self.csi1.is_empty()
    }
}

/// What a data RE of the PUSCH carries after §6.2.7.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Re {
    Ulsch,
    /// CSI part 1; UL-SCH is rate-matched around it
    Csi1,
    /// HARQ-ACK on a reserved RE; the UL-SCH bits there are punctured
    Ack,
}

/// The multiplexing of one PUSCH (TS 38.212 §6.2.7, no hopping, one layer).
#[derive(Clone, Debug)]
pub struct Layout {
    /// one entry per data RE, in the order the coded bits are mapped
    /// (symbol by symbol, ascending subcarrier): step 6's read-out order
    pub re: Vec<Re>,
    pub qm: usize,
    /// G^UL-SCH: Qm per RE that is not CSI part 1
    pub g_ulsch: usize,
    /// E of the HARQ-ACK and of CSI part 1 (Q' Qm)
    pub e_ack: usize,
    pub e_csi1: usize,
    /// reserved REs for HARQ-ACK (Q'_ACK with O_ACK = 2)
    pub n_rvd: usize,
}

/// ⌈n / d⌉ for the Q' terms.
fn ceil_div(n: u128, d: u128) -> usize {
    n.div_ceil(d) as usize
}

/// §6.2.7 for `n_ack` (0..=2) HARQ-ACK bits and `n_csi1` (0..=11) CSI
/// part 1 bits on the PUSCH `a` with UL-SCH `d`.
pub fn layout(a: &Alloc, d: &Dlsch, n_ack: usize, n_csi1: usize, cfg: &UciOnPusch) -> Result<Layout, String> {
    if n_ack > 2 || n_csi1 > 11 {
        return Err(format!("UCI on PUSCH: {n_ack} HARQ-ACK and {n_csi1} CSI bits not handled"));
    }
    let qm = a.qm;
    // Φ^UCI(l) = Φ^UL-SCH(l) for symbols without DM-RS, empty with it;
    // l counts from the PUSCH's first symbol
    let mut mask = vec![true; 12 * a.n_rb];
    let phi: Vec<Vec<usize>> = (a.s..a.s + a.l)
        .map(|l| {
            if a.is_dmrs(l) {
                return vec![];
            }
            a.data_mask(l, &mut mask);
            mask.iter().enumerate().filter(|x| *x.1).map(|x| x.0).collect()
        })
        .collect();
    let dm: Vec<bool> = (a.s..a.s + a.l).map(|l| a.is_dmrs(l)).collect();
    // l(1) = l0: the first symbol after the first run of DM-RS symbols;
    // l_CSI(1): the first symbol without DM-RS
    let first_dmrs = dm.iter().position(|&x| x).ok_or("PUSCH without DM-RS")?;
    let l1 = first_dmrs + dm[first_dmrs..].iter().position(|&x| !x).ok_or("no symbol after the DM-RS")?;
    let l_csi = dm.iter().position(|&x| !x).unwrap_or(0);
    let m_all: usize = phi.iter().map(Vec::len).sum();
    let m_l0: usize = phi[l1..].iter().map(Vec::len).sum();
    let s = d.segments();
    let sum_k = (s.c * s.k) as u128;
    // Q' = min(⌈O β ΣM / ΣK_r⌉, cap) with β and α as integers (x1000, x100)
    let q = |o: usize, beta: u32, cap: usize| ceil_div(o as u128 * beta as u128 * m_all as u128, 1000 * sum_k).min(cap);
    let cap_ack = ceil_div(cfg.alpha as u128 * m_l0 as u128, 100);
    let n_rvd = q(2, cfg.beta_ack, cap_ack);
    let q_ack = if n_ack > 0 { q(n_ack, cfg.beta_ack, cap_ack) } else { 0 };
    // §6.3.2.4.1.2: Q'_ACK there is the number of reserved REs (≤ 2 bits)
    let cap_csi = ceil_div(cfg.alpha as u128 * m_all as u128, 100).saturating_sub(n_rvd);
    let q_csi = if n_csi1 > 0 { q(n_csi1, cfg.beta_csi1, cap_csi) } else { 0 };

    // the spacing d and RE count of one symbol's turn, from the bits left
    let step = |avail: usize, left: usize| {
        if left >= avail * qm {
            (1, avail)
        } else {
            (avail * qm / left, left.div_ceil(qm))
        }
    };
    let mut own: Vec<Vec<Re>> = phi.iter().map(|p| vec![Re::Ulsch; p.len()]).collect();
    let mut rvd: Vec<Vec<bool>> = phi.iter().map(|p| vec![false; p.len()]).collect();
    // step 1: reserve REs for 2 HARQ-ACK bits
    let (mut m, g_rvd) = (0, n_rvd * qm);
    let mut l = l1;
    while m < g_rvd && l < phi.len() {
        if !phi[l].is_empty() {
            let (dd, n) = step(phi[l].len(), g_rvd - m);
            for j in 0..n {
                rvd[l][j * dd] = true;
                m += qm;
            }
        }
        l += 1;
    }
    // step 3: CSI part 1 on the REs left after the reserved ones
    let (mut m, g_csi) = (0, q_csi * qm);
    let mut l = l_csi;
    while m < g_csi && l < phi.len() {
        let free: Vec<usize> = (0..phi[l].len()).filter(|&j| !rvd[l][j]).collect();
        if !free.is_empty() {
            let (dd, n) = step(free.len(), g_csi - m);
            for j in 0..n {
                own[l][free[j * dd]] = Re::Csi1;
                m += qm;
            }
        }
        l += 1;
    }
    if m < g_csi {
        return Err("CSI part 1 does not fit the PUSCH".into());
    }
    // step 5: HARQ-ACK on the reserved REs
    let (mut m, g_ack) = (0, q_ack * qm);
    let mut l = l1;
    while m < g_ack && l < phi.len() {
        let r: Vec<usize> = (0..phi[l].len()).filter(|&j| rvd[l][j]).collect();
        if !r.is_empty() {
            let (dd, n) = step(r.len(), g_ack - m);
            for j in 0..n {
                own[l][r[j * dd]] = Re::Ack;
                m += qm;
            }
        }
        l += 1;
    }
    if m < g_ack {
        return Err("HARQ-ACK does not fit the reserved REs".into());
    }
    let re: Vec<Re> = own.into_iter().flatten().collect();
    let g_ulsch = qm * re.iter().filter(|&&r| r != Re::Csi1).count();
    Ok(Layout { re, qm, g_ulsch, e_ack: q_ack * qm, e_csi1: q_csi * qm, n_rvd })
}

impl Layout {
    /// Step 4 to 6: the coded bits g of the PUSCH from the UL-SCH's
    /// `g_ulsch` coded bits and the rate-matched HARQ-ACK and CSI part 1.
    pub fn mux(&self, ulsch: &[u8], ack: &[u8], csi1: &[u8]) -> Vec<u8> {
        let qm = self.qm;
        let (mut u, mut k, mut c) = (ulsch.chunks(qm), ack.chunks(qm), csi1.chunks(qm));
        let mut g = Vec::with_capacity(self.re.len() * qm);
        for r in &self.re {
            match r {
                Re::Ulsch => g.extend_from_slice(u.next().expect("G^UL-SCH")),
                Re::Ack => {
                    u.next();
                    g.extend_from_slice(k.next().expect("E_ACK"));
                }
                Re::Csi1 => g.extend_from_slice(c.next().expect("E_CSI1")),
            }
        }
        g
    }

    /// The receiver's inverse of `mux` on descrambled LLRs: the UL-SCH LLRs
    /// (0 where HARQ-ACK punctured it), the HARQ-ACK and the CSI part 1 ones.
    pub fn demux(&self, llr: &[f32]) -> (Vec<f32>, Vec<f32>, Vec<f32>) {
        let (mut u, mut k, mut c) = (vec![], vec![], vec![]);
        for (r, x) in self.re.iter().zip(llr.chunks(self.qm)) {
            match r {
                Re::Ulsch => u.extend_from_slice(x),
                Re::Ack => {
                    u.extend(std::iter::repeat_n(0.0, x.len()));
                    k.extend_from_slice(x);
                }
                Re::Csi1 => c.extend_from_slice(x),
            }
        }
        (u, k, c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::ofdm::{modulate_slot, Demod};

    const CELL: UlCell = UlCell { k_bwp: -312, bwp_crb: 0, n_bwp: 52, f0_hz: 1_747_500_000, type_a_pos: 2, pci: 1 };

    #[test]
    fn dmrs_positions_match_table_6_4_1_1_3_3() {
        // type A, l0 = 2: (l_d, pos0, pos1, pos2, pos3) as the table lists them
        type Row<'a> = (usize, &'a [usize], &'a [usize], &'a [usize], &'a [usize]);
        let t: [Row; 7] = [
            (4, &[], &[], &[], &[]),
            (8, &[], &[7], &[7], &[7]),
            (9, &[], &[7], &[7], &[7]),
            (10, &[], &[9], &[6, 9], &[6, 9]),
            (12, &[], &[9], &[6, 9], &[5, 8, 11]),
            (13, &[], &[11], &[7, 11], &[5, 8, 11]),
            (14, &[], &[11], &[7, 11], &[5, 8, 11]),
        ];
        for (ld, p0, p1, p2, p3) in t {
            for (pos, extra) in [p0, p1, p2, p3].into_iter().enumerate() {
                let mut want = vec![2];
                want.extend_from_slice(extra);
                assert_eq!(pdsch::dmrs_symbols_type_a(2, ld, pos as u8), want, "l_d {ld} pos{pos}");
            }
        }
    }

    #[test]
    fn msg3_tbs_is_11_bytes() {
        // 3 PRB, 14 symbols, MCS 0: N_RE 3 x 132, N_info 92.8 -> 88 bits
        let g = Grant { rb_start: 3, n_rb: 3, s: 0, l: 14, mcs: 0, rv: 0, rnti: 0x4601, slot: 9, add_pos: 2 };
        assert_eq!(g.tbs_bytes(&CELL).unwrap(), 11);
        assert!(Grant { rb_start: 50, ..g }.alloc(&CELL).is_err());
    }

    #[test]
    fn pusch_loopback_through_ofdm() {
        let g = Grant { rb_start: 5, n_rb: 3, s: 0, l: 14, mcs: 0, rv: 0, rnti: 0x4601, slot: 9, add_pos: 2 };
        let tb: Vec<u8> = (0..11u8).map(|i| i.wrapping_mul(37) ^ 0x5a).collect();
        let grid = g.grid(&CELL, &tb, None, 0.2).unwrap();
        let mut x = modulate_slot(&grid, CELL.k_bwp);
        let h = C32::cis(-1.1).scale(0.5);
        x.iter_mut().for_each(|v| *v *= h);
        let a = g.alloc(&CELL).unwrap();
        let d = g.ulsch(&CELL).unwrap();
        let (llr, st) = pdsch::receive(&mut Demod::new(), &x, &a).unwrap();
        assert!(st.dmrs_corr > 0.99, "{st:?}");
        assert_eq!(pdsch::to_bytes(&d.decode(&llr, 20).expect("CRC")), tb);
        // the DM-RS sequence is indexed from CRB 0: another BWP start does not fit
        let (_, st) = pdsch::receive(&mut Demod::new(), &x, &Alloc { dmrs_rb0: 4, ..a.clone() }).unwrap();
        assert!(st.dmrs_corr < 0.3, "{st:?}");
        // the wrong RNTI scrambles it away
        let (llr, _) = pdsch::receive(&mut Demod::new(), &x, &Alloc { n_rnti: 0x4602, ..a }).unwrap();
        assert!(d.decode(&llr, 20).is_none());
    }

    #[test]
    fn uci_layout_follows_6_2_7() {
        // 10 PRB, 14 symbols, DM-RS at 2, 7, 11: 11 data symbols of 120 REs
        let g = Grant { rb_start: 5, n_rb: 10, s: 0, l: 14, mcs: 9, rv: 0, rnti: 0x4601, slot: 9, add_pos: 2 };
        let (a, d) = (g.alloc(&CELL).unwrap(), g.ulsch(&CELL).unwrap());
        let cfg = UciOnPusch::new(Some(11), None, "f0p5").unwrap();
        assert_eq!(cfg, UciOnPusch { beta_ack: 20000, beta_csi1: 6250, alpha: 50 });
        let s = d.segments();
        let sum_k = s.c * s.k;
        let lay = layout(&a, &d, 1, 4, &cfg).unwrap();
        // Q' by hand: ⌈O β ΣM / ΣK⌉
        let m_all = 11 * 120;
        let q = |o: usize, b: f64| ((o * m_all) as f64 * b / sum_k as f64).ceil() as usize;
        assert_eq!(lay.n_rvd, q(2, 20.0));
        assert_eq!(lay.e_ack, 2 * q(1, 20.0));
        assert_eq!(lay.e_csi1, 2 * q(4, 6.25));
        let n = |r: Re| lay.re.iter().filter(|&&x| x == r).count();
        assert_eq!(n(Re::Ack) * 2, lay.e_ack);
        assert_eq!(n(Re::Csi1) * 2, lay.e_csi1);
        assert_eq!(lay.re.len(), m_all);
        assert_eq!(lay.g_ulsch, 2 * (m_all - n(Re::Csi1)));
        // HARQ-ACK starts in symbol 3 (after DM-RS 2), CSI in symbol 0
        let first = |r: Re| lay.re.iter().position(|&x| x == r).unwrap() / 120;
        assert_eq!(first(Re::Ack), 2, "data symbol index 2 = symbol 3");
        assert_eq!(first(Re::Csi1), 0);
        // no ACK RE is also a CSI RE, and CSI skips the reserved REs of
        // symbol 3: with no ACK bits the reserved REs stay UL-SCH
        let none = layout(&a, &d, 0, 4, &cfg).unwrap();
        assert_eq!(none.e_ack, 0);
        assert!(none.re.iter().zip(&lay.re).all(|(x, y)| *y == Re::Ack && *x == Re::Ulsch || x == y));
        assert!(layout(&a, &d, 3, 0, &cfg).is_err());
    }

    #[test]
    fn pusch_with_uci_loopback() {
        let g = Grant { rb_start: 5, n_rb: 10, s: 0, l: 14, mcs: 9, rv: 0, rnti: 0x4601, slot: 9, add_pos: 2 };
        let (a, d) = (g.alloc(&CELL).unwrap(), g.ulsch(&CELL).unwrap());
        let tb: Vec<u8> = (0..d.tbs / 8).map(|i| (i as u8).wrapping_mul(29) ^ 0x3c).collect();
        let cfg = UciOnPusch::new(Some(11), Some(13), "f0p5").unwrap();
        for (ack, csi1) in
            [(vec![1], vec![1, 0, 1, 1]), (vec![0, 1], vec![]), (vec![], vec![0, 1, 1, 0]), (vec![1], vec![])]
        {
            let u = PuschUci { ack: ack.clone(), csi1: csi1.clone(), cfg };
            let grid = g.grid(&CELL, &tb, Some(&u), 0.2).unwrap();
            let x = modulate_slot(&grid, CELL.k_bwp);
            let (llr, _) = pdsch::receive(&mut Demod::new(), &x, &a).unwrap();
            let lay = layout(&a, &d, ack.len(), csi1.len(), &cfg).unwrap();
            let (ul, k, c) = lay.demux(&llr);
            assert_eq!(ul.len(), lay.g_ulsch);
            assert_eq!(pdsch::to_bytes(&d.decode(&ul, 20).expect("UL-SCH CRC")), tb, "{ack:?} {csi1:?}");
            if !csi1.is_empty() {
                assert_eq!(uci::rm_decode(&c, csi1.len()).unwrap(), csi1);
            }
            // §5.3.3.1 / .2 with Qm 2: c0 sits on even positions for 1 bit;
            // for 2 bits the 6-bit cycle is c0 c1 c2 c0 c1 c2
            let soft =
                |p: &dyn Fn(usize) -> bool| -> f32 { k.iter().enumerate().filter(|x| p(x.0)).map(|x| x.1).sum() };
            let bit = |v: f32| u8::from(v < 0.0);
            match ack.len() {
                1 => assert_eq!(bit(soft(&|i| i % 2 == 0)), ack[0]),
                2 => {
                    assert_eq!(bit(soft(&|i| i % 3 == 0)), ack[0]);
                    assert_eq!(bit(soft(&|i| i % 3 == 1)), ack[1]);
                }
                _ => assert!(k.is_empty()),
            }
        }
    }
}
