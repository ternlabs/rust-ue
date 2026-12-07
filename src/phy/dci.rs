// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! DCI formats 1_0 and 0_0 in a common search space, the fields for each
//! RNTI type (TS 38.212 V15.13.0 §7.3.1.1.1 format 0_0, §7.3.1.2.1 format
//! 1_0), the size alignment of §7.3.1.0 (0_0 padded with zeros up to the
//! size of 1_0), and the PDSCH-to-HARQ timing values {1..8} of DCI 1_0
//! (TS 38.213 V15.15.0 §9.2.3).
//!
//! In CSS, the 1_0 FDRA width comes from CORESET#0 (`n_dl`), the 0_0 FDRA
//! width from the initial UL BWP (`n_ul`).

use super::pdcch::{fdra_bits, take};

fn put(out: &mut Vec<u8>, v: u32, n: usize) {
    out.extend((0..n).rev().map(|i| ((v >> i) & 1) as u8));
}

/// The size of 1_0 in CSS before padding (C-RNTI/TC-RNTI field list).
fn size_10(n_dl: usize) -> usize {
    1 + fdra_bits(n_dl) + 4 + 1 + 5 + 1 + 2 + 4 + 2 + 2 + 3 + 3
}

/// The size of 0_0 in CSS before padding.
fn size_00(n_ul: usize) -> usize {
    1 + fdra_bits(n_ul) + 4 + 1 + 5 + 1 + 2 + 4 + 2
}

/// The one payload size both formats have after alignment (§7.3.1.0: the
/// smaller is padded with zeros; truncating 0_0's FDRA when it is larger
/// is not implemented).
pub fn css_size(n_dl: usize, n_ul: usize) -> Option<usize> {
    let (d, u) = (size_10(n_dl), size_00(n_ul));
    (u <= d).then_some(d)
}

/// DCI 1_0 with CRC scrambled by RA-RNTI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dci10Ra {
    pub fdra: u32,
    pub tdra: u8,
    pub vrb_to_prb: u8,
    pub mcs: u8,
    /// TB scaling field: 0, 1, 2 scale N_info by 1, 0.5, 0.25 (TS 38.214 §5.1.3.2)
    pub tb_scaling: u8,
}

impl Dci10Ra {
    /// None when the size is wrong or the 16 reserved bits are not zero.
    pub fn parse(bits: &[u8], n_dl: usize) -> Option<Self> {
        if bits.len() != size_10(n_dl) {
            return None;
        }
        let mut p = 0;
        let fdra = take(bits, &mut p, fdra_bits(n_dl));
        let tdra = take(bits, &mut p, 4) as u8;
        let vrb_to_prb = take(bits, &mut p, 1) as u8;
        let mcs = take(bits, &mut p, 5) as u8;
        let tb_scaling = take(bits, &mut p, 2) as u8;
        if take(bits, &mut p, 16) != 0 || p != bits.len() {
            return None;
        }
        Some(Dci10Ra { fdra, tdra, vrb_to_prb, mcs, tb_scaling })
    }

    pub fn pack(&self, n_dl: usize) -> Vec<u8> {
        let mut o = Vec::new();
        put(&mut o, self.fdra, fdra_bits(n_dl));
        put(&mut o, self.tdra as u32, 4);
        put(&mut o, self.vrb_to_prb as u32, 1);
        put(&mut o, self.mcs as u32, 5);
        put(&mut o, self.tb_scaling as u32, 2);
        put(&mut o, 0, 16);
        o
    }

    /// The N_info scale S of TS 38.214 Table 5.1.3.2-2; None for the reserved value.
    pub fn scale(&self) -> Option<f64> {
        [1.0, 0.5, 0.25].get(self.tb_scaling as usize).copied()
    }
}

/// DCI 1_0 with CRC scrambled by C-RNTI or TC-RNTI (for TC-RNTI the DAI is reserved).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dci10C {
    pub fdra: u32,
    pub tdra: u8,
    pub vrb_to_prb: u8,
    pub mcs: u8,
    pub ndi: u8,
    pub rv: u8,
    pub harq: u8,
    pub dai: u8,
    pub tpc: u8,
    pub pucch_res: u8,
    /// PDSCH-to-HARQ_feedback timing indicator, 0..7
    pub harq_timing: u8,
}

impl Dci10C {
    /// None when the identifier bit says UL, the size is wrong, or the
    /// FDRA is all ones (a PDCCH order, not a PDSCH assignment).
    pub fn parse(bits: &[u8], n_dl: usize) -> Option<Self> {
        if bits.len() != size_10(n_dl) || bits[0] != 1 {
            return None;
        }
        let nf = fdra_bits(n_dl);
        let mut p = 1;
        let fdra = take(bits, &mut p, nf);
        if fdra == (1 << nf) - 1 {
            return None;
        }
        let d = Dci10C {
            fdra,
            tdra: take(bits, &mut p, 4) as u8,
            vrb_to_prb: take(bits, &mut p, 1) as u8,
            mcs: take(bits, &mut p, 5) as u8,
            ndi: take(bits, &mut p, 1) as u8,
            rv: take(bits, &mut p, 2) as u8,
            harq: take(bits, &mut p, 4) as u8,
            dai: take(bits, &mut p, 2) as u8,
            tpc: take(bits, &mut p, 2) as u8,
            pucch_res: take(bits, &mut p, 3) as u8,
            harq_timing: take(bits, &mut p, 3) as u8,
        };
        Some(d)
    }

    pub fn pack(&self, n_dl: usize) -> Vec<u8> {
        let mut o = vec![1];
        put(&mut o, self.fdra, fdra_bits(n_dl));
        for (v, n) in [
            (self.tdra, 4),
            (self.vrb_to_prb, 1),
            (self.mcs, 5),
            (self.ndi, 1),
            (self.rv, 2),
            (self.harq, 4),
            (self.dai, 2),
            (self.tpc, 2),
            (self.pucch_res, 3),
            (self.harq_timing, 3),
        ] {
            put(&mut o, v as u32, n);
        }
        o
    }

    /// k1 in slots: DCI 1_0 maps the indicator to {1, ..., 8} (38.213 §9.2.3).
    pub fn k1(&self) -> u8 {
        self.harq_timing + 1
    }
}

/// DCI 0_0 with CRC scrambled by C-RNTI or TC-RNTI (for TC-RNTI the NDI
/// and HARQ fields are reserved).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dci00 {
    /// the whole FDRA field; with hopping its MSBs are the hop offset
    pub fdra: u32,
    pub tdra: u8,
    pub hopping: u8,
    pub mcs: u8,
    pub ndi: u8,
    pub rv: u8,
    pub harq: u8,
    pub tpc: u8,
}

impl Dci00 {
    /// `bits` is the aligned payload (`css_size`); None when the identifier
    /// says DL or the padding is not zero.
    pub fn parse(bits: &[u8], n_dl: usize, n_ul: usize) -> Option<Self> {
        if Some(bits.len()) != css_size(n_dl, n_ul) || bits[0] != 0 {
            return None;
        }
        let mut p = 1;
        let d = Dci00 {
            fdra: take(bits, &mut p, fdra_bits(n_ul)),
            tdra: take(bits, &mut p, 4) as u8,
            hopping: take(bits, &mut p, 1) as u8,
            mcs: take(bits, &mut p, 5) as u8,
            ndi: take(bits, &mut p, 1) as u8,
            rv: take(bits, &mut p, 2) as u8,
            harq: take(bits, &mut p, 4) as u8,
            tpc: take(bits, &mut p, 2) as u8,
        };
        bits[p..].iter().all(|&b| b == 0).then_some(d)
    }

    pub fn pack(&self, n_dl: usize, n_ul: usize) -> Vec<u8> {
        let mut o = vec![0];
        put(&mut o, self.fdra, fdra_bits(n_ul));
        for (v, n) in [
            (self.tdra, 4),
            (self.hopping, 1),
            (self.mcs, 5),
            (self.ndi, 1),
            (self.rv, 2),
            (self.harq, 4),
            (self.tpc, 2),
        ] {
            put(&mut o, v as u32, n);
        }
        o.resize(css_size(n_dl, n_ul).expect("0_0 fits"), 0);
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_for_the_lab_cell() {
        // CORESET#0 48 RBs, initial UL BWP 52 RBs: both FDRAs are 11 bits
        assert_eq!(size_10(48), 39);
        assert_eq!(size_00(52), 31);
        assert_eq!(css_size(48, 52), Some(39));
        // same size as the SI-RNTI 1_0, so one polar decode serves all
        assert_eq!(super::super::pdcch::dci10_css_bits(48), 39);
    }

    #[test]
    fn round_trips_and_rejections() {
        let ra = Dci10Ra { fdra: 300, tdra: 0, vrb_to_prb: 0, mcs: 2, tb_scaling: 0 };
        let b = ra.pack(48);
        assert_eq!(Dci10Ra::parse(&b, 48), Some(ra));
        let mut bad = b.clone();
        *bad.last_mut().unwrap() = 1;
        assert_eq!(Dci10Ra::parse(&bad, 48), None);

        let c = Dci10C {
            fdra: 100,
            tdra: 0,
            vrb_to_prb: 0,
            mcs: 5,
            ndi: 1,
            rv: 0,
            harq: 3,
            dai: 0,
            tpc: 1,
            pucch_res: 2,
            harq_timing: 3,
        };
        let b = c.pack(48);
        assert_eq!(b.len(), 39);
        assert_eq!(Dci10C::parse(&b, 48), Some(c.clone()));
        assert_eq!(c.k1(), 4);
        assert_eq!(Dci00::parse(&b, 48, 52), None, "the identifier says DL");

        let u = Dci00 { fdra: 520, tdra: 1, hopping: 0, mcs: 9, ndi: 1, rv: 0, harq: 2, tpc: 1 };
        let b = u.pack(48, 52);
        assert_eq!(b.len(), 39);
        assert_eq!(Dci00::parse(&b, 48, 52), Some(u));
        assert_eq!(Dci10C::parse(&b, 48), None);
        let mut bad = b;
        bad[38] = 1;
        assert_eq!(Dci00::parse(&bad, 48, 52), None, "padding must be zero");
    }
}
