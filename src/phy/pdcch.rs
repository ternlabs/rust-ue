// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! PDCCH receive in CORESET#0 and the Type0-PDCCH common search space,
//! and in a CORESET configured by RRC (ControlResourceSet, TS 38.331).
//!
//! - CORESET#0 from the MIB: TS 38.213 clause 13, Table 13-1 (SSB and
//!   PDCCH SCS 15 kHz) and Table 13-11 (monitoring occasions, pattern 1,
//!   FR1).
//! - CCE-to-REG mapping, interleaved, L = 6, R = 2, n_shift = N_ID^cell:
//!   TS 38.211 clause 7.3.2.2.
//! - Scrambling, c_init = (n_RNTI 2^16 + n_ID) mod 2^31: clause 7.3.2.3.
//! - Mapping, k first then l over the REs that are not DM-RS: 7.3.2.5.
//! - CCE-to-REG mapping, non-interleaved, L = 6: f(j) = j, clause 7.3.2.2.
//! - DM-RS, k = 12 n + 4 k' + 1, reference point the CORESET's lowest RB
//!   for CORESET#0, else subcarrier 0 of CRB 0: clause 7.4.1.3.2.
//! - Candidates, hashing with Y = 0 in a common search space: TS 38.213
//!   clause 10.1.
//! - DCI CRC (24 ones in front, RNTI on the last 16 bits) and polar
//!   n_max = 9, I_IL = 1: TS 38.212 clauses 7.3.2, 7.3.3.
//! - DCI format 1_0 with CRC scrambled by SI-RNTI: TS 38.212 7.3.1.2.1.

use super::cplx::C32;
use super::crc::{self, CRC24C};
use super::ofdm::Demod;
use super::polar::PolarCode;
use super::seq::gold;
use crate::rrc::mib::Mib;

pub mod search;

pub const SI_RNTI: u16 = 0xFFFF;
/// REG bundle size and interleaver size of CORESET#0.
const BUNDLE: usize = 6;
const R_IL: usize = 2;

/// A CORESET as the receiver needs it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coreset {
    /// subcarrier 0 of the CORESET's lowest RB, as an offset from DC
    pub k_rb0: i32,
    pub n_rb: usize,
    pub n_sym: usize,
    pub first_sym: usize,
    /// interleaver n_shift (N_ID^cell for CORESET#0)
    pub shift: u16,
    /// DM-RS scrambling N_ID (N_ID^cell unless pdcch-DMRS-ScramblingID)
    pub n_id: u16,
    /// interleaved CCE-to-REG mapping (L = 6, R = 2); false: f(j) = j
    pub interleaved: bool,
    /// RBs from the DM-RS reference point to the CORESET's lowest RB: 0
    /// for CORESET#0, the CORESET's CRB otherwise
    pub dmrs_rb0: usize,
}

/// Type0-PDCCH monitoring: slots n0 and n0 + 1 of frames with
/// SFN mod 2 == `sfn_parity`, from the first symbol `first_sym`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Type0Css {
    pub n0: usize,
    pub sfn_parity: u16,
    pub first_sym: usize,
}

/// Table 13-1 rows: (number of RBs, number of symbols, offset in RBs).
const TABLE_13_1: [(usize, usize, usize); 15] = [
    (24, 2, 0),
    (24, 2, 2),
    (24, 2, 4),
    (24, 3, 0),
    (24, 3, 2),
    (24, 3, 4),
    (48, 1, 12),
    (48, 1, 16),
    (48, 2, 12),
    (48, 2, 16),
    (48, 3, 12),
    (48, 3, 16),
    (96, 1, 38),
    (96, 2, 38),
    (96, 3, 38),
];

/// Table 13-11 rows with one search space set per slot: (O, M, first
/// symbol). Index 1, 3, 5, 7 (two sets per slot) are not supported yet.
const TABLE_13_11: [Option<(usize, f32, usize)>; 16] = [
    Some((0, 1.0, 0)),
    None,
    Some((2, 1.0, 0)),
    None,
    Some((5, 1.0, 0)),
    None,
    Some((7, 1.0, 0)),
    None,
    Some((0, 2.0, 0)),
    Some((5, 2.0, 0)),
    Some((0, 1.0, 1)),
    Some((0, 1.0, 2)),
    Some((2, 1.0, 1)),
    Some((2, 1.0, 2)),
    Some((5, 1.0, 1)),
    Some((5, 1.0, 2)),
];

/// CORESET#0 from the MIB, for SCS 15 kHz (mu = 0). `k0` is the SSB's
/// subcarrier 0 from DC and `k_ssb` its offset from the CRB grid, so the
/// CRB that holds the SSB's first subcarrier starts at k0 - k_ssb.
pub fn coreset0(mib: &Mib, k0: i32, k_ssb: u8, pci: u16) -> Result<Coreset, String> {
    let &(n_rb, n_sym, offset) =
        TABLE_13_1.get(mib.coreset0 as usize).ok_or(format!("controlResourceSetZero {} reserved", mib.coreset0))?;
    let k_rb0 = k0 - k_ssb as i32 - 12 * offset as i32;
    Ok(Coreset { k_rb0, n_rb, n_sym, first_sym: 0, shift: pci, n_id: pci, interleaved: true, dmrs_rb0: 0 })
}

/// The Type0-PDCCH CSS occasions for SSB index `i_ssb` (mu = 0, 10 slots
/// per frame). The first symbol is also written into `cs`.
pub fn type0_css(mib: &Mib, i_ssb: usize, cs: &mut Coreset) -> Result<Type0Css, String> {
    let (o, m, first) = TABLE_13_11
        .get(mib.search_space0 as usize)
        .copied()
        .flatten()
        .ok_or(format!("searchSpaceZero {} not supported", mib.search_space0))?;
    let v = o + (i_ssb as f32 * m).floor() as usize;
    cs.first_sym = first;
    Ok(Type0Css { n0: v % 10, sfn_parity: ((v / 10) % 2) as u16, first_sym: first })
}

impl Type0Css {
    pub fn monitors(&self, sfn: u16, slot: usize) -> bool {
        sfn % 2 == self.sfn_parity && (slot == self.n0 || slot == (self.n0 + 1) % 10)
    }
}

impl Coreset {
    pub fn n_cce(&self) -> usize {
        self.n_rb * self.n_sym / BUNDLE
    }

    /// The REG bundle of CCE j: interleaved mapping f(x), x = c R + r,
    /// f(x) = (r C + c + n_shift) mod (N_REG / L); non-interleaved f(j) = j.
    pub fn bundle_of_cce(&self, j: usize) -> usize {
        if !self.interleaved {
            return j;
        }
        let n_bundles = self.n_cce();
        let c_il = n_bundles / R_IL;
        let (c, r) = (j / R_IL, j % R_IL);
        (r * c_il + c + self.shift as usize) % n_bundles
    }

    /// The RBs (from the CORESET's lowest RB) of a bundle: REGs are
    /// numbered time first, so a bundle is 6 / n_sym RBs over all symbols.
    pub fn bundle_rbs(&self, b: usize) -> std::ops::Range<usize> {
        let w = BUNDLE / self.n_sym;
        b * w..(b + 1) * w
    }

    /// The candidate's bundles in increasing frequency.
    pub fn candidate_bundles(&self, cce0: usize, al: usize) -> Vec<usize> {
        let mut b = Vec::new();
        self.candidate_bundles_into(cce0, al, &mut b);
        b
    }

    /// `candidate_bundles` into the caller's buffer.
    pub fn candidate_bundles_into(&self, cce0: usize, al: usize, b: &mut Vec<usize>) {
        b.clear();
        b.extend((cce0..cce0 + al).map(|j| self.bundle_of_cce(j)));
        b.sort_unstable();
    }
}

/// A CORESET from RRC's ControlResourceSet (TS 38.331): `groups` of 6 RBs
/// numbered from the first group in the BWP, whose first CRB is
/// 6 ceil(N_BWP^start / 6) (TS 38.213 §10.1); `point_a_k` is subcarrier 0
/// of CRB 0 from DC. One contiguous run of groups, non-interleaved only.
/// `first_sym` comes from the search space; set it on the result.
pub fn coreset_rrc(
    groups: &[bool],
    duration: usize,
    interleaved: bool,
    n_id: u16,
    bwp_start_crb: usize,
    point_a_k: i32,
) -> Result<Coreset, String> {
    if interleaved {
        return Err("interleaved CORESET not handled".into());
    }
    let on: Vec<usize> = groups.iter().enumerate().filter(|g| *g.1).map(|g| g.0).collect();
    let (&g0, &g1) = (on.first().ok_or("CORESET with no RB group")?, on.last().expect("non-empty"));
    if g1 - g0 + 1 != on.len() {
        return Err("CORESET RB groups not contiguous: not handled".into());
    }
    if !(1..=3).contains(&duration) {
        return Err(format!("CORESET duration {duration}"));
    }
    let crb = bwp_start_crb.div_ceil(6) * 6 + 6 * g0;
    Ok(Coreset {
        k_rb0: point_a_k + 12 * crb as i32,
        n_rb: 6 * on.len(),
        n_sym: duration,
        first_sym: 0,
        shift: 0,
        n_id,
        interleaved: false,
        dmrs_rb0: crb,
    })
}

/// Candidate first CCEs of aggregation level `al` with `m_l` candidates in
/// a common search space (Y = 0, n_CI = 0), duplicates removed.
pub fn css_candidates(n_cce: usize, al: usize, m_l: usize) -> Vec<usize> {
    let mut out = Vec::new();
    if al > n_cce {
        return out;
    }
    for m in 0..m_l {
        let c = al * ((m * n_cce / (al * m_l)) % (n_cce / al));
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// Type0-PDCCH CSS candidates per AL (38.213 Table 10.1-1): AL4 4, AL8 2, AL16 1.
pub const TYPE0_AL: [(usize, usize); 3] = [(4, 4), (8, 2), (16, 1)];

/// DM-RS symbols r_l(m), m = 0 .. n_rb*3, for symbol l of slot n_s.
pub fn dmrs_seq(n_id: u16, slot: usize, l: usize, n_rb: usize) -> Vec<C32> {
    let n_id = n_id as u64;
    let c_init = (((1u64 << 17) * (14 * slot as u64 + l as u64 + 1) * (2 * n_id + 1) + 2 * n_id) % (1u64 << 31)) as u32;
    let c = gold(c_init, 6 * n_rb);
    let a = std::f32::consts::FRAC_1_SQRT_2;
    (0..3 * n_rb).map(|m| C32::new(a * (1.0 - 2.0 * c[2 * m] as f32), a * (1.0 - 2.0 * c[2 * m + 1] as f32))).collect()
}

fn is_dmrs(k_in_rb: usize) -> bool {
    k_in_rb % 4 == 1
}

/// Scrambling sequence for M_bit bits.
pub fn scrambling(n_rnti: u16, n_id: u16, len: usize) -> Vec<u8> {
    let c_init = (((n_rnti as u64) << 16) + n_id as u64) % (1u64 << 31);
    gold(c_init as u32, len)
}

/// The DCI CRC of clause 7.3.2: CRC24C over 24 ones followed by the
/// payload, the last 16 parity bits XORed with the RNTI (MSB first).
pub fn dci_attach_crc(a: &[u8], rnti: u16) -> Vec<u8> {
    let mut x = vec![1u8; 24];
    x.extend_from_slice(a);
    let p = crc::parity(&x, CRC24C, 24) ^ rnti as u32;
    let mut c = a.to_vec();
    c.extend((0..24).rev().map(|i| ((p >> i) & 1) as u8));
    c
}

/// The RNTI a received DCI's CRC was scrambled with (clause 7.3.2: the
/// RNTI is XORed onto the last 16 of the 24 parity bits only), or None
/// when the first 8 parity bits do not match. `c` is payload + parity.
/// A wrong decode passes this 1 time in 256, so callers check the RNTI
/// against the ones they expect.
pub fn crc_rnti(c: &[u8]) -> Option<u16> {
    if c.len() < 24 {
        return None;
    }
    let a = &c[..c.len() - 24];
    let mut x = vec![1u8; 24];
    x.extend_from_slice(a);
    let p = crc::parity(&x, CRC24C, 24);
    let rx = c[a.len()..].iter().fold(0u32, |v, &b| (v << 1) | b as u32);
    let m = p ^ rx;
    (m >> 16 == 0).then_some(m as u16)
}

pub fn dci_crc_ok(c: &[u8], rnti: u16) -> bool {
    if c.len() < 24 {
        return false;
    }
    let a = &c[..c.len() - 24];
    dci_attach_crc(a, rnti)[a.len()..] == c[a.len()..]
}

/// The polar code for an A-bit DCI at aggregation level `al`. A < 12 is
/// padded to 12 by the transmitter (7.3.1); callers pass the padded size.
pub fn dci_code(a: usize, al: usize) -> PolarCode {
    PolarCode::new(a + 24, 108 * al, 9, true)
}

/// One received CORESET: the resource grid of its symbols.
pub struct CoresetGrid {
    /// grid[l - first_sym][k], k from the CORESET's subcarrier 0
    pub grid: Vec<Vec<C32>>,
}

/// One decoded DCI.
#[derive(Clone, Debug)]
pub struct Found {
    pub al: usize,
    pub cce0: usize,
    pub bits: Vec<u8>,
    /// coherent DM-RS energy / total DM-RS energy over the candidate's bundles (1 = clean)
    pub dmrs_corr: f32,
    pub snr_db: f32,
}

impl CoresetGrid {
    pub fn load(demod: &mut Demod, slot: &[C32], cs: &Coreset) -> Option<Self> {
        let n_sc = 12 * cs.n_rb;
        let grid =
            (0..cs.n_sym).map(|i| demod.extract(slot, cs.first_sym + i, cs.k_rb0, n_sc)).collect::<Option<Vec<_>>>()?;
        Some(CoresetGrid { grid })
    }

    /// Try one candidate for an `a`-bit DCI with CRC scrambled by `rnti`,
    /// data scrambled with (n_rnti, n_id). `slot` is n_s,f within the frame.
    #[allow(clippy::too_many_arguments)]
    pub fn try_candidate(
        &self,
        cs: &Coreset,
        code: &PolarCode,
        slot: usize,
        al: usize,
        cce0: usize,
        rnti: u16,
        n_rnti: u16,
        n_id: u16,
    ) -> (Option<Found>, f32) {
        let (d, corr) = self.decode_candidate(cs, code, slot, al, cce0, n_rnti, n_id, Some(&|c| dci_crc_ok(c, rnti)));
        match d {
            Some(f) if dci_crc_ok(&f.bits, rnti) => {
                let a = f.bits.len() - 24;
                (Some(Found { bits: f.bits[..a].to_vec(), ..f }), corr)
            }
            _ => (None, corr),
        }
    }

    /// Polar-decode one candidate. `accept`, when given, is the caller's
    /// CRC check on payload + 24 parity bits: SC first, and when SC's
    /// result fails it,
    /// a CRC-aided list decode of `LIST` paths if the DM-RS correlation
    /// reaches `LIST_MIN_CORR`. `bits` is the accepted
    /// decode, else SC's (which the caller's CRC check then rejects).
    /// None when the grid is short.
    ///
    /// The channel estimate fits one straight line h(k) = a + b k to all
    /// DM-RS of a REG bundle, every symbol of it: the UE may assume one
    /// precoder per bundle (TS 38.211 §7.3.2.2), and the line follows a
    /// small timing offset's phase slope. The SNR is the fit's power over
    /// the fit's residual.
    #[allow(clippy::too_many_arguments)]
    pub fn decode_candidate(
        &self,
        cs: &Coreset,
        code: &PolarCode,
        slot: usize,
        al: usize,
        cce0: usize,
        n_rnti: u16,
        n_id: u16,
        accept: Option<&Accept<'_>>,
    ) -> (Option<Found>, f32) {
        let r = SlotRef::new(cs, slot, self.grid.len());
        let mut sc = CandScratch::default();
        let Some(dmrs_corr) = self.llrs(cs, &r, al, cce0, code.e, &mut sc) else { return (None, sc.dmrs_corr) };
        descramble(&mut sc.llr, &scrambling(n_rnti, n_id, code.e));
        let mut bits = code.decode(&sc.llr);
        if let Some(accept) = accept.filter(|a| !a(&bits) && dmrs_corr >= LIST_MIN_CORR) {
            if let Some(b) = code.decode_list(&sc.llr, LIST, accept) {
                bits = b;
            }
        }
        (Some(Found { al, cce0, bits, dmrs_corr, snr_db: sc.snr_db }), dmrs_corr)
    }

    /// One candidate's DM-RS fit and its normalised LLRs (still scrambled)
    /// into `sc`. The DM-RS correlation, or None when the grid is short
    /// (`sc.dmrs_corr` holds it then).
    ///
    /// The channel estimate fits one straight line h(k) = a + b k to all
    /// DM-RS of a REG bundle, every symbol of it: the UE may assume one
    /// precoder per bundle (TS 38.211 §7.3.2.2), and the line follows a
    /// small timing offset's phase slope. The SNR is the fit's power over
    /// the fit's residual.
    pub fn llrs(
        &self,
        cs: &Coreset,
        r: &SlotRef,
        al: usize,
        cce0: usize,
        e: usize,
        sc: &mut CandScratch,
    ) -> Option<f32> {
        cs.candidate_bundles_into(cce0, al, &mut sc.bundles);
        let bundles = &sc.bundles;
        let (mut coh, mut tot, mut sig, mut noise) = (0f32, 0f32, 0f32, 0f32);
        // the DM-RS of each bundle, all symbols: (k, y r*)
        if sc.pil.len() < bundles.len() {
            sc.pil.resize_with(bundles.len(), Vec::new);
        }
        sc.pil.iter_mut().for_each(Vec::clear);
        for (li, row) in self.grid.iter().enumerate() {
            let r = &r.rows[li];
            for (bi, &b) in bundles.iter().enumerate() {
                let mut acc = C32::ZERO;
                let mut n = 0;
                for rb in cs.bundle_rbs(b) {
                    for kp in 0..3 {
                        let k = 12 * rb + 4 * kp + 1;
                        let v = row[k].mul_conj(r[3 * (cs.dmrs_rb0 + rb) + kp]);
                        acc += v;
                        tot += row[k].norm_sqr();
                        sc.pil[bi].push((k, v));
                        n += 1;
                    }
                }
                coh += acc.norm_sqr() / n as f32;
            }
        }
        sc.fits.clear();
        for p in &sc.pil[..bundles.len()] {
            let f = Line::fit(p);
            let res: f32 = p.iter().map(|&(k, v)| (v - f.at(k)).norm_sqr()).sum();
            sig += p.iter().map(|&(k, _)| f.at(k).norm_sqr()).sum::<f32>();
            // two complex parameters fitted
            noise += res * p.len() as f32 / (p.len() as f32 - 2.0).max(1.0);
            sc.fits.push(f);
        }
        // per symbol, bundles in increasing frequency: that visits k
        // first, then l, which is the mapping order of 7.3.2.5.
        sc.llr.clear();
        for row in &self.grid {
            for (bi, &b) in bundles.iter().enumerate() {
                for rb in cs.bundle_rbs(b) {
                    for kk in 0..12 {
                        if is_dmrs(kk) {
                            continue;
                        }
                        let k = 12 * rb + kk;
                        let z = row[k].mul_conj(sc.fits[bi].at(k));
                        sc.llr.push(z.re);
                        sc.llr.push(z.im);
                    }
                }
            }
        }
        let dmrs_corr = if tot > 0.0 { coh / tot } else { 0.0 };
        sc.dmrs_corr = dmrs_corr;
        sc.snr_db = if noise > 0.0 { 10.0 * (sig / noise).log10() } else { 99.0 };
        if sc.llr.len() != e {
            return None;
        }
        let mean = sc.llr.iter().map(|v| v.abs()).sum::<f32>() / sc.llr.len() as f32;
        if mean > 0.0 {
            sc.llr.iter_mut().for_each(|v| *v /= mean);
        }
        Some(dmrs_corr)
    }
}

/// The PDCCH DM-RS of one CORESET in one slot, per CORESET symbol
/// (TS 38.211 §7.4.1.3): the same for every candidate of the slot.
pub struct SlotRef {
    rows: Vec<Vec<C32>>,
}

impl SlotRef {
    pub fn new(cs: &Coreset, slot: usize, n_sym: usize) -> Self {
        let rows = (0..n_sym).map(|li| dmrs_seq(cs.n_id, slot, cs.first_sym + li, cs.dmrs_rb0 + cs.n_rb)).collect();
        SlotRef { rows }
    }
}

/// Work buffers of one candidate's decode, kept by the caller across
/// candidates.
#[derive(Default)]
pub struct CandScratch {
    bundles: Vec<usize>,
    pil: Vec<Vec<(usize, C32)>>,
    fits: Vec<Line>,
    pub llr: Vec<f32>,
    pub dmrs_corr: f32,
    pub snr_db: f32,
}

/// Flip the LLRs where the scrambling sequence has a one.
pub fn descramble(llr: &mut [f32], c: &[u8]) {
    for (l, &ci) in llr.iter_mut().zip(c) {
        if ci == 1 {
            *l = -*l;
        }
    }
}

/// A caller's CRC check on a decoded payload + 24 parity bits.
pub type Accept<'a> = dyn Fn(&[u8]) -> bool + 'a;

/// Paths of the DCI list decoder.
pub const LIST: usize = 8;

/// The list decode costs about ten SC decodes, so it runs only where the
/// DM-RS says a PDCCH is there: `dmrs_corr` is about S/(S+N) on a sent
/// candidate (0.5 at 0 dB) and about 1/18 per bundle on an empty one.
pub const LIST_MIN_CORR: f32 = 0.2;

/// A least-squares line h(k) = a + b (k - k0) through complex samples.
struct Line {
    k0: f32,
    a: C32,
    b: C32,
}

impl Line {
    fn fit(p: &[(usize, C32)]) -> Self {
        let n = p.len().max(1) as f32;
        let k0 = p.iter().map(|&(k, _)| k as f32).sum::<f32>() / n;
        let a = p.iter().fold(C32::ZERO, |s, &(_, v)| s + v).scale(1.0 / n);
        let sxx: f32 = p.iter().map(|&(k, _)| (k as f32 - k0).powi(2)).sum();
        let b = if sxx > 0.0 {
            p.iter().fold(C32::ZERO, |s, &(k, v)| s + v.scale(k as f32 - k0)).scale(1.0 / sxx)
        } else {
            C32::ZERO
        };
        Line { k0, a, b }
    }

    fn at(&self, k: usize) -> C32 {
        self.a + self.b.scale(k as f32 - self.k0)
    }
}

/// Build the CORESET grid of one PDCCH (tests and loopback): DM-RS on the
/// candidate's bundles, the DCI's QPSK on the rest. Returns grid rows per
/// CORESET symbol.
#[allow(clippy::too_many_arguments)]
pub fn synth(
    cs: &Coreset,
    a: &[u8],
    rnti: u16,
    n_rnti: u16,
    n_id: u16,
    slot: usize,
    al: usize,
    cce0: usize,
) -> Vec<Vec<C32>> {
    let code = dci_code(a.len(), al);
    let mut e = code.encode(&dci_attach_crc(a, rnti));
    let c = scrambling(n_rnti, n_id, e.len());
    for (b, &ci) in e.iter_mut().zip(&c) {
        *b ^= ci;
    }
    let amp = std::f32::consts::FRAC_1_SQRT_2;
    let mut q = e.chunks(2).map(|b| C32::new(amp * (1.0 - 2.0 * b[0] as f32), amp * (1.0 - 2.0 * b[1] as f32)));
    let mut grid = vec![vec![C32::ZERO; 12 * cs.n_rb]; cs.n_sym];
    let bundles = cs.candidate_bundles(cce0, al);
    for (li, row) in grid.iter_mut().enumerate() {
        let r = dmrs_seq(cs.n_id, slot, cs.first_sym + li, cs.dmrs_rb0 + cs.n_rb);
        for &b in &bundles {
            for rb in cs.bundle_rbs(b) {
                for kk in 0..12 {
                    let k = 12 * rb + kk;
                    row[k] = if is_dmrs(kk) { r[3 * (cs.dmrs_rb0 + rb) + (kk - 1) / 4] } else { q.next().unwrap() };
                }
            }
        }
    }
    grid
}

/// Read `n` bits MSB first from `bits` at `*pos`.
pub fn take(bits: &[u8], pos: &mut usize, n: usize) -> u32 {
    let v = bits[*pos..*pos + n].iter().fold(0u32, |acc, &b| (acc << 1) | b as u32);
    *pos += n;
    v
}

/// DCI format 1_0 with CRC scrambled by SI-RNTI.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dci10Si {
    pub fdra: u32,
    pub tdra: u8,
    pub vrb_to_prb: u8,
    pub mcs: u8,
    pub rv: u8,
    pub si_indicator: u8,
}

/// ceil(log2(N (N + 1) / 2)): the FDRA width for an N-RB band (type 1).
pub fn fdra_bits(n_rb: usize) -> usize {
    let v = n_rb * (n_rb + 1) / 2;
    (usize::BITS - (v - 1).leading_zeros()) as usize
}

/// The size of DCI 1_0 in a common search space with CORESET#0 of n_rb RBs.
pub fn dci10_css_bits(n_rb: usize) -> usize {
    fdra_bits(n_rb) + 4 + 1 + 5 + 2 + 1 + 15
}

impl Dci10Si {
    pub fn parse(bits: &[u8], n_rb: usize) -> Option<Self> {
        if bits.len() != dci10_css_bits(n_rb) {
            return None;
        }
        let mut p = 0;
        let fdra = take(bits, &mut p, fdra_bits(n_rb));
        let tdra = take(bits, &mut p, 4) as u8;
        let vrb_to_prb = take(bits, &mut p, 1) as u8;
        let mcs = take(bits, &mut p, 5) as u8;
        let rv = take(bits, &mut p, 2) as u8;
        let si_indicator = take(bits, &mut p, 1) as u8;
        Some(Dci10Si { fdra, tdra, vrb_to_prb, mcs, rv, si_indicator })
    }

    pub fn pack(&self, n_rb: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut put = |v: u32, n: usize| out.extend((0..n).rev().map(|i| ((v >> i) & 1) as u8));
        put(self.fdra, fdra_bits(n_rb));
        put(self.tdra as u32, 4);
        put(self.vrb_to_prb as u32, 1);
        put(self.mcs as u32, 5);
        put(self.rv as u32, 2);
        put(self.si_indicator as u32, 1);
        put(0, 15);
        out
    }
}

/// Resource allocation type 1: RIV to (RB_start, L_RBs) over N RBs
/// (TS 38.214 clause 5.1.2.2.2).
pub fn riv_decode(riv: u32, n: usize) -> Option<(usize, usize)> {
    let (riv, n) = (riv as usize, n);
    let (q, r) = (riv / n, riv % n);
    // RIV = N (L - 1) + S when L - 1 <= floor(N/2), else N (N - L + 1) + (N - 1 - S)
    let a = (q + 1, r);
    let b = (n - q + 1, n - 1 - r);
    for (l, s) in [a, b] {
        if l >= 1 && s + l <= n && riv_encode(s, l, n) == riv as u32 {
            return Some((s, l));
        }
    }
    None
}

pub fn riv_encode(s: usize, l: usize, n: usize) -> u32 {
    (if l - 1 <= n / 2 { n * (l - 1) + s } else { n * (n - l + 1) + (n - 1 - s) }) as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::ofdm::{modulate_slot, Demod};

    fn lab_mib() -> Mib {
        Mib {
            sfn_msb6: 0,
            scs30or120: false,
            ssb_subcarrier_offset: 6,
            dmrs_type_a_position: 0,
            coreset0: 6,
            search_space0: 0,
            cell_barred: false,
            intra_freq_reselection_allowed: true,
            spare: 0,
        }
    }

    #[test]
    fn lab_coreset0_geometry() {
        let mut cs = coreset0(&lab_mib(), -150, 6, 1).unwrap();
        // CRB 1 of a carrier whose DC is subcarrier 312
        assert_eq!(cs.k_rb0, 12 - 312);
        assert_eq!((cs.n_rb, cs.n_sym, cs.n_cce()), (48, 1, 8));
        let t = type0_css(&lab_mib(), 0, &mut cs).unwrap();
        assert_eq!(t, Type0Css { n0: 0, sfn_parity: 0, first_sym: 0 });
        assert!(t.monitors(4, 1) && !t.monitors(5, 0) && !t.monitors(4, 2));
        // C = 4, shift 1: f(x) = (4 r + c + 1) mod 8 for x = 2c + r
        let f: Vec<usize> = (0..8).map(|j| cs.bundle_of_cce(j)).collect();
        assert_eq!(f, vec![1, 5, 2, 6, 3, 7, 4, 0]);
        let mut all = f.clone();
        all.sort_unstable();
        assert_eq!(all, (0..8).collect::<Vec<_>>());
        assert_eq!(css_candidates(8, 4, 4), vec![0, 4]);
        assert_eq!(css_candidates(8, 8, 2), vec![0]);
        assert!(css_candidates(8, 16, 1).is_empty());
    }

    #[test]
    fn dci_sizes_and_riv() {
        assert_eq!(fdra_bits(48), 11);
        assert_eq!(dci10_css_bits(48), 39);
        for n in [24usize, 48, 52] {
            for s in 0..n {
                for l in 1..=n - s {
                    assert_eq!(riv_decode(riv_encode(s, l, n), n), Some((s, l)), "n={n} s={s} l={l}");
                }
            }
        }
        let d = Dci10Si { fdra: 1234, tdra: 0, vrb_to_prb: 0, mcs: 5, rv: 0, si_indicator: 0 };
        assert_eq!(Dci10Si::parse(&d.pack(48), 48), Some(d));
    }

    #[test]
    fn crc_mask_needs_the_right_rnti() {
        let a: Vec<u8> = (0..39).map(|i| ((i * 7 + 3) % 5 == 0) as u8).collect();
        let c = dci_attach_crc(&a, SI_RNTI);
        assert!(dci_crc_ok(&c, SI_RNTI));
        assert!(!dci_crc_ok(&c, 0x4601));
    }

    #[test]
    fn crc_gives_back_the_rnti() {
        let a: Vec<u8> = (0..39).map(|i| ((i * 5 + 1) % 3 == 0) as u8).collect();
        for r in [SI_RNTI, 0x0039, 0x4601, 1] {
            assert_eq!(crc_rnti(&dci_attach_crc(&a, r)), Some(r));
        }
        // a flipped parity bit in the top 8 is caught, a payload flip moves the RNTI
        let mut c = dci_attach_crc(&a, 0x4601);
        c[39] ^= 1;
        assert_eq!(crc_rnti(&c), None);
        let mut c = dci_attach_crc(&a, 0x4601);
        c[0] ^= 1;
        assert_ne!(crc_rnti(&c), Some(0x4601));
    }

    #[test]
    fn rrc_coreset_non_interleaved_through_ofdm() {
        // invented: groups 1..4 of a BWP from CRB 3 (first group at CRB 6), point A at -312
        let mut g = vec![false; 45];
        g[1..5].iter_mut().for_each(|x| *x = true);
        let cs = coreset_rrc(&g, 1, false, 7, 3, -312).unwrap();
        assert_eq!((cs.k_rb0, cs.n_rb, cs.n_cce(), cs.dmrs_rb0), (-312 + 12 * 12, 24, 4, 12));
        assert_eq!(cs.candidate_bundles(2, 2), vec![2, 3]);
        let a: Vec<u8> = (0..39).map(|i| (i % 4 == 1) as u8).collect();
        let x = modulate_slot(&synth(&cs, &a, 0x4601, 0, 7, 3, 2, 2), cs.k_rb0);
        let cg = CoresetGrid::load(&mut Demod::new(), &x, &cs).unwrap();
        let (f, corr) = cg.try_candidate(&cs, &dci_code(39, 2), 3, 2, 2, 0x4601, 0, 7);
        assert_eq!(f.expect("decodes").bits, a);
        assert!(corr > 0.99);
        // the DM-RS indexed from the CORESET (the CORESET#0 rule) does not fit
        let c0rule = Coreset { dmrs_rb0: 0, ..cs.clone() };
        assert!(cg.try_candidate(&c0rule, &dci_code(39, 2), 3, 2, 2, 0x4601, 0, 7).1 < 0.3);
        g[7] = true;
        assert!(coreset_rrc(&g, 1, false, 7, 3, -312).is_err(), "a gap");
        assert!(coreset_rrc(&g[..5], 1, true, 7, 3, -312).is_err(), "interleaved");
    }

    #[test]
    fn synthetic_pdcch_decodes_through_ofdm() {
        let mut cs = coreset0(&lab_mib(), -150, 6, 1).unwrap();
        type0_css(&lab_mib(), 0, &mut cs).unwrap();
        let d = Dci10Si { fdra: riv_encode(0, 5, 48), tdra: 0, vrb_to_prb: 0, mcs: 6, rv: 0, si_indicator: 0 };
        let a = d.pack(48);
        for (al, cce0, slot) in [(4usize, 4usize, 1usize), (8, 0, 0), (4, 0, 7)] {
            let g = synth(&cs, &a, SI_RNTI, 0, 1, slot, al, cce0);
            let mut rows = vec![Vec::new(); cs.first_sym];
            rows.extend(g);
            let mut x = modulate_slot(&rows, cs.k_rb0);
            // a phase rotation and a little noise
            let rot = C32::cis(0.7);
            let mut s = 12345u32;
            for v in x.iter_mut() {
                s = s.wrapping_mul(1103515245).wrapping_add(12345);
                let n = ((s >> 16) as f32 / 65536.0 - 0.5) * 0.2;
                *v = *v * rot + C32::new(n, -n);
            }
            let mut dm = Demod::new();
            let cg = CoresetGrid::load(&mut dm, &x, &cs).unwrap();
            let code = dci_code(a.len(), al);
            let (f, corr) = cg.try_candidate(&cs, &code, slot, al, cce0, SI_RNTI, 0, 1);
            let f = f.expect("decodes");
            assert_eq!(Dci10Si::parse(&f.bits, 48).unwrap(), d);
            assert!(corr > 0.8, "corr {corr}");
            // the wrong slot's DM-RS does not correlate, the other candidate does not decode
            let other = if cce0 == 0 { 4 } else { 0 };
            assert!(cg.try_candidate(&cs, &dci_code(a.len(), 4), slot, 4, other, SI_RNTI, 0, 1).0.is_none());
            assert!(cg.try_candidate(&cs, &code, (slot + 1) % 10, al, cce0, SI_RNTI, 0, 1).1 < 0.3);
        }
    }

    /// Cost of one slot's PDCCH work at the test cell's CORESET#0 sizes; run
    /// with `--ignored --nocapture`.
    #[test]
    #[ignore]
    fn bench_candidates() {
        let mut cs = coreset0(&lab_mib(), -150, 6, 1).unwrap();
        type0_css(&lab_mib(), 0, &mut cs).unwrap();
        let a = vec![0u8; 39];
        let mut rows = vec![Vec::new(); cs.first_sym];
        rows.extend(synth(&cs, &a, 0x4601, 0, 1, 3, 4, 0));
        let x = modulate_slot(&rows, cs.k_rb0);
        let mut dm = Demod::new();
        let n = 200;
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(dci_code(39, 4));
        }
        let code_us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(CoresetGrid::load(&mut dm, &x, &cs));
        }
        let load_us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        let cg = CoresetGrid::load(&mut dm, &x, &cs).unwrap();
        let code = dci_code(39, 4);
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(cg.decode_candidate(&cs, &code, 3, 4, 0, 0, 1, None));
        }
        let cand_us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        // a sent candidate that fails the CRC: SC, then the list decode
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(cg.decode_candidate(&cs, &code, 3, 4, 0, 0, 1, Some(&|_| false)));
        }
        let list_us = t.elapsed().as_secs_f64() * 1e6 / n as f64;
        println!("bench pdcch code_us={code_us:.1} load_us={load_us:.1} cand_us={cand_us:.1} list_us={list_us:.1}");
    }
}
