//! The PDCCH search of one slot, for DCI formats of one size in common
//! search spaces (n_RNTI = 0, TS 38.211 §7.3.2.3).
//!
//! Pass 1 SC-decodes every candidate. Pass 2 list-decodes, best DM-RS
//! first and at most `list_budget` of them, the candidates that failed the
//! caller's CRC check but whose DM-RS says a PDCCH is there
//! (`list_gate`), unless they share a CCE with a DCI already found: a
//! candidate overlapping a sent PDCCH has its DM-RS too.
//!
//! What a slot's candidates share is computed once per slot (the DM-RS
//! sequence of each CORESET) or once per run (polar codes, scrambling
//! sequences); the work buffers are kept across slots.

use super::{
    dci_code, descramble, list_gate, scrambling, Accept, BundleCache, CandScratch, Coreset, CoresetGrid, SlotRef, LIST,
};
use crate::phy::polar::PolarCode;

/// One decoded candidate. `bits` is payload + 24 CRC bits: the list
/// decode's when it found one the CRC check accepts, else SC's.
#[derive(Default)]
pub struct Hit {
    /// index into the slot's CORESETs
    pub cs: usize,
    pub al: usize,
    pub cce0: usize,
    pub bits: Vec<u8>,
    /// coherent DM-RS energy / total DM-RS energy over the candidate's bundles
    pub corr: f32,
    pub snr_db: f32,
    /// whether `bits` passed the caller's CRC check
    pub ok: bool,
}

/// What the search did, summed until the caller takes it.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counts {
    pub cands: u64,
    /// SC decodes (pass 1)
    pub sc: u64,
    /// list decodes run, and the ones the CRC check accepted
    pub list: u64,
    pub list_ok: u64,
    /// list decodes skipped: overlapping a DCI found, or over the budget
    pub busy: u64,
    pub over_budget: u64,
    /// candidates the energy gate kept from the polar decoder
    pub gated: u64,
    /// candidates outside the received grid
    pub short: u64,
    /// per aggregation level (index log2 AL, 1 to 16): candidates, the ones
    /// SC could not decode that passed the list-decode gate, those of them
    /// skipped for overlapping a DCI found, and list decodes accepted
    pub by_al: [AlCounts; 5],
}

/// One aggregation level's share of `Counts`.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct AlCounts {
    pub cands: u64,
    pub pass: u64,
    pub busy: u64,
    pub list_ok: u64,
}

/// `Counts::by_al` index of an aggregation level (AL 32 and above share
/// the last).
pub fn al_index(al: usize) -> usize {
    (al.max(1).trailing_zeros() as usize).min(4)
}

pub struct Search {
    /// list decodes per slot
    pub list_budget: usize,
    /// The energy gate: candidates whose DM-RS correlation is below it are
    /// not polar-decoded. None (the default) decodes every candidate.
    pub min_corr: Option<f32>,
    /// A fixed list-decode gate in place of `list_gate` (offline
    /// measurements set 0 to list-decode every candidate). None, the
    /// default, uses `list_gate` for the candidate's shape.
    pub list_min_corr: Option<f32>,
    pub counts: Counts,
    codes: Vec<((usize, usize), PolarCode)>,
    scr: Vec<((u16, usize), Vec<u8>)>,
    refs: Vec<SlotRef>,
    /// per grid, its bundles' estimates this slot
    caches: Vec<BundleCache>,
    sc: CandScratch,
    hits: Vec<Hit>,
    n_hits: usize,
    /// pass 2's candidates: (DM-RS correlation, hit index, LLR buffer index)
    pending: Vec<(f32, usize, usize)>,
    llrs: Vec<Vec<f32>>,
}

impl Search {
    pub fn new(list_budget: usize) -> Self {
        Search {
            list_budget,
            min_corr: None,
            list_min_corr: None,
            counts: Counts::default(),
            codes: Vec::new(),
            scr: Vec::new(),
            refs: Vec::new(),
            caches: Vec::new(),
            sc: CandScratch::default(),
            hits: Vec::new(),
            n_hits: 0,
            pending: Vec::new(),
            llrs: Vec::new(),
        }
    }

    fn code(&mut self, a_bits: usize, al: usize) -> usize {
        match self.codes.iter().position(|(k, _)| *k == (a_bits, al)) {
            Some(i) => i,
            None => {
                self.codes.push(((a_bits, al), dci_code(a_bits, al)));
                self.codes.len() - 1
            }
        }
    }

    fn scrambling(&mut self, n_id: u16, e: usize) -> usize {
        match self.scr.iter().position(|(k, _)| *k == (n_id, e)) {
            Some(i) => i,
            None => {
                self.scr.push(((n_id, e), scrambling(0, n_id, e)));
                self.scr.len() - 1
            }
        }
    }

    /// Search slot `slot` (n_s,f in the frame): `cands` are (CORESET index
    /// into `css` and `grids`, aggregation level, first CCE), for an
    /// `a_bits`-bit DCI. Returns the decoded candidates in `cands` order.
    pub fn run(
        &mut self,
        grids: &[CoresetGrid],
        css: &[&Coreset],
        slot: usize,
        cands: &[(usize, usize, usize)],
        a_bits: usize,
        accept: &Accept<'_>,
    ) -> &[Hit] {
        self.n_hits = 0;
        self.pending.clear();
        self.refs.clear();
        self.refs.extend(css.iter().zip(grids).map(|(cs, g)| SlotRef::new(cs, slot, g.grid.len())));
        if self.caches.len() < grids.len() {
            self.caches.resize_with(grids.len(), BundleCache::default);
        }
        self.caches.iter_mut().for_each(BundleCache::clear);
        let mut n_llr = 0;
        for &(k, al, cce0) in cands {
            self.counts.cands += 1;
            self.counts.by_al[al_index(al)].cands += 1;
            let (cs, g) = (css[k], &grids[k]);
            let ci = self.code(a_bits, al);
            let e = self.codes[ci].1.e;
            let Some(corr) = g.llrs(cs, &self.refs[k], al, cce0, e, &mut self.sc, &mut self.caches[k]) else {
                self.counts.short += 1;
                continue;
            };
            if self.min_corr.is_some_and(|m| corr < m) {
                self.counts.gated += 1;
                continue;
            }
            let si = self.scrambling(cs.n_id, e);
            descramble(&mut self.sc.llr, &self.scr[si].1);
            if self.n_hits == self.hits.len() {
                self.hits.push(Hit::default());
            }
            let h = &mut self.hits[self.n_hits];
            self.codes[ci].1.decode_into(&self.sc.llr, &mut h.bits);
            self.counts.sc += 1;
            (h.cs, h.al, h.cce0, h.corr, h.snr_db) = (k, al, cce0, corr, self.sc.snr_db);
            h.ok = accept(&h.bits);
            if !h.ok && corr >= self.list_min_corr.unwrap_or_else(|| list_gate(al, cs.n_sym)) {
                if n_llr == self.llrs.len() {
                    self.llrs.push(Vec::new());
                }
                self.llrs[n_llr].clear();
                self.llrs[n_llr].extend_from_slice(&self.sc.llr);
                self.pending.push((corr, self.n_hits, n_llr));
                self.counts.by_al[al_index(al)].pass += 1;
                n_llr += 1;
            }
            self.n_hits += 1;
        }
        // stable: equal correlations keep candidate order
        self.pending.sort_by(|a, b| b.0.total_cmp(&a.0));
        self.counts.over_budget += self.pending.len().saturating_sub(self.list_budget) as u64;
        for pi in 0..self.pending.len().min(self.list_budget) {
            let (_, i, li) = self.pending[pi];
            let (k, al, cce0) = (self.hits[i].cs, self.hits[i].al, self.hits[i].cce0);
            let busy = self.hits[..self.n_hits]
                .iter()
                .any(|h| h.cs == k && h.ok && cce0 < h.cce0 + h.al && h.cce0 < cce0 + al);
            if busy {
                self.counts.busy += 1;
                self.counts.by_al[al_index(al)].busy += 1;
                continue;
            }
            let ci = self.code(a_bits, al);
            self.counts.list += 1;
            if let Some(b) = self.codes[ci].1.decode_list(&self.llrs[li], LIST, accept) {
                if accept(&b) {
                    self.counts.list_ok += 1;
                    self.counts.by_al[al_index(al)].list_ok += 1;
                    let h = &mut self.hits[i];
                    h.bits = b;
                    h.ok = true;
                }
            }
        }
        &self.hits[..self.n_hits]
    }

    /// The counts so far, and zero them.
    pub fn take_counts(&mut self) -> Counts {
        std::mem::take(&mut self.counts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phy::cplx::C32;
    use crate::phy::pdcch::{crc_rnti, synth};

    /// A CORESET of 24 RBs, 2 symbols: 8 CCEs.
    fn cs() -> Coreset {
        Coreset { k_rb0: 0, n_rb: 24, n_sym: 2, first_sym: 0, shift: 1, n_id: 1, interleaved: false, dmrs_rb0: 0 }
    }

    #[test]
    fn finds_what_decode_candidate_finds() {
        let c = cs();
        let a = 39;
        let rnti = 0x4601;
        let payload: Vec<u8> = (0..a).map(|i| ((i * 7 + 3) % 5 % 2) as u8).collect();
        let rows = synth(&c, &payload, rnti, 0, c.n_id, 3, 4, 0);
        let g = CoresetGrid { grid: rows };
        let cands: Vec<(usize, usize, usize)> = vec![(0, 4, 0), (0, 4, 4), (0, 8, 0)];
        let known = [rnti];
        let accept = |b: &[u8]| crc_rnti(b).is_some_and(|r| known.contains(&r));
        let mut s = Search::new(2);
        let hits = s.run(std::slice::from_ref(&g), &[&c], 3, &cands, a, &accept);
        assert_eq!(hits.len(), 3);
        for (h, &(_, al, cce0)) in hits.iter().zip(&cands) {
            let code = dci_code(a, al);
            let (f, corr) = g.decode_candidate(&c, &code, 3, al, cce0, 0, c.n_id, None);
            let f = f.unwrap();
            assert_eq!(h.bits, f.bits);
            assert_eq!(h.corr, corr);
            assert_eq!(h.snr_db, f.snr_db);
        }
        assert!(hits[0].ok && crc_rnti(&hits[0].bits) == Some(rnti));
        assert_eq!(s.counts.sc, 3);
        // per aggregation level: two AL4 candidates, one AL8; the levels add
        // up to the totals
        let n = s.counts;
        assert_eq!((n.by_al[2].cands, n.by_al[3].cands), (2, 1));
        let sum = |f: fn(&AlCounts) -> u64| n.by_al.iter().map(f).sum::<u64>();
        assert_eq!(sum(|x| x.cands), n.cands);
        assert_eq!(sum(|x| x.busy), n.busy);
        assert_eq!(sum(|x| x.list_ok), n.list_ok);
        assert_eq!(sum(|x| x.pass), n.list + n.busy + n.over_budget);
        assert_eq!((al_index(1), al_index(16), al_index(32)), (0, 4, 4));
        // a second slot reuses the buffers and gives the same
        let first: Vec<Vec<u8>> = s.hits[..3].iter().map(|h| h.bits.clone()).collect();
        let again: Vec<Vec<u8>> = s.run(&[g], &[&c], 3, &cands, a, &accept).iter().map(|h| h.bits.clone()).collect();
        assert_eq!(first, again);
    }

    #[test]
    fn gate_and_budget() {
        let c = cs();
        let g = CoresetGrid { grid: vec![vec![C32::ZERO; 12 * c.n_rb]; c.n_sym] };
        let cands: Vec<(usize, usize, usize)> = vec![(0, 4, 0), (0, 4, 4)];
        let accept = |_: &[u8]| false;
        let mut s = Search::new(0);
        s.min_corr = Some(0.5);
        assert!(s.run(std::slice::from_ref(&g), &[&c], 0, &cands, 39, &accept).is_empty());
        assert_eq!(s.take_counts().gated, 2);
        s.min_corr = None;
        assert_eq!(s.run(&[g], &[&c], 0, &cands, 39, &accept).len(), 2);
        assert_eq!(s.counts.sc, 2);
    }
}
