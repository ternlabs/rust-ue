// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! One DL HARQ process, TS 38.321 V15.14.0 §5.3.2.2.
//!
//! The NDI toggles once per new TB. A UE that misses every transmission
//! of one TB on a process (its PDCCH lost each time) sees the NDI of the
//! TB after it equal to the one it decoded last, so the new TB looks like
//! a retransmission. The spec rule "a retransmission of a TB already
//! decoded: ACK it, do not deliver it" then drops new data, and adding
//! the new TB's LLRs to the old TB's soft buffer makes it fail to decode.
//! Near the cell edge, where whole TBs are missed, this was most of the
//! live PDSCH loss.
//!
//! So a same-NDI transmission is checked both ways:
//! - after a decoded TB: the decoded TB, encoded again with this
//!   transmission's RV, is correlated with its LLRs. A retransmission of
//!   it agrees far beyond chance even when too weak to decode alone (it
//!   is ACKed, not delivered); anything else is a new TB with a fresh
//!   buffer. Decoding alone or combined cannot tell these apart: a weak
//!   new TB added to a strong old buffer decodes as the old TB.
//! - after a failed TB: combine as usual (§5.3.2.2); when that fails and
//!   the buffer held earlier transmissions, decode it alone too, in case
//!   the earlier ones were another TB.
//!
//! Limit: a new TB with exactly the bytes of the TB before it on the same
//! process, arriving after an aliasing miss, is taken as a retransmission.

/// z-score of the agreement between `llr` and the coded bits of `tb`
/// above which the transmission carries `tb`. A different TB gives a
/// standard normal score; 6 is a false match once in ~10^9.
const SAME_TB_Z: f32 = 6.0;

/// Whether `llr` (positive = bit 0) carries `tb` coded as `d`:
/// sum(llr * sign) / sqrt(sum(llr^2)), against `SAME_TB_Z`.
fn same_tb(d: &Dlsch, llr: &[f32], tb: &[u8]) -> bool {
    // another size is another TB (and `encode` takes only its own size)
    if tb.len() != d.tbs {
        return false;
    }
    let (mut c, mut e) = (0f32, 0f32);
    for (&b, &l) in d.encode(tb, llr.len()).iter().zip(llr) {
        c += if b == 0 { l } else { -l };
        e += l * l;
    }
    e > 0.0 && c / e.sqrt() > SAME_TB_Z
}

use crate::phy::pdsch::{Dlsch, Soft};

/// What one PDSCH transmission gave the process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rx {
    /// a new TB (bits): deliver it and ACK
    New(Vec<u8>),
    /// the TB decoded last, again: ACK, do not deliver
    Dup,
    /// no TB: NACK
    Fail,
}

/// How the result was reached (log and counters).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    /// NDI toggled: a new buffer
    Toggled,
    /// same NDI, combined with the earlier transmissions of the TB
    Combined,
    /// same NDI, but the earlier buffer belonged to another TB
    Alias,
    /// same NDI, the TB already decoded
    Duplicate,
}

/// A field added here must also be reset in `reset`.
#[derive(Clone, Debug, Default)]
pub struct DlProc {
    ndi: Option<u8>,
    soft: Soft,
    /// the TB decoded for the current NDI, if any
    done: Option<Vec<u8>>,
    /// memory for the "decode this transmission alone" fallback; its
    /// contents never carry over (`n` is zeroed before each use)
    spare: Soft,
}

impl DlProc {
    /// Transmissions in the buffer after the last `receive`.
    pub fn n(&self) -> usize {
        self.soft.n
    }

    /// One transmission of the process with NDI `ndi`, as `d` and its LLRs.
    pub fn receive(&mut self, ndi: u8, d: &Dlsch, llr: &[f32], max_iter: usize) -> (Rx, Path) {
        if self.ndi != Some(ndi) {
            self.restart(ndi);
            let b = d.decode_soft(llr, max_iter, &mut self.soft);
            return (self.keep(b), Path::Toggled);
        }
        if let Some(prev) = &self.done {
            if same_tb(d, llr, prev) {
                return (Rx::Dup, Path::Duplicate);
            }
            self.restart(ndi);
            let b = d.decode_soft(llr, max_iter, &mut self.soft);
            return (self.keep(b), Path::Alias);
        }
        let earlier = self.soft.n > 0;
        if let Some(b) = d.decode_soft(llr, max_iter, &mut self.soft) {
            return (self.keep(Some(b)), Path::Combined);
        }
        if earlier {
            self.spare.n = 0;
            if let Some(b) = d.decode_soft(llr, max_iter, &mut self.spare) {
                std::mem::swap(&mut self.soft, &mut self.spare);
                return (self.keep(Some(b)), Path::Alias);
            }
        }
        (Rx::Fail, Path::Combined)
    }

    /// Forget the process, as after a new random access (TS 38.321
    /// §5.12, MAC reset: the NDI counts as toggled for the next TB). The
    /// soft buffers' memory is kept, their contents count as empty.
    pub fn reset(&mut self) {
        self.ndi = None;
        self.done = None;
        self.soft.n = 0;
        self.spare.n = 0;
    }

    /// A new TB on this process.
    fn restart(&mut self, ndi: u8) {
        self.reset();
        self.ndi = Some(ndi);
    }

    fn keep(&mut self, b: Option<Vec<u8>>) -> Rx {
        match b {
            Some(b) => {
                self.done = Some(b.clone());
                Rx::New(b)
            }
            None => Rx::Fail,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TBS: usize = 1_032;
    const G: usize = 2_400;

    fn tb(seed: u32) -> Vec<u8> {
        let mut x = seed.wrapping_mul(2_654_435_761) | 1;
        (0..TBS)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                (x & 1) as u8
            })
            .collect()
    }

    /// LLRs of `tb` sent with `rv`: `a` the amplitude, `erase` every n-th
    /// LLR zeroed (0 = none), so one transmission can be made too weak alone.
    fn tx(tb: &[u8], rv: u8, a: f32, erase: usize) -> (Dlsch, Vec<f32>) {
        let d = Dlsch { tbs: TBS, r1024: 490, qm: 2, rv, n_ref: None };
        let llr = d
            .encode(tb, G)
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if erase > 0 && i % erase != 0 {
                    0.0
                } else if b == 0 {
                    a
                } else {
                    -a
                }
            })
            .collect();
        (d, llr)
    }

    fn rx(p: &mut DlProc, ndi: u8, t: (Dlsch, Vec<f32>)) -> (Rx, Path) {
        p.receive(ndi, &t.0, &t.1, 25)
    }

    #[test]
    fn toggled_ndi_is_a_new_tb() {
        let mut p = DlProc::default();
        assert_eq!(rx(&mut p, 0, tx(&tb(1), 0, 4.0, 0)), (Rx::New(tb(1)), Path::Toggled));
        assert_eq!(rx(&mut p, 1, tx(&tb(2), 0, 4.0, 0)), (Rx::New(tb(2)), Path::Toggled));
        assert_eq!(p.n(), 1);
    }

    #[test]
    fn reset_makes_the_same_ndi_a_new_tb() {
        let mut p = DlProc::default();
        // a TB that fails leaves its soft bits in the buffer
        assert_eq!(rx(&mut p, 0, tx(&tb(5), 0, 4.0, 3)), (Rx::Fail, Path::Toggled));
        assert_eq!(p.n(), 1);
        p.reset();
        assert_eq!(p.n(), 0);
        // the same NDI after the reset: a new TB, not combined with the old bits
        assert_eq!(rx(&mut p, 0, tx(&tb(6), 0, 4.0, 0)), (Rx::New(tb(6)), Path::Toggled));
        assert_eq!(p.n(), 1);
    }

    #[test]
    fn retransmissions_combine() {
        let mut p = DlProc::default();
        // two LLRs in three of each transmission erased: neither decodes alone
        let (d0, l0) = tx(&tb(3), 0, 4.0, 3);
        let (d2, l2) = tx(&tb(3), 2, 4.0, 3);
        assert!(d0.decode(&l0, 25).is_none() && d2.decode(&l2, 25).is_none(), "each too weak alone");
        assert_eq!(p.receive(0, &d0, &l0, 25), (Rx::Fail, Path::Toggled));
        assert_eq!(p.receive(0, &d2, &l2, 25), (Rx::New(tb(3)), Path::Combined));
        assert_eq!(p.n(), 2);
    }

    #[test]
    fn retransmission_of_a_decoded_tb_is_acked_not_delivered() {
        let mut p = DlProc::default();
        rx(&mut p, 0, tx(&tb(4), 0, 4.0, 0));
        // the gNB missed the ACK: strong copy, and a copy too weak alone
        assert_eq!(rx(&mut p, 0, tx(&tb(4), 2, 4.0, 0)), (Rx::Dup, Path::Duplicate));
        assert_eq!(rx(&mut p, 0, tx(&tb(4), 3, 4.0, 3)), (Rx::Dup, Path::Duplicate));
    }

    #[test]
    fn new_tb_after_a_decoded_one_with_the_same_ndi() {
        // the UE missed the TB in between (NDI 1), so TB 6 arrives with NDI 0 again
        let mut p = DlProc::default();
        rx(&mut p, 0, tx(&tb(5), 0, 8.0, 0));
        assert_eq!(rx(&mut p, 0, tx(&tb(6), 0, 2.0, 0)), (Rx::New(tb(6)), Path::Alias));
        // and its retransmission is a duplicate of it, not of TB 5
        assert_eq!(rx(&mut p, 0, tx(&tb(6), 2, 4.0, 0)), (Rx::Dup, Path::Duplicate));
    }

    #[test]
    fn weak_new_tb_after_a_decoded_one_starts_a_fresh_buffer() {
        let mut p = DlProc::default();
        rx(&mut p, 0, tx(&tb(7), 0, 8.0, 0));
        // combined with TB 7's strong buffer it would decode as TB 7
        let (d, l) = tx(&tb(8), 0, 4.0, 3);
        let mut old = Soft::default();
        tx(&tb(7), 0, 8.0, 0).0.decode_soft(&tx(&tb(7), 0, 8.0, 0).1, 25, &mut old);
        assert_eq!(d.decode_soft(&l, 25, &mut old), Some(tb(7)), "the trap");
        assert_eq!(p.receive(0, &d, &l, 25), (Rx::Fail, Path::Alias));
        // its retransmission combines with it, not with TB 7
        assert_eq!(rx(&mut p, 0, tx(&tb(8), 2, 4.0, 3)), (Rx::New(tb(8)), Path::Combined));
    }

    #[test]
    fn same_tb_score() {
        let (d, l) = tx(&tb(11), 1, 0.05, 0);
        assert!(same_tb(&d, &l, &tb(11)));
        assert!(!same_tb(&d, &l, &tb(12)));
        let (d, l) = tx(&tb(11), 1, 4.0, 0);
        assert!(!same_tb(&d, &l, &tb(12)));
        assert!(!same_tb(&d, &vec![0.0; G], &tb(11)));
        // a TB of another size is never the same TB
        assert!(!same_tb(&d, &l, &tb(11)[..TBS - 8]));
    }

    #[test]
    fn same_ndi_with_another_tbs_is_a_new_tb() {
        // a live run panicked here: a 408-bit TB then a 2856-bit DCI on the same NDI
        let mut p = DlProc::default();
        rx(&mut p, 0, tx(&tb(13), 0, 4.0, 0));
        let d = Dlsch { tbs: 2_856, r1024: 490, qm: 2, rv: 0, n_ref: None };
        let big: Vec<u8> = (0..d.tbs).map(|i| (i % 5 == 0) as u8).collect();
        let llr: Vec<f32> = d.encode(&big, 6_000).iter().map(|&b| if b == 0 { 4.0 } else { -4.0 }).collect();
        assert_eq!(p.receive(0, &d, &llr, 25), (Rx::New(big), Path::Alias));
    }

    #[test]
    fn new_tb_after_a_failed_one_with_the_same_ndi() {
        // TB 9 failed, the gNB gave up on it, the UE missed the next TB: TB 10 has NDI 0 again
        let mut p = DlProc::default();
        assert_eq!(rx(&mut p, 0, tx(&tb(9), 0, 8.0, 3)).0, Rx::Fail);
        assert_eq!(rx(&mut p, 0, tx(&tb(10), 0, 3.0, 0)), (Rx::New(tb(10)), Path::Alias));
        assert_eq!(p.n(), 1);
    }
}
