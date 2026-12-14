// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only

//! One UE's session on a cell: the attach in progress or done, its NAS and
//! RRC state, the radio link monitor, and the DL HARQ processes; what is
//! learnt from the cell (SIB1) outlives it. When the link fails the
//! session starts over with a new random access in one step,
//! `reset_for_recovery`, so no piece of the old connection is left behind.
//! The failure causes are those of TS 38.331: RRCRelease (§5.3.8), RLC
//! max retransmissions (§5.3.10.3), contention resolution lost or not
//! received before ra-ContentionResolutionTimer ran out (TS 38.321 §5.1.5),
//! T300 (§5.3.3.7) and T310 (§5.3.10.3); and sr-TransMax scheduling
//! requests unanswered, where TS 38.321 §5.4.4 asks for a random access in
//! RRC_CONNECTED and this UE goes to idle and attaches again.

use crate::attach::{Attach, Common};
use crate::mac::harq::DlProc;
use crate::nas::Mm;
use crate::rlm::Rlm;
use crate::rrc::conn::Conn;
use crate::rrc::sib1::Cell;
use std::collections::BTreeMap;

/// T300 when SIB1 gives none, in slots (ms at 15 kHz)
const T300_DEFAULT: u32 = 1000;
/// ra-ContentionResolutionTimer without a cell (SIB1 always gives one)
const CONRES_TIMER_DEFAULT: u32 = 64;

/// Why a session starts over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cause {
    RrcRelease,
    RlcMaxNumRetx,
    SrTransMax,
    ContentionLost,
    T300Expiry,
    T310Expiry,
}

impl Cause {
    /// The name the logs use.
    pub fn name(self) -> &'static str {
        match self {
            Cause::RrcRelease => "rrcRelease",
            Cause::RlcMaxNumRetx => "rlc-MaxNumRetx",
            Cause::SrTransMax => "sr-TransMax",
            Cause::ContentionLost => "contention-lost",
            Cause::T300Expiry => "t300-Expiry",
            Cause::T310Expiry => "t310-Expiry",
        }
    }
}

#[derive(Default)]
pub struct Session {
    pub att: Option<Attach>,
    pub mm: Option<Mm>,
    /// radio link monitoring, once connected
    pub rlm: Option<Rlm>,
    pub conn: Conn,
    /// the own UE's DL HARQ processes
    pub dl: BTreeMap<u8, DlProc>,
    /// from SIB1: kept across recoveries
    pub cell: Option<Cell>,
    pub common: Option<Common>,
    pub recoveries: u64,
    /// the preambles sent before the current random access attempt
    pub prach_base: usize,
}

impl Session {
    pub fn new(att: Option<Attach>, mm: Option<Mm>) -> Session {
        Session { att, mm, ..Default::default() }
    }

    /// Whether the session has failed at slot `now`, and why. A T310 expiry
    /// is consumed: the monitor logs it once.
    pub fn failed(&mut self, now: u32) -> Option<Cause> {
        let x = self.att.as_ref()?;
        let t300 = self.cell.as_ref().and_then(|c| c.t300).unwrap_or(T300_DEFAULT);
        let conres_timer = self.cell.as_ref().map_or(CONRES_TIMER_DEFAULT, |c| c.ra_conres_timer);
        if self.conn.released {
            Some(Cause::RrcRelease)
        } else if x.rlc.failed || x.srb2.as_ref().is_some_and(|b| b.rlc.failed) || x.drbs.iter().any(|b| b.rlc.failed) {
            Some(Cause::RlcMaxNumRetx)
        } else if x.sr_failed {
            Some(Cause::SrTransMax)
        } else if x.lost {
            Some(Cause::ContentionLost)
        } else if x.conres.is_none() && x.msg3_last.is_some_and(|m| now > m + conres_timer) {
            // §5.1.5: the timer starts after the Msg3 slot and restarts at
            // each HARQ retransmission; running out without a Contention
            // Resolution is a failed attempt, as a lost one is
            Some(Cause::ContentionLost)
        } else if x.setup.is_none() && x.msg3_slot.is_some_and(|m| now >= m + t300) {
            Some(Cause::T300Expiry)
        } else if self.rlm.as_mut().is_some_and(|r| r.expired(now as u64)) {
            Some(Cause::T310Expiry)
        } else {
            None
        }
    }

    /// Start over with the attach `att` (and its NAS `mm`), the next
    /// preamble counting from `prach_base`: the connection, the monitor
    /// and the DL HARQ processes go with the old attach, which is returned;
    /// the HARQ processes keep their memory and count as empty (MAC
    /// reset, TS 38.321 §5.12). What SIB1 gave stays.
    pub fn reset_for_recovery(&mut self, att: Attach, mm: Option<Mm>, prach_base: usize) -> Option<Attach> {
        let old = self.att.replace(att);
        self.mm = mm;
        self.conn = Conn::default();
        self.rlm = None;
        for p in self.dl.values_mut() {
            p.reset();
        }
        self.recoveries += 1;
        self.prach_base = prach_base;
        old
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attach(tag: u8) -> Attach {
        Attach::new([tag; 6], vec![tag])
    }

    #[test]
    fn causes_in_order() {
        let mut s = Session::new(None, None);
        assert_eq!(s.failed(0), None, "no attach, nothing to fail");
        s.att = Some(attach(1));
        assert_eq!(s.failed(5000), None);
        s.att.as_mut().unwrap().msg3_slot = Some(100);
        s.att.as_mut().unwrap().msg3_last = Some(100);
        assert_eq!(s.failed(164), None, "ra-ContentionResolutionTimer runs");
        assert_eq!(s.failed(165), Some(Cause::ContentionLost), "no Contention Resolution in 64 subframes");
        s.att.as_mut().unwrap().msg3_last = Some(140); // a Msg3 retransmission restarts it
        assert_eq!(s.failed(204), None);
        s.att.as_mut().unwrap().conres = Some(110);
        assert_eq!(s.failed(1099), None);
        assert_eq!(s.failed(1100), Some(Cause::T300Expiry));
        s.att.as_mut().unwrap().lost = true;
        assert_eq!(s.failed(0), Some(Cause::ContentionLost));
        s.att.as_mut().unwrap().sr_failed = true;
        assert_eq!(s.failed(0), Some(Cause::SrTransMax));
        s.att.as_mut().unwrap().rlc.failed = true;
        assert_eq!(s.failed(0), Some(Cause::RlcMaxNumRetx));
        s.conn.released = true;
        assert_eq!(s.failed(0), Some(Cause::RrcRelease));
    }

    #[test]
    fn recovery_replaces_the_connection_and_keeps_the_cell() {
        let mut s = Session::new(Some(attach(1)), None);
        s.conn.released = true;
        s.dl.entry(3).or_default();
        let old = s.reset_for_recovery(attach(2), None, 7).expect("old attach");
        assert_eq!(old.ccch, [1; 6]);
        assert_eq!(s.att.as_ref().unwrap().ccch, [2; 6]);
        assert!(!s.conn.released && s.rlm.is_none());
        assert_eq!((s.recoveries, s.prach_base), (1, 7));
        assert_eq!(s.dl[&3].n(), 0);
        assert_eq!(s.failed(0), None);
    }

    /// A HARQ process the new connection reuses with the same NDI decodes
    /// its TB as new, not combined with what the old connection left in it.
    #[test]
    fn a_reused_process_starts_a_new_tb() {
        use crate::mac::harq::{Path, Rx};
        use crate::phy::pdsch::Dlsch;
        let d = Dlsch { tbs: 1_032, r1024: 490, qm: 2, rv: 0, n_ref: None };
        let tb =
            |seed: u8| -> Vec<u8> { (0..1_032).map(|i| (i * 7 + seed as usize).is_multiple_of(3) as u8).collect() };
        let llr = |tb: &[u8], keep: usize| -> Vec<f32> {
            d.encode(tb, 2_400)
                .iter()
                .enumerate()
                .map(|(i, &b)| {
                    if i % keep != 0 {
                        0.0
                    } else if b == 0 {
                        4.0
                    } else {
                        -4.0
                    }
                })
                .collect()
        };
        let mut s = Session::new(Some(attach(1)), None);
        // the old connection's TB on process 0 fails and stays in the buffer
        let p = s.dl.entry(0).or_default();
        assert_eq!(p.receive(1, &d, &llr(&tb(1), 3), 25), (Rx::Fail, Path::Toggled));
        s.reset_for_recovery(attach(2), None, 0);
        // the new connection's first TB on process 0, the same NDI
        let p = s.dl.get_mut(&0).unwrap();
        assert_eq!(p.receive(1, &d, &llr(&tb(2), 1), 25), (Rx::New(tb(2)), Path::Toggled));
        assert_eq!(p.n(), 1);
    }
}
