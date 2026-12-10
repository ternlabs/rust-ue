// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only

//! The UE's session in a closed loop, offline: a synthetic gNB answers the
//! random access with a Msg4 as samples (DCI 1_0 on the TC-RNTI in
//! CORESET#0, its PDSCH with a MAC PDU), and the UE takes them through the
//! same steps as the bin: PDCCH candidate, PDSCH LLRs, the session's DL
//! HARQ process, the MAC parse, the attach. What the UE puts on the UL is
//! recorded slot by slot. The cases: a contention resolution that wins,
//! then T300 and a fresh attach whose Msg4 reuses the HARQ process and NDI
//! (TS 38.331 §5.3.3.7, TS 38.321 §5.12); one that loses (TS 38.321
//! §5.1.5); another UE's Msg4 in the same cell, which ours must not see;
//! and a long run whose memory must stay bounded.

use crate::attach::{Attach, Common, Pdsch};
use crate::mac::harq::{Path, Rx};
use crate::mac::{self, Rar, RarGrant};
use crate::phy::cplx::C32;
use crate::phy::dci::Dci10C;
use crate::phy::ofdm::{modulate_slot, Demod};
use crate::phy::pdcch::{self, Coreset, CoresetGrid};
use crate::phy::pdsch::{self, Alloc, CssArgs, Dlsch};
use crate::phy::pusch::UlCell;
use crate::rrc::mib::Mib;
use crate::session::{Cause, Session};

const PCI: u16 = 1;
const TYPE_A: u8 = 2;
const F0: u64 = 1_842_500_000;
const TC_RNTI: u16 = 0x4601;
/// how far ahead the bin decides the UL (its SR_AHEAD)
const AHEAD: u32 = 4;

fn coreset() -> Coreset {
    let mib = Mib {
        sfn_msb6: 0,
        scs30or120: false,
        ssb_subcarrier_offset: 6,
        dmrs_type_a_position: TYPE_A,
        coreset0: 6,
        search_space0: 0,
        cell_barred: false,
        intra_freq_reselection_allowed: true,
        spare: 0,
    };
    let mut cs = pdcch::coreset0(&mib, -150, 6, PCI).unwrap();
    pdcch::type0_css(&mib, 0, &mut cs).unwrap();
    cs
}

fn common() -> Common {
    Common {
        ul: UlCell { k_bwp: -312, bwp_crb: 0, n_bwp: 52, f0_hz: 1_747_500_000, type_a_pos: TYPE_A, pci: PCI },
        pusch_rows: vec![(4, 0, 14)],
        pucch_row: 11,
        pucch_n_id: 1,
    }
}

fn rar(tc_rnti: u16) -> Rar {
    let grant = RarGrant { hopping: 0, fdra: 112, tdra: 0, mcs: 0, tpc: 7, csi: 0 };
    Rar { rapid: 41, ta: 2, grant_bits: 0, grant, tc_rnti }
}

fn dci(ndi: u8, harq: u8, n_rb: usize, cs: &Coreset) -> Dci10C {
    Dci10C {
        fdra: pdcch::riv_encode(0, n_rb, cs.n_rb),
        tdra: 0,
        vrb_to_prb: 0,
        mcs: 0,
        ndi,
        rv: 0,
        harq,
        dai: 0,
        tpc: 1,
        pucch_res: 0,
        harq_timing: 3,
    }
}

/// The PDSCH allocation both ends derive from a DCI 1_0 in CSS.
fn alloc(d: &Dci10C, cs: &Coreset, rnti: u16, slot: usize) -> (Alloc, Dlsch) {
    let (rb_start, n_rb) = pdcch::riv_decode(d.fdra, cs.n_rb).unwrap();
    let t = pdsch::default_a(d.tdra, TYPE_A).unwrap();
    let dmrs = pdsch::dmrs_symbols_type_a(TYPE_A as usize, t.s + t.l, 2);
    let (qm, r1024) = pdsch::mcs1(d.mcs).unwrap();
    let tbs = pdsch::tbs(t.l, 12 * dmrs.len(), 0, n_rb, qm, r1024, 1);
    let a = Alloc {
        k_ref: cs.k_rb0,
        rb_start,
        n_rb,
        s: t.s,
        l: t.l,
        dmrs,
        slot,
        n_id: PCI,
        n_rnti: rnti,
        qm,
        f0_hz: F0,
        dmrs_rb0: 0,
        skip: vec![],
    };
    (a, Dlsch { tbs, r1024, qm, rv: d.rv, n_ref: None })
}

/// The gNB's slot `now`: a DCI 1_0 on `rnti` (aggregation level 4, CCE 0)
/// and its PDSCH carrying `pdu`, padded to the TBS with a padding subPDU.
fn gnb_slot(cs: &Coreset, now: u32, rnti: u16, d: &Dci10C, pdu: &[u8]) -> Vec<C32> {
    let slot = (now % 10) as usize;
    let (a, dl) = alloc(d, cs, rnti, slot);
    let mut tb = pdu.to_vec();
    assert!(tb.len() < dl.tbs / 8, "the PDU fits with its padding subheader");
    tb.push(0x3f); // LCID 63: padding to the end
    tb.resize(dl.tbs / 8, 0);
    let bits: Vec<u8> = tb.iter().flat_map(|&b| (0..8).rev().map(move |i| (b >> i) & 1)).collect();
    let data = pdsch::synth(&a, &dl.encode(&bits, a.g()));
    let mut grid: Vec<Vec<C32>> = vec![Vec::new(); cs.first_sym];
    grid.extend(pdcch::synth(cs, &d.pack(cs.n_rb), rnti, 0, PCI, slot, 4, 0));
    grid.resize(14, Vec::new());
    for (row, d) in grid.iter_mut().zip(data) {
        if row.len() < d.len() {
            row.resize(d.len(), C32::ZERO);
        }
        for (r, v) in row.iter_mut().zip(d) {
            *r += v;
        }
    }
    modulate_slot(&grid, cs.k_rb0)
}

/// The UE's slot `now` on the samples `x`: what the bin does for a DCI on
/// its own RNTI. Returns the HARQ path, or None when no DCI decoded.
fn ue_slot(s: &mut Session, dm: &mut Demod, cs: &Coreset, x: &[C32], now: u32, rnti: u16) -> Option<Path> {
    let slot = (now % 10) as usize;
    let cg = CoresetGrid::load(dm, x, cs)?;
    let a_len = dci(0, 0, 1, cs).pack(cs.n_rb).len();
    let f = [(4, 0), (4, 4), (8, 0)]
        .iter()
        .find_map(|&(al, cce0)| cg.try_candidate(cs, &pdcch::dci_code(a_len, al), slot, al, cce0, rnti, 0, PCI).0)?;
    let d = Dci10C::parse(&f.bits, cs.n_rb)?;
    let t = pdsch::default_a(d.tdra, TYPE_A)?;
    let args = CssArgs {
        k_ref: cs.k_rb0,
        n_riv: cs.n_rb,
        dmrs_rb0: 0,
        fdra: d.fdra,
        row: (t.s, t.l),
        mcs: d.mcs,
        rv: d.rv,
        scale: 1.0,
        rnti,
        type_a_pos: TYPE_A,
        slot,
        pci: PCI,
        f0_hz: F0,
        skip: &[],
    };
    let rx = pdsch::css_receive(dm, x, &args).ok()?;
    let (r, path) = s.dl.entry(d.harq).or_default().receive(d.ndi, &rx.dl, &rx.llr, crate::phy::pdsch::max_iter());
    let subs = match r {
        Rx::New(b) => Some(mac::parse_dlsch(&pdsch::to_bytes(&b)).expect("MAC PDU")),
        Rx::Dup => Some(vec![]),
        Rx::Fail => None,
    };
    let p = Pdsch { now, rnti, k1: d.k1(), pri: d.pucch_res, n_cce0: f.cce0, n_cce: cs.n_cce() };
    let (x, c) = (s.att.as_mut().unwrap(), s.common.as_ref().unwrap());
    x.on_pdsch(&p, subs.as_deref(), None, c).unwrap();
    Some(path)
}

/// The UL the bin would send in slot `now`: tick, then take what is due
/// up to `now + AHEAD - 1`, as (slot, what).
fn ul_slot(s: &mut Session, now: u32, ul: &mut Vec<(u32, &'static str)>) {
    let x = s.att.as_mut().unwrap();
    x.tick(now, AHEAD);
    ul.extend(x.take(now + AHEAD - 1).iter().map(|t| (t.slot, t.what)));
}

fn conres_pdu(id: [u8; 6]) -> Vec<u8> {
    let mut p = vec![62]; // LCID 62: UE contention resolution identity, 6 octets
    p.extend_from_slice(&id);
    p
}

fn session(ccch: [u8; 6]) -> Session {
    let mut s = Session::new(Some(Attach::new(ccch, vec![0x7e, 0, 0x41])), None);
    s.common = Some(common());
    s
}

#[test]
fn msg4_then_t300_then_a_fresh_attach_on_the_same_harq_process() {
    let cs = coreset();
    let mut dm = Demod::new();
    let ccch = crate::rrc::ul::setup_request(0x12_3456_789a, crate::rrc::ul::CAUSE_MO_SIGNALLING);
    let mut s = session(ccch);
    let mut ul = Vec::new();
    let mut paths = Vec::new();
    for now in 100..1_400 {
        if now == 100 || now == 1_200 {
            s.att.as_mut().unwrap().on_rar(now, &rar(TC_RNTI), &common()).unwrap();
        }
        // each Msg4 on HARQ process 0 with NDI 0; the RRCSetup never comes
        if now == 110 || now == 1_210 {
            let id = s.att.as_ref().unwrap().ccch;
            let x = gnb_slot(&cs, now, TC_RNTI, &dci(0, 0, 5, &cs), &conres_pdu(id));
            paths.push(ue_slot(&mut s, &mut dm, &cs, &x, now, TC_RNTI).expect("DCI"));
        }
        ul_slot(&mut s, now, &mut ul);
        match s.failed(now) {
            None => {}
            Some(c) => {
                assert_eq!((c, now), (Cause::T300Expiry, 1_106), "T300 from Msg3 at 106");
                assert_eq!(s.att.as_ref().unwrap().conres, Some(110));
                let ccch2 = crate::rrc::ul::setup_request(0x0f_edcb_a987, crate::rrc::ul::CAUSE_MO_SIGNALLING);
                let old = s.reset_for_recovery(Attach::new(ccch2, vec![]), None, 1).unwrap();
                assert_eq!(old.ccch, ccch);
                assert_eq!(s.dl[&0].n(), 0, "MAC reset empties the process");
            }
        }
    }
    // the new Msg4 decodes as a new TB, not combined with the old one,
    // and wins with the new identity
    assert_eq!(paths, vec![Path::Toggled, Path::Toggled]);
    assert_eq!(s.recoveries, 1);
    assert_eq!(s.att.as_ref().unwrap().conres, Some(1_210));
    assert_eq!(ul, vec![(106, "msg3"), (114, "ack"), (1_206, "msg3"), (1_214, "ack")]);
    assert_eq!(s.failed(1_399), None);
}

#[test]
fn msg4_for_another_ue_loses_the_contention() {
    let cs = coreset();
    let mut dm = Demod::new();
    let mut s = session([1, 2, 3, 4, 5, 6]);
    let mut ul = Vec::new();
    for now in 100..130 {
        if now == 100 {
            s.att.as_mut().unwrap().on_rar(now, &rar(TC_RNTI), &common()).unwrap();
        }
        if now == 110 {
            let x = gnb_slot(&cs, now, TC_RNTI, &dci(0, 0, 5, &cs), &conres_pdu([6, 5, 4, 3, 2, 1]));
            assert_eq!(ue_slot(&mut s, &mut dm, &cs, &x, now, TC_RNTI), Some(Path::Toggled));
        }
        ul_slot(&mut s, now, &mut ul);
    }
    assert_eq!(s.failed(130), Some(Cause::ContentionLost));
    assert_eq!(ul, vec![(106, "msg3")], "no HARQ-ACK for a lost contention");
}

#[test]
fn another_ues_msg4_never_reaches_our_attach() {
    // two UEs in one cell: the other UE's Msg4 (DCI CRC scrambled with its
    // TC-RNTI, TS 38.212 §7.3.2) is no PDCCH hit for ours, so our attach
    // neither loses the contention nor sends a HARQ-ACK for it; our own
    // Msg4 later still wins
    let cs = coreset();
    let mut dm = Demod::new();
    let ccch = [1, 2, 3, 4, 5, 6];
    let mut s = session(ccch);
    let mut ul = Vec::new();
    for now in 100..130 {
        if now == 100 {
            s.att.as_mut().unwrap().on_rar(now, &rar(TC_RNTI), &common()).unwrap();
        }
        if now == 110 {
            let x = gnb_slot(&cs, now, TC_RNTI + 1, &dci(0, 0, 5, &cs), &conres_pdu([6, 5, 4, 3, 2, 1]));
            assert_eq!(ue_slot(&mut s, &mut dm, &cs, &x, now, TC_RNTI), None);
        }
        if now == 112 {
            let x = gnb_slot(&cs, now, TC_RNTI, &dci(0, 0, 5, &cs), &conres_pdu(ccch));
            assert_eq!(ue_slot(&mut s, &mut dm, &cs, &x, now, TC_RNTI), Some(Path::Toggled));
        }
        ul_slot(&mut s, now, &mut ul);
    }
    assert_eq!(s.failed(130), None);
    assert_eq!(s.att.as_ref().unwrap().conres, Some(112));
    assert_eq!(ul, vec![(106, "msg3"), (116, "ack")]);
}

#[test]
fn a_long_run_keeps_its_memory_bounded() {
    let cs = coreset();
    let mut dm = Demod::new();
    let ccch = [7; 6];
    let mut s = session(ccch);
    let mut ul = Vec::new();
    let mut ndi = [0u8; 8];
    let mut sent = Vec::new();
    let mut most = 0;
    s.att.as_mut().unwrap().on_rar(100, &rar(TC_RNTI), &common()).unwrap();
    for now in 100..2_100 {
        // after the Msg4, a PDSCH every other slot over the 8 processes, each
        // a new TB; one in 50 does not decode and is sent again
        if now >= 110 && now % 2 == 0 {
            let h = ((now / 2) % 8) as u8;
            let pdu = if now == 110 { conres_pdu(ccch) } else { vec![] };
            let x = gnb_slot(&cs, now, TC_RNTI, &dci(ndi[h as usize], h, 5, &cs), &pdu);
            let x = if now % 100 == 50 { x.iter().map(|v| v.scale(0.0)).collect() } else { x };
            let path = ue_slot(&mut s, &mut dm, &cs, &x, now, TC_RNTI);
            if now == 110 {
                // the RRCSetup stops T300; what it configures is the attach
                // tests' (rar_to_msg3_to_conres_to_complete), not this one's
                s.att.as_mut().unwrap().setup = Some((now, 0));
            }
            if path.is_some() {
                ndi[h as usize] ^= 1;
                sent.push(now);
            }
        }
        ul_slot(&mut s, now, &mut ul);
        let x = s.att.as_ref().unwrap();
        // at most one UL use per slot over the slots `used` keeps and those decided ahead
        let bound = (crate::attach::USED_KEEP + AHEAD) as usize;
        assert!(x.used_len() <= bound, "used holds {} at {now}", x.used_len());
        most = most.max(x.used_len());
        assert!(s.dl.len() <= 8 && s.dl.values().all(|p| p.n() <= 1));
    }
    assert_eq!(s.failed(2_100), None);
    // an ACK every other slot: about half the kept window, not the whole run
    assert!((80..=90).contains(&most), "most {most}");
    // every PDSCH that decoded is ACKed k1 = 4 slots on, and nothing else is sent but Msg3
    let acks: Vec<u32> = ul.iter().filter(|u| u.1 == "ack").map(|u| u.0 - 4).collect();
    assert_eq!(acks, sent);
    assert_eq!(ul.iter().filter(|u| u.1 != "ack").collect::<Vec<_>>(), vec![&(106, "msg3")]);
}
