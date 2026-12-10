// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! The UE side of contention-based random access and RRC connection
//! setup, from the RAR to the RRCSetupComplete. It decides what to send
//! and in which slot; the caller receives, decodes, and puts the
//! returned transmissions on the uplink.
//!
//! - RAR to Msg3: TS 38.213 §8.2 and §8.3 (the RAR grant as a DCI 0_0
//!   grant, PUSCH in slot n + k2 + Δ, Δ of TS 38.214 Table 6.1.2.1.1-5),
//!   TS 38.321 §5.1.3 and §5.1.4 (TA, TC-RNTI, Msg3 from the CCCH SDU).
//! - Msg3 retransmission: a DCI 0_0 on the TC-RNTI before contention
//!   resolution (TS 38.321 §5.4.2.1) repeats the stored Msg3 TB.
//! - Contention resolution: TS 38.321 §5.1.5, the UE Contention
//!   Resolution Identity MAC CE equal to the CCCH SDU sent in Msg3; then
//!   the TC-RNTI is the C-RNTI. No match: contention lost, no HARQ-ACK.
//! - HARQ-ACK on PUCCH format 1: before dedicated PUCCH configuration
//!   the resource of TS 38.213 §9.2.1 with
//!   r_PUCCH = floor(2 n_CCE,0 / N_CCE) + 2 Δ_PRI, in slot n + k1
//!   (§9.2.3); after it, entry Δ_PRI of PUCCH resource set 0 (§9.2.1,
//!   §9.2.3). The PDSCH that carries the RRCSetup itself is acknowledged
//!   on the common resource: the dedicated one is not in use until the
//!   UE has applied the configuration it carries.
//! - Timing Advance Command MAC CE: TS 38.213 §4.2,
//!   N_TA,new = N_TA,old + (T_A - 31) 16 64 / 2^μ (here in T_A steps).
//! - SR: TS 38.213 §9.2.4, a positive SR on its format 1 resource is
//!   b(0) = 0, at the slots of periodicityAndOffset; sent while the
//!   RRCSetupComplete waits and no UL grant has come (TS 38.321 §5.4.4).
//! - UL grant on the C-RNTI: TS 38.321 §5.4.2.1 new transmission when
//!   the process is unused or its NDI toggled, else a retransmission of
//!   the stored TB; §5.4.3.1 builds the MAC PDU (`mac::ul`): as many
//!   SRB1 RLC PDUs on LCID 1 as fit (STATUS first, then retransmissions,
//!   then new data, `rlc::Am::pull`), and a Short BSR for what is left
//!   (§5.4.5). The BSR's 2 octets are kept out of the data room whenever
//!   something is buffered, since §5.4.3.1.3 ranks a BSR above data; a
//!   BSR goes in every such TB, not only when §5.4.5 triggers one.
//! - SRB1: RLC AM (`rlc`) under PDCP (`pdcp`); downlink LCID 1 SDUs go
//!   up through both into `dcch_in`, which the caller drains and
//!   decodes as DL-DCCH. The SR rule of §5.4.4 is approximated: an SR
//!   while an SRB or the DRB has data and no grant came in the last 40 slots.
//! - SRB2 (`add_srb2`, from the RRCReconfiguration, TS 38.331 §5.3.5.6.3):
//!   its RLC AM and PDCP entities on its LCID; downlink SDUs go into
//!   `dcch_in` as SRB1's do.
//! - The DRB (`add_drb`, from the RRCReconfiguration): its RLC AM and
//!   PDCP entities on its LCID; downlink SDUs go up into `ip_in`, IP
//!   packets come down through `send_ip`. Logical channel prioritization
//!   (TS 38.321 §5.4.3.1) is approximated by strict priority: SRB1, then
//!   SRB2, then the DRB in what is left (the SRBs' priorities 1 and 3 of
//!   TS 38.331 §9.2.1 rank above any DRB the test cell gives; its DRB's
//!   prioritisedBitRate is not modelled). The BSR (§5.4.5) is a Short BSR
//!   for the LCG of the highest priority channel with data left; when
//!   channels of two LCGs have data the rule asks for a Long BSR, which is
//!   not built (the sum goes in the Short BSR of the highest's LCG).
//! - Periodic CSI (TS 38.214 §5.2.1.4, TS 38.212 §6.3.1.1.2): the one
//!   report of the CellGroupConfig, a 4-bit wideband CQI for one 1-port
//!   NZP CSI-RS resource (no CRI, RI, PMI or LI bits), on its PUCCH
//!   format 2 resource at the slots of reportSlotConfig, once the
//!   RRCSetupComplete is under way. The CQI is from the SNR the caller
//!   measures (`dl_snr_db`, `uci::cqi_from_snr`): on the report's NZP
//!   CSI-RS (`csi_nzp`, §5.2.2.1), in every slot it is sent, so the CQI
//!   follows the channel even when no PDSCH decodes; 1 until one is known.
//! - UCI in one slot (TS 38.213 §9.2.5): the UCI for a slot is held until
//!   the caller takes the slot (`take`), then put in one PUCCH:
//!   - HARQ-ACK and CSI, with simultaneousHARQ-ACK-CSI: one format 2 on
//!     entry Δ_PRI of PUCCH resource set 1 (§9.2.1: set 1 is for 3 or more
//!     bits); without it the CSI is dropped (§9.2.5.2);
//!   - an SR occasion in a slot with a format 2: one SR bit, 1 positive,
//!     after the HARQ-ACK and before the CSI (§9.2.5.1);
//!   - positive SR and HARQ-ACK on format 1: the HARQ-ACK bit on the SR
//!     resource; negative SR: on its own resource (§9.2.5.1);
//!   - bits in the order HARQ-ACK, SR, CSI, each field MSB first
//!     (38.212 §6.3.1.1.1, §6.3.1.1.3).
//! - UCI in a PUSCH's slot (TS 38.213 §9.3, 38.212 §6.3.2): the HARQ-ACK
//!   bit and the CSI part 1 bits go on the PUSCH (`pusch::PuschUci`, β
//!   offsets and α from uci-OnPUSCH); an SR is not sent there (the MAC's
//!   BSR in the PUSCH stands for it, 38.321 §5.4.4). Without uci-OnPUSCH,
//!   or when the PUSCH has gone already, the UCI is dropped and counted.
//! - Overlap not handled: two HARQ-ACK bits in one slot (the later one is
//!   dropped and counted).
//! - RRCRelease (TS 38.331 §5.3.11, §5.3.8.3): leaving RRC_CONNECTED
//!   releases the MAC and PHY configuration, so `release` drops the
//!   dedicated configuration and the held UCI: no SR or CSI after it.

use crate::mac::ul::{self as macul, UlSub};
use crate::mac::{DlSub, Rar};
use crate::pdcp;
use crate::phy::cplx::C32;
use crate::phy::dci::Dci00;
use crate::phy::pdcch::riv_decode;
use crate::phy::pucch::{self, Format1, Format2};
use crate::phy::pusch::{self, Grant, UlCell};
use crate::phy::uci;
use crate::rlc;
use std::collections::BTreeMap;

/// Δ of TS 38.214 Table 6.1.2.1.1-5 for μ = 0.
pub const MSG3_DELTA: u32 = 2;

/// Slots of `used` kept behind the last `take`: well beyond any k1/k2
/// lead, so a late UCI for a slot already sent is still recognised.
pub(crate) const USED_KEEP: u32 = 160;

/// What the UE takes from SIB1 for the uplink.
#[derive(Clone, Debug)]
pub struct Common {
    pub ul: UlCell,
    /// pusch-TimeDomainAllocationList: (k2, S, L)
    pub pusch_rows: Vec<(u32, usize, usize)>,
    /// pucch-ResourceCommon, the row of TS 38.213 Table 9.2.1-1
    pub pucch_row: u8,
    /// hoppingId of PUCCH-ConfigCommon, else N_ID^cell
    pub pucch_n_id: u16,
}

pub use crate::rrc::cell_group::{dedicated_from_cg, Dedicated};

/// One uplink transmission.
#[derive(Clone, Debug)]
pub enum Ul {
    /// the grant, the TB, and the UCI multiplexed on it
    Pusch(Grant, Vec<u8>, Option<pusch::PuschUci>),
    /// the resource and its bit: 1 ACK, 0 NACK or positive SR
    Pucch(Format1, u8),
    /// a format 2 resource and its UCI bits, a_0 first
    Pucch2(Format2, Vec<u8>),
}

#[derive(Clone, Debug)]
pub struct Tx {
    /// absolute slot
    pub slot: u32,
    pub ul: Ul,
    /// what it is, for the log: msg3, pusch, ack, nack, sr, csi, or
    /// the parts of a multiplexed PUCCH (ack+csi, ack+sr, sr+csi, ...) or
    /// PUSCH (pusch+ack, pusch+csi, pusch+ack+csi)
    pub what: &'static str,
}

impl Tx {
    /// Resource grid rows from the UL BWP's RB 0, for `ofdm::modulate_slot` at `c.k_bwp`.
    pub fn grid(&self, c: &UlCell, amp: f32) -> Result<Vec<Vec<C32>>, String> {
        match &self.ul {
            Ul::Pusch(g, tb, u) => g.grid(c, tb, u.as_ref(), amp),
            Ul::Pucch(f, b) => f.grid(self.slot as usize % 10, *b, c.n_bwp, amp, c.f0_hz),
            Ul::Pucch2(f, a) => f.grid(self.slot as usize % 10, a, c.bwp_crb, c.n_bwp, amp, c.f0_hz),
        }
    }
}

/// The UCI decided for one slot, until the slot is taken.
#[derive(Clone, Debug, Default)]
struct Uci {
    /// a HARQ-ACK: its format 1 resource, the bit, Δ_PRI
    ack: Option<(Format1, u8, u8)>,
    /// a positive SR
    sr: bool,
    /// the CSI report's bits
    csi: Option<Vec<u8>>,
}

fn occasion(slot: u32, period: u32, off: u32) -> bool {
    period > 0 && (slot + period - off % period).is_multiple_of(period)
}

/// The DCI 1_0 that scheduled a PDSCH, as far as the HARQ-ACK needs it.
#[derive(Clone, Copy, Debug)]
pub struct Pdsch {
    pub now: u32,
    pub rnti: u16,
    pub k1: u8,
    /// PUCCH resource indicator Δ_PRI
    pub pri: u8,
    /// first CCE of the PDCCH and the CCEs of its CORESET
    pub n_cce0: usize,
    pub n_cce: usize,
}

/// A DRB's entities and configuration.
pub struct Bearer {
    pub setup: crate::rrc::bearer::DrbSetup,
    pub rlc: rlc::Am,
    pub pdcp: pdcp::Drb,
}

/// SRB2's entities and configuration.
pub struct SrbBearer {
    pub setup: crate::rrc::bearer::SrbSetup,
    pub rlc: rlc::Am,
    pub pdcp: pdcp::Srb,
}

/// The attach procedure's state.
#[derive(Default)]
pub struct Attach {
    /// the RRCSetupRequest, 48 bits, the contention resolution identity
    pub ccch: [u8; 6],
    /// RegistrationRequest for the RRCSetupComplete
    pub nas: Vec<u8>,
    /// ng-5G-S-TMSI-Part2 for the RRCSetupComplete, when the request went
    /// with Part1 (TS 38.331 §5.3.3.4)
    pub s_tmsi_part2: Option<u16>,
    /// TC-RNTI from the RAR; the C-RNTI after contention resolution
    pub rnti: Option<u16>,
    /// N_TA in T_A steps (16 64 Tc at μ = 0)
    pub ta: i32,
    msg3_tb: Vec<u8>,
    pub msg3_slot: Option<u32>,
    /// slot of the last Msg3 transmission, the first or a HARQ
    /// retransmission: ra-ContentionResolutionTimer runs from its end
    /// (TS 38.321 §5.1.5)
    pub msg3_last: Option<u32>,
    pub msg3_retx: usize,
    pub conres: Option<u32>,
    pub lost: bool,
    /// slot of the RRCSetup and its transaction id
    pub setup: Option<(u32, u8)>,
    pub ded: Option<Dedicated>,
    /// SRB1's RLC AM and PDCP entities
    pub rlc: rlc::Am,
    pub pdcp: pdcp::Srb,
    /// SRB2, once added
    pub srb2: Option<SrbBearer>,
    /// DL-DCCH messages received on SRB1 or SRB2, oldest first
    pub dcch_in: Vec<Vec<u8>>,
    /// the DRB, once added
    pub drb: Option<Bearer>,
    /// IP packets the DRB delivered, oldest first
    pub ip_in: Vec<Vec<u8>>,
    /// slot of the last UL grant on the C-RNTI
    pub last_grant: Option<u32>,
    /// slot of the PUSCH that carries the RRCSetupComplete
    pub complete: Option<u32>,
    /// per HARQ process: NDI and the TB
    harq: BTreeMap<u8, (u8, Vec<u8>)>,
    queue: Vec<Tx>,
    /// UCI per slot, not yet taken
    uci: BTreeMap<u32, Uci>,
    /// slots with a PUSCH or already taken, and what went in them; only
    /// the last `USED_KEEP` slots before the last `take` are kept
    used: BTreeMap<u32, &'static str>,
    pub dropped: usize,
    pub acks: usize,
    pub nacks: usize,
    /// UL grants with the stored NDI but another TBS, taken as new TBs
    pub ul_alias: usize,
    pub srs: usize,
    pub csis: usize,
    /// the DL SNR for the CQI: the last NZP CSI-RS measurement (the last
    /// PDSCH DM-RS when the cell configures no CSI-RS for it)
    pub dl_snr_db: Option<f32>,
    pub log: Vec<String>,
}

impl Attach {
    pub fn new(ccch: [u8; 6], nas: Vec<u8>) -> Self {
        Attach { ccch, nas, ..Default::default() }
    }

    /// Set up the DRB of an RRCReconfiguration with its user plane keys.
    pub fn add_drb(&mut self, s: crate::rrc::bearer::DrbSetup, keys: pdcp::Keys) {
        let mut p = pdcp::Drb::new(s.drb_id, s.pdcp_ul_bits, s.pdcp_dl_bits, s.integrity, s.t_reordering);
        p.tx = keys;
        p.rx = keys;
        self.drb = Some(Bearer { rlc: rlc::Am::with(s.rlc.clone()), pdcp: p, setup: s });
    }

    /// Set up SRB2 with its PDCP entity (keys from SRB1, `rrc::conn`).
    pub fn add_srb2(&mut self, s: crate::rrc::bearer::SrbSetup, pdcp: pdcp::Srb) {
        self.srb2 = Some(SrbBearer { rlc: rlc::Am::with(s.rlc.clone()), pdcp, setup: s });
    }

    /// Queue a PDCP PDU on SRB 1 or 2; false for SRB2 before it is added.
    pub fn push_srb(&mut self, srb: u8, pdu: Vec<u8>) -> bool {
        match (srb, self.srb2.as_mut()) {
            (2, Some(b)) => b.rlc.push(pdu),
            (2, None) => return false,
            _ => self.rlc.push(pdu),
        }
        true
    }

    /// Queue an IP packet on the DRB; false when there is none.
    pub fn send_ip(&mut self, pkt: &[u8]) -> bool {
        let Some(b) = self.drb.as_mut() else { return false };
        let pdu = b.pdcp.tx(pkt);
        b.rlc.push(pdu);
        true
    }

    fn pending(&self) -> bool {
        self.rlc.pending()
            || self.srb2.as_ref().is_some_and(|b| b.rlc.pending())
            || self.drb.as_ref().is_some_and(|b| b.rlc.pending())
    }

    fn drop_line(&mut self, slot: u32, what: &str, because: &str) {
        self.dropped += 1;
        self.log.push(format!("attach drop slot={slot} what={what} because={because}"));
    }

    /// A PUSCH: it always goes. The UCI held for its slot stays held and
    /// goes on it when the slot is taken (`take`). A PUCCH already taken
    /// for the slot goes too.
    fn push(&mut self, tx: Tx) {
        if let Some(other) = self.used.get(&tx.slot).copied() {
            self.drop_line(tx.slot, other, tx.what);
        }
        self.used.insert(tx.slot, tx.what);
        self.queue.push(tx);
    }

    /// Whether `slot` has a PUSCH not yet taken.
    fn pusch_queued(&self, slot: u32) -> bool {
        self.queue.iter().any(|t| t.slot == slot && matches!(t.ul, Ul::Pusch(..)))
    }

    /// The UCI of `slot` to add to, or None when the slot was taken
    /// already (then `what` is dropped and counted). A slot with a PUSCH
    /// not yet taken takes UCI.
    fn uci_at(&mut self, slot: u32, what: &str) -> Option<&mut Uci> {
        if let Some(other) = self.used.get(&slot).copied() {
            if !self.pusch_queued(slot) {
                self.drop_line(slot, what, other);
                return None;
            }
        }
        Some(self.uci.entry(slot).or_default())
    }

    /// Put a slot's UCI on the queued PUSCH of that slot (the module doc).
    fn uci_on_pusch(&mut self, slot: u32, u: Uci) {
        let cfg = self.ded.as_ref().and_then(|d| d.uci_pusch);
        let Some(i) = self.queue.iter().position(|t| t.slot == slot && matches!(t.ul, Ul::Pusch(..))) else { return };
        let tx = &mut self.queue[i];
        let Some(cfg) = cfg.filter(|_| tx.what != "msg3") else {
            let parts = [(u.ack.is_some(), "ack"), (u.sr, "sr"), (u.csi.is_some(), "csi")];
            let what: Vec<&str> = parts.iter().filter(|p| p.0).map(|p| p.1).collect();
            let because = tx.what;
            self.drop_line(slot, &what.join("+"), because);
            return;
        };
        let ack: Vec<u8> = u.ack.iter().map(|a| a.1).collect();
        let csi1 = u.csi.unwrap_or_default();
        let what = match (ack.is_empty(), csi1.is_empty()) {
            (true, true) => return,
            (false, true) => "pusch+ack",
            (true, false) => "pusch+csi",
            (false, false) => "pusch+ack+csi",
        };
        tx.what = what;
        if let Ul::Pusch(_, _, x) = &mut tx.ul {
            *x = Some(pusch::PuschUci { ack, csi1, cfg });
        }
        self.used.insert(slot, what);
    }

    /// One PUCCH from a slot's UCI (§9.2.5, the module doc).
    fn build_uci(&self, slot: u32, u: Uci) -> Result<Option<Tx>, String> {
        let ded = self.ded.as_ref();
        let sr_res = ded.and_then(|d| d.sr.clone()).filter(|(_, p, o)| occasion(slot, *p, *o)).map(|x| x.0);
        let csi = u.csi.filter(|_| u.ack.is_none() || ded.is_some_and(|d| d.ack_csi));
        if let Some(cqi) = csi {
            let d = ded.ok_or("CSI without a dedicated configuration")?;
            let (mut f, mut bits, mut what) = (d.csi.as_ref().ok_or("CSI without a report")?.0.clone(), vec![], "csi");
            if let Some((_, b, pri)) = &u.ack {
                f = d.set1.get(*pri as usize).ok_or(format!("PRI {pri} beyond PUCCH resource set 1"))?.clone();
                bits.push(*b);
                what = "ack+csi";
            }
            if sr_res.is_some() {
                bits.push(u8::from(u.sr));
                what = if u.ack.is_some() { "ack+sr+csi" } else { "sr+csi" };
            }
            bits.extend(cqi);
            f.rnti = self.rnti.ok_or("no RNTI")?;
            f.prbs_for(bits.len())?;
            return Ok(Some(Tx { slot, ul: Ul::Pucch2(f, bits), what }));
        }
        if let Some((f, b, _)) = u.ack {
            let what = if b == 1 { "ack" } else { "nack" };
            return Ok(Some(match sr_res.filter(|_| u.sr) {
                Some(s) => Tx { slot, ul: Ul::Pucch(s, b), what: if b == 1 { "ack+sr" } else { "nack+sr" } },
                None => Tx { slot, ul: Ul::Pucch(f, b), what },
            }));
        }
        if u.sr {
            let s = sr_res.ok_or("SR off its occasion")?;
            return Ok(Some(Tx { slot, ul: Ul::Pucch(s, 0), what: "sr" }));
        }
        Ok(None)
    }

    /// UL slots still remembered as used, for the tests' bound on memory.
    #[cfg(test)]
    pub(crate) fn used_len(&self) -> usize {
        self.used.len()
    }

    /// The transmissions for the slots up to `upto`, decided so far, in
    /// slot order. The UCI of later slots is held so that what comes for
    /// the same slot is put in one PUCCH.
    pub fn take(&mut self, upto: u32) -> Vec<Tx> {
        let later = self.uci.split_off(&upto.saturating_add(1));
        for (slot, u) in std::mem::replace(&mut self.uci, later) {
            if self.pusch_queued(slot) {
                self.uci_on_pusch(slot, u);
                continue;
            }
            match self.build_uci(slot, u) {
                Ok(Some(tx)) => {
                    self.used.insert(slot, tx.what);
                    self.queue.push(tx);
                }
                Ok(None) => {}
                Err(e) => self.drop_line(slot, "uci", &e.replace(' ', "_")),
            }
        }
        // a late ACK for a slot just taken must still find it (and be
        // dropped and counted); slots further back can no longer be asked for
        if upto != u32::MAX {
            self.used = self.used.split_off(&upto.saturating_sub(USED_KEEP));
        }
        let (mut now, later): (Vec<Tx>, Vec<Tx>) = self.queue.drain(..).partition(|t| t.slot <= upto);
        self.queue = later;
        now.sort_by_key(|t| t.slot);
        now
    }

    #[allow(clippy::too_many_arguments)]
    fn grant(
        &self,
        c: &Common,
        slot: u32,
        fdra: u32,
        tdra: u8,
        mcs: u8,
        rv: u8,
        add_pos: u8,
    ) -> Result<(Grant, u32), String> {
        let &(k2, s, l) = c.pusch_rows.get(tdra as usize).ok_or(format!("PUSCH TDRA row {tdra} not in SIB1"))?;
        let (rb_start, n_rb) = riv_decode(fdra, c.ul.n_bwp).ok_or(format!("PUSCH FDRA {fdra}"))?;
        let rnti = self.rnti.ok_or("no RNTI")?;
        Ok((Grant { rb_start, n_rb, s, l, mcs, rv, rnti, slot: 0, add_pos }, k2 + slot))
    }

    /// Our RAR (the caller matched RA-RNTI and RAPID) in slot `now`.
    pub fn on_rar(&mut self, now: u32, r: &Rar, c: &Common) -> Result<(), String> {
        if self.rnti.is_some() {
            return Ok(());
        }
        if r.grant.hopping != 0 {
            return Err("Msg3 frequency hopping not handled".into());
        }
        // the RAR counts only when its Msg3 can be built: an error leaves
        // no RNTI, so the attempt is over and the caller fails it (§5.1.4)
        self.rnti = Some(r.tc_rnti);
        let built = self
            .grant(c, now + MSG3_DELTA, r.grant.fdra_for(c.ul.n_bwp), r.grant.tdra, r.grant.mcs, 0, 2)
            .and_then(|(mut g, t)| {
                g.slot = t as usize % 10;
                Ok((macul::msg3(self.ccch, g.tbs_bytes(&c.ul)?)?, g, t))
            });
        let (tb, g, t) = built.inspect_err(|_| self.rnti = None)?;
        self.ta = r.ta as i32;
        self.msg3_tb = tb;
        self.msg3_slot = Some(t);
        self.msg3_last = Some(t);
        self.log.push(format!(
            "attach msg3 slot={t} tc_rnti=0x{:04x} rb={}+{} sym={}+{} mcs={} tbs={} ta={}",
            r.tc_rnti,
            g.rb_start,
            g.n_rb,
            g.s,
            g.l,
            g.mcs,
            self.msg3_tb.len(),
            self.ta
        ));
        let tb = self.msg3_tb.clone();
        self.push(Tx { slot: t, ul: Ul::Pusch(g, tb, None), what: "msg3" });
        Ok(())
    }

    /// A DCI 0_0 on our RNTI in slot `now`.
    pub fn on_ul_dci(&mut self, now: u32, d: &Dci00, c: &Common) -> Result<(), String> {
        if self.rnti.is_none() || self.lost {
            return Ok(());
        }
        if d.hopping != 0 {
            return Err("PUSCH frequency hopping not handled".into());
        }
        let add_pos = self.ded.as_ref().filter(|_| self.conres.is_some()).map_or(2, |x| x.add_pos);
        let (mut g, t) = self.grant(c, now, d.fdra, d.tdra, d.mcs, d.rv, add_pos)?;
        g.slot = t as usize % 10;
        let tbs = g.tbs_bytes(&c.ul)?;
        if self.conres.is_none() {
            // a Msg3 retransmission: same TB, the DCI's RV
            if tbs != self.msg3_tb.len() {
                return Err(format!("Msg3 retransmission TBS {tbs} != {}", self.msg3_tb.len()));
            }
            self.msg3_retx += 1;
            self.msg3_last = Some(t);
            self.log.push(format!("attach msg3_retx slot={t} rv={}", d.rv));
            let tb = self.msg3_tb.clone();
            self.push(Tx { slot: t, ul: Ul::Pusch(g, tb, None), what: "msg3" });
            return Ok(());
        }
        self.last_grant = Some(now);
        // §5.4.2.1: an NDI equal to the stored one means a retransmission.
        // A UE that missed the grant of a new TB on this process sees the
        // NDI of the next new TB unchanged; a TB of another size cannot be
        // the stored one, so it is a new TB. (With the same size the two
        // cannot be told apart: the old TB goes again and the gNB's RLC
        // drops the duplicate.)
        let alias = self.harq.get(&d.harq).is_some_and(|(ndi, tb)| *ndi == d.ndi && tb.len() != tbs);
        let new = alias || self.harq.get(&d.harq).is_none_or(|(ndi, _)| *ndi != d.ndi);
        if alias {
            self.ul_alias += 1;
        }
        let tb = if new {
            let mut subs = vec![];
            // §5.4.3.1.3: a BSR MAC CE ranks above data of every logical
            // channel but UL-CCCH, so its 2 octets are kept out of the data
            // room while anything is buffered (else a full TB never carries
            // it and the gNB only ever sees SRs)
            let srb2_buf = |s: &Self| s.srb2.as_ref().map_or(0, |b| b.rlc.buffered());
            let drb_buf = |s: &Self| s.drb.as_ref().map_or(0, |b| b.rlc.buffered());
            let buffered = self.rlc.buffered() + srb2_buf(self) + drb_buf(self);
            let reserve = if buffered > 0 && tbs >= 2 { 2 } else { 0 };
            let mut left = tbs - reserve;
            // strict priority: SRB1, SRB2, the DRB; a channel is left for
            // good once it has nothing more that fits
            let mut stage = 0;
            while left >= 4 && stage < 3 {
                let room = if left > 257 { left - 3 } else { left - 2 };
                let got = match stage {
                    0 => self.rlc.pull(room, now as u64).map(|p| (1, p)),
                    1 => self.srb2.as_mut().and_then(|b| b.rlc.pull(room, now as u64).map(|p| (b.setup.lcid, p))),
                    _ => self.drb.as_mut().and_then(|b| b.rlc.pull(room, now as u64).map(|p| (b.setup.lcid, p))),
                };
                let Some((lcid, p)) = got else {
                    stage += 1;
                    continue;
                };
                left -= p.len() + if p.len() < 256 { 2 } else { 3 };
                subs.push(UlSub::Sdu(lcid, p));
            }
            left += reserve;
            let sdus = subs.len();
            let srb_rest = self.rlc.buffered();
            let srb2_rest = srb2_buf(self);
            let rest = srb_rest + srb2_rest + drb_buf(self);
            // with data left a BSR goes in the kept room; with none left, a
            // kept room carries a zero BSR (a padding BSR, §5.4.5), so the
            // gNB learns the buffer is empty
            if (rest > 0 || reserve > 0) && left >= 2 {
                let lcg = match (&self.srb2, &self.drb) {
                    _ if srb_rest > 0 => 0,
                    (Some(b), _) if srb2_rest > 0 => b.setup.lcg,
                    (_, Some(b)) => b.setup.lcg,
                    _ => 0,
                };
                subs.push(UlSub::ShortBsr(lcg, if rest == 0 { 0 } else { rest as u32 + 2 }));
            }
            let tb = macul::build(&subs, tbs)?;
            if sdus > 0 && self.complete.is_none() {
                self.complete = Some(t);
            }
            self.log.push(format!(
                "attach pusch slot={t} harq={} new=1 rb={}+{} mcs={} tbs={tbs} rlc_pdus={sdus} bsr={}{}",
                d.harq,
                g.rb_start,
                g.n_rb,
                d.mcs,
                rest,
                if alias { " alias=1" } else { "" }
            ));
            self.harq.insert(d.harq, (d.ndi, tb.clone()));
            tb
        } else {
            let tb = self.harq[&d.harq].1.clone();
            self.log.push(format!("attach pusch slot={t} harq={} new=0 rv={}", d.harq, d.rv));
            tb
        };
        self.push(Tx { slot: t, ul: Ul::Pusch(g, tb, None), what: "pusch" });
        Ok(())
    }

    /// The RRCSetup on our RNTI in slot `now`, transaction `tid`, with what
    /// its CellGroupConfig gives the uplink.
    fn on_setup(&mut self, now: u32, tid: u8, ded: Result<Dedicated, String>) -> Result<(), String> {
        if self.setup.is_some() {
            return Ok(());
        }
        self.setup = Some((now, tid));
        let rrc = crate::rrc::ul::setup_complete(tid, 1, &self.nas, self.s_tmsi_part2)?;
        let pdu = self.pdcp.tx(&rrc);
        self.log.push(format!(
            "attach setup slot={now} transaction={tid} complete_bytes={} rlc_bytes={} dedicated={}",
            rrc.len(),
            pdu.len() + 2,
            match &ded {
                Ok(d) => format!(
                    "set0:{}:sr:{}:dmrs_pos{}",
                    d.set0.len(),
                    d.sr.as_ref().map_or("none".into(), |(f, p, o)| format!("prb{}+cs{}+sl{p}+{o}", f.prb[0], f.m0)),
                    d.add_pos
                ),
                Err(e) => format!("fail_{}", e.replace(' ', "_")),
            }
        ));
        self.rlc.push(pdu);
        self.ded = Some(ded?);
        Ok(())
    }

    /// A PDSCH on `p.rnti` in slot `p.now`, its subPDUs or None when its
    /// CRC failed, and the RRCSetup it carries (transaction id and the
    /// uplink parts of its CellGroupConfig), if any.
    pub fn on_pdsch(
        &mut self,
        p: &Pdsch,
        subs: Option<&[DlSub]>,
        setup: Option<(u8, Result<Dedicated, String>)>,
        c: &Common,
    ) -> Result<(), String> {
        if Some(p.rnti) != self.rnti || self.lost {
            return Ok(());
        }
        let now = p.now;
        let t = now + p.k1 as u32;
        if self.conres.is_none() {
            let Some(subs) = subs else { return Ok(()) };
            match subs.iter().find_map(|s| if let DlSub::ConRes(id) = s { Some(*id) } else { None }) {
                Some(id) if id == self.ccch => {
                    self.conres = Some(now);
                    self.log.push(format!("attach conres slot={now} match=1 c_rnti=0x{:04x}", p.rnti));
                }
                Some(_) => {
                    self.lost = true;
                    self.log.push(format!("attach conres slot={now} match=0 contention_lost"));
                    return Ok(());
                }
                None => return Ok(()),
            }
        }
        for s in subs.unwrap_or(&[]) {
            match s {
                DlSub::Ta { ta, .. } => {
                    self.ta += *ta as i32 - 31;
                    self.log.push(format!("attach ta_cmd slot={now} t_a={ta} n_ta={}", self.ta));
                }
                DlSub::Sdu { lcid: 1, data } => {
                    for sdu in self.rlc.rx(data, now as u64) {
                        match self.pdcp.rx(&sdu) {
                            Ok(m) => self.dcch_in.push(m),
                            Err(e) => self.log.push(format!("attach srb1_drop slot={now} why={}", e.replace(' ', "_"))),
                        }
                    }
                }
                DlSub::Sdu { lcid, data } if self.srb2.as_ref().is_some_and(|b| b.setup.lcid == *lcid) => {
                    let b = self.srb2.as_mut().unwrap();
                    for sdu in b.rlc.rx(data, now as u64) {
                        match b.pdcp.rx(&sdu) {
                            Ok(m) => self.dcch_in.push(m),
                            Err(e) => self.log.push(format!("attach srb2_drop slot={now} why={}", e.replace(' ', "_"))),
                        }
                    }
                }
                DlSub::Sdu { lcid, data } if self.drb.as_ref().is_some_and(|b| b.setup.lcid == *lcid) => {
                    let b = self.drb.as_mut().unwrap();
                    for sdu in b.rlc.rx(data, now as u64) {
                        match b.pdcp.rx(&sdu, now as u64) {
                            Ok(v) => self.ip_in.extend(v),
                            Err(e) => self.log.push(format!("attach drb_drop slot={now} why={}", e.replace(' ', "_"))),
                        }
                    }
                }
                _ => {}
            }
        }
        // the dedicated PUCCH is in use once the configuration that brings it is applied
        // (the resource is picked before the setup is applied; its error, if
        // any, is returned after, as the setup's own error comes first)
        let res = match &self.ded {
            Some(d) => d.set0.get(p.pri as usize).cloned().ok_or(format!("PRI {} beyond PUCCH resource set 0", p.pri)),
            None if p.n_cce == 0 => Err("CORESET of 0 CCEs".into()),
            None => pucch::common(c.pucch_row, 2 * p.n_cce0 / p.n_cce + 2 * p.pri as usize, c.ul.n_bwp, c.pucch_n_id),
        };
        if let Some((tid, ded)) = setup {
            self.on_setup(now, tid, ded)?;
        }
        let res = res?;
        let bit = u8::from(subs.is_some());
        let what = if bit == 1 { "ack" } else { "nack" };
        let Some(u) = self.uci_at(t, what) else { return Ok(()) };
        if u.ack.is_some() {
            self.drop_line(t, what, "ack_two_harq_bits_not_handled");
            return Ok(());
        }
        u.ack = Some((res, bit, p.pri));
        if bit == 1 {
            self.acks += 1;
        } else {
            self.nacks += 1;
        }
        Ok(())
    }

    /// RRCRelease took effect at slot `now`: no dedicated PUCCH from here on.
    /// The connection setup went through: Msg3 sent, contention won, the
    /// RRCSetup applied and the RRCSetupComplete under way (the UE's half of
    /// the connection-setup check; the gNB's log holds the other half).
    pub fn connected(&self) -> bool {
        self.msg3_slot.is_some()
            && self.conres.is_some()
            && self.setup.is_some()
            && self.complete.is_some()
            && !self.lost
    }

    pub fn release(&mut self, now: u32) {
        let held = self.uci.len();
        self.ded = None;
        self.uci.clear();
        self.log.push(format!("attach release slot={now} held_uci_dropped={held}"));
    }

    /// Called once per slot `now`: the RLC timers, and for slot
    /// `now + ahead` a positive SR when one is due, and the CSI report
    /// when it is due.
    pub fn tick(&mut self, now: u32, ahead: u32) {
        self.rlc.tick(now as u64);
        if let Some(b) = self.srb2.as_mut() {
            b.rlc.tick(now as u64);
        }
        if let Some(b) = self.drb.as_mut() {
            b.rlc.tick(now as u64);
            self.ip_in.extend(b.pdcp.tick(now as u64));
        }
        let Some(d) = self.ded.as_ref() else { return };
        let (sr, csi) = (d.sr.as_ref().map(|x| (x.1, x.2)), d.csi.as_ref().map(|x| (x.1, x.2)));
        let t = now + ahead;
        let recent = self.last_grant.is_some_and(|g| now < g + 40);
        if let Some((period, off)) = sr {
            if self.pending() && !recent && occasion(t, period, off) && !self.used.contains_key(&t) {
                self.srs += 1;
                self.uci.entry(t).or_default().sr = true;
            }
        }
        if let Some((period, off)) = csi {
            if self.complete.is_some() && occasion(t, period, off) && !self.used.contains_key(&t) {
                let cqi = self.dl_snr_db.map_or(1, uci::cqi_from_snr);
                self.csis += 1;
                self.uci.entry(t).or_default().csi = Some(uci::msb_first(cqi as u32, 4).collect());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mac::RarGrant;

    fn common() -> Common {
        Common {
            ul: UlCell { k_bwp: -312, bwp_crb: 0, n_bwp: 52, f0_hz: 1_747_500_000, type_a_pos: 2, pci: 1 },
            pusch_rows: vec![(4, 0, 14)],
            pucch_row: 11,
            pucch_n_id: 1,
        }
    }

    fn rar() -> Rar {
        // fdra 112 = RIV of 3 PRBs from PRB 8 over 52; tdra 0; mcs 0
        let grant = RarGrant { hopping: 0, fdra: 112, tdra: 0, mcs: 0, tpc: 7, csi: 0 };
        Rar { rapid: 41, ta: 2, grant_bits: 0, grant, tc_rnti: 0x4601 }
    }

    fn pd(now: u32, pri: u8) -> Pdsch {
        Pdsch { now, rnti: 0x4601, k1: 4, pri, n_cce0: 0, n_cce: 8 }
    }

    fn ded() -> Dedicated {
        let f = |prb, m0| Format1 { prb: [prb, prb], hop: false, first_sym: 0, n_sym: 14, m0, occ: 0, n_id: 1 };
        Dedicated {
            set0: vec![f(0, 0), f(0, 6)],
            sr: Some((f(4, 0), 20, 0)),
            set1: vec![],
            csi: None,
            csi_nzp: None,
            csi_one_shot: false,
            ack_csi: false,
            add_pos: 2,
            uci_pusch: None,
        }
    }

    #[test]
    fn a_rar_without_a_buildable_msg3_leaves_no_rnti() {
        let c = common();
        let ccch = crate::rrc::ul::setup_request(0x1234, 3);
        let mut a = Attach::new(ccch, vec![]);
        let mut r = rar();
        r.grant.tdra = 15; // no such PUSCH TDRA row in SIB1
        assert!(a.on_rar(100, &r, &c).is_err());
        assert_eq!((a.rnti, a.msg3_slot, a.msg3_last), (None, None, None));
        a.on_rar(200, &rar(), &c).unwrap();
        assert!(a.rnti.is_some() && a.msg3_last.is_some(), "the next RAR still counts");
    }

    #[test]
    fn rar_to_msg3_to_conres_to_complete() {
        let c = common();
        let ccch = crate::rrc::ul::setup_request(0x55_5555_5555 & ((1 << 39) - 1), 3);
        let mut a = Attach::new(ccch, vec![0x7e, 0, 0x41]);
        a.on_rar(100, &rar(), &c).unwrap();
        let t = a.take(u32::MAX);
        assert_eq!(t.len(), 1);
        assert_eq!(t[0].slot, 106, "n + k2 + Δ");
        let Ul::Pusch(g, tb, _) = &t[0].ul else { panic!() };
        assert_eq!((g.rb_start, g.n_rb, g.rnti, g.slot), (8, 3, 0x4601, 6));
        assert_eq!(tb[0], macul::LCID_CCCH48);
        assert_eq!(&tb[1..7], &ccch);
        assert!(t[0].grid(&c.ul, 0.3).is_ok());

        // someone else's identity: lost, nothing sent
        let mut b = Attach::new(ccch, vec![]);
        b.on_rar(100, &rar(), &c).unwrap();
        b.take(u32::MAX);
        b.on_pdsch(&pd(110, 0), Some(&[DlSub::ConRes([9; 6])]), None, &c).unwrap();
        assert!(b.lost && b.take(u32::MAX).is_empty());

        // ours: ACK on the common resource, r_PUCCH = 0
        a.on_pdsch(&pd(110, 0), Some(&[DlSub::ConRes(ccch)]), None, &c).unwrap();
        let t = a.take(u32::MAX);
        assert_eq!((t[0].slot, t[0].what), (114, "ack"));
        let Ul::Pucch(f, 1) = &t[0].ul else { panic!() };
        assert_eq!(f.prb, [0, 51]);

        // RRCSetup: ACK on the common resource still, then SR at slot % 20 == 0
        a.on_pdsch(&pd(118, 0), Some(&[]), Some((0, Ok(ded()))), &c).unwrap();
        assert!(matches!(&a.take(u32::MAX)[0].ul, Ul::Pucch(f, 1) if f.hop));
        for now in 118..140 {
            a.tick(now, 3);
        }
        let srs: Vec<u32> = a.take(u32::MAX).iter().map(|t| t.slot).collect();
        assert_eq!(srs, vec![140]);

        // a grant: the RRCSetupComplete goes on LCID 1, SR stops
        let d = Dci00 { fdra: 1204, tdra: 0, hopping: 0, mcs: 9, ndi: 1, rv: 0, harq: 0, tpc: 1 };
        a.on_ul_dci(142, &d, &c).unwrap();
        let t = a.take(u32::MAX);
        assert_eq!((t[0].slot, a.complete), (146, Some(146)));
        let Ul::Pusch(_, tb, _) = &t[0].ul else { panic!() };
        assert_eq!(tb[0], 1);
        a.tick(157, 3);
        assert!(a.take(u32::MAX).is_empty());
        // the same NDI again: the same TB
        a.on_ul_dci(150, &Dci00 { rv: 2, ..d.clone() }, &c).unwrap();
        let Ul::Pusch(_, tb2, _) = &a.take(u32::MAX)[0].ul else { panic!() };
        assert_eq!(tb, tb2);
        // the same NDI with another TBS: a missed grant, so a new TB
        a.on_ul_dci(152, &Dci00 { mcs: 4, rv: 0, ..d.clone() }, &c).unwrap();
        let Ul::Pusch(_, tb3, _) = &a.take(u32::MAX)[0].ul else { panic!() };
        assert_ne!(tb3.len(), tb.len());
        assert_eq!(a.ul_alias, 1);
        assert!(a.log.last().unwrap().ends_with(" alias=1"));
        // a later PDSCH: dedicated resource Δ_PRI 1, TA command applied
        a.on_pdsch(&pd(160, 1), Some(&[DlSub::Ta { tag: 0, ta: 29 }]), None, &c).unwrap();
        let t = a.take(u32::MAX);
        assert!(matches!(&t[0].ul, Ul::Pucch(f, 1) if f.m0 == 6 && !f.hop));
        assert_eq!(a.ta, 0);
        // a DL-DCCH message on SRB1 with a poll: up to dcch_in, then an SR
        // for the STATUS once no grant came for 40 slots, and the STATUS
        // RLC AMD PDU (12-bit SN 0, poll) holding a PDCP SRB PDU (SN 0, zero MAC-I)
        let dl = vec![0xc0, 0, 0, 0, 0x28, 1, 0, 0, 0, 0];
        a.on_pdsch(&pd(170, 0), Some(&[DlSub::Sdu { lcid: 1, data: dl }]), None, &c).unwrap();
        assert_eq!(a.dcch_in, vec![vec![0x28, 1]]);
        assert!(a.rlc.pending(), "a STATUS for the poll");
        a.take(u32::MAX);
        for now in 180..200 {
            a.tick(now, 3);
        }
        let srs: Vec<u32> = a.take(u32::MAX).iter().map(|t| t.slot).collect();
        assert_eq!(srs, vec![200]);
        a.on_ul_dci(200, &Dci00 { ndi: 0, ..d.clone() }, &c).unwrap();
        let Ul::Pusch(_, tb, _) = &a.take(u32::MAX)[0].ul else { panic!() };
        assert_eq!((tb[0], tb[2] >> 7), (1, 0), "LCID 1, D/C = 0: a STATUS PDU");
        assert!(!a.rlc.pending());
    }

    #[test]
    fn small_grant_sends_a_bsr_and_overlaps_drop_the_pucch() {
        let c = common();
        let mut a = Attach::new([1; 6], vec![0; 30]);
        a.on_rar(0, &rar(), &c).unwrap();
        // contention resolution and the RRCSetup in one PDSCH
        a.on_pdsch(&pd(10, 0), Some(&[DlSub::ConRes([1; 6])]), Some((1, Ok(ded()))), &c).unwrap();
        assert_eq!((a.conres, a.setup), (Some(10), Some((10, 1))));
        a.take(u32::MAX);
        // 1 PRB MCS 0: 3 bytes, not enough for the PDU
        let d = Dci00 { fdra: 0, tdra: 0, hopping: 0, mcs: 0, ndi: 0, rv: 0, harq: 3, tpc: 1 };
        a.on_ul_dci(30, &d, &c).unwrap();
        let t = a.take(u32::MAX);
        let Ul::Pusch(_, tb, _) = &t[0].ul else { panic!() };
        assert_eq!(tb[0], macul::LCID_SHORT_BSR);
        assert!(a.complete.is_none());
        // an ACK for the PUSCH's slot is dropped
        a.on_pdsch(&pd(30, 0), Some(&[]), None, &c).unwrap();
        assert!(a.take(u32::MAX).is_empty());
        assert_eq!(a.dropped, 1);
    }

    #[test]
    fn used_slots_stay_bounded_over_a_long_run() {
        let c = common();
        let mut a = Attach::new([1; 6], vec![0; 30]);
        a.on_rar(0, &rar(), &c).unwrap();
        a.on_pdsch(&pd(10, 0), Some(&[DlSub::ConRes([1; 6])]), Some((1, Ok(ded()))), &c).unwrap();
        a.take(20);
        // a UL grant every 10 slots for 10000 slots, taken slot by slot
        for now in 20..10_020u32 {
            if now % 10 == 0 {
                let d =
                    Dci00 { fdra: 0, tdra: 0, hopping: 0, mcs: 0, ndi: (now / 10 % 2) as u8, rv: 0, harq: 3, tpc: 1 };
                a.on_ul_dci(now, &d, &c).unwrap();
            }
            a.tick(now, 4);
            a.take(now);
        }
        assert!(a.used.len() <= (USED_KEEP / 10 + 2) as usize, "used holds {}", a.used.len());
        // a late ACK for the PUSCH slot 10014, taken already: dropped and counted
        let before = a.dropped;
        a.on_pdsch(&pd(10_010, 0), Some(&[]), None, &c).unwrap();
        a.take(10_020);
        assert_eq!(a.dropped, before + 1);
    }

    #[test]
    fn drb_down_to_ip_in_and_ip_up_on_its_lcid() {
        let c = common();
        let mut a = Attach::new([1; 6], vec![0; 30]);
        a.on_rar(0, &rar(), &c).unwrap();
        a.on_pdsch(&pd(10, 0), Some(&[DlSub::ConRes([1; 6])]), Some((1, Ok(ded()))), &c).unwrap();
        a.take(u32::MAX);
        let d = Dci00 { fdra: 1204, tdra: 0, hopping: 0, mcs: 9, ndi: 1, rv: 0, harq: 0, tpc: 1 };
        a.on_ul_dci(30, &d, &c).unwrap();
        a.take(u32::MAX);
        assert!(!a.rlc.pending(), "the RRCSetupComplete went");
        let rlc = rlc::Config {
            sn_bits: 18,
            t_poll_retransmit: 100,
            poll_pdu: Some(16),
            poll_byte: None,
            max_retx: 32,
            t_reassembly: 20,
            t_status_prohibit: 10,
        };
        let s = crate::rrc::bearer::DrbSetup {
            drb_id: 1,
            pdu_session: 1,
            qfis: vec![1],
            pdcp_ul_bits: 18,
            pdcp_dl_bits: 18,
            integrity: false,
            t_reordering: Some(220),
            lcid: 4,
            rlc,
            priority: 5,
            lcg: 2,
        };
        a.add_drb(s, pdcp::Keys::default());
        // DL: AMD SN 0 (18-bit, full SDU) around PDCP COUNT 0 (18-bit)
        let mut dl = vec![0xc0, 0, 0, 0x80, 0, 0];
        dl.extend_from_slice(b"pkt");
        a.on_pdsch(&pd(40, 0), Some(&[DlSub::Sdu { lcid: 4, data: dl }]), None, &c).unwrap();
        assert_eq!(a.ip_in, vec![b"pkt".to_vec()]);
        // UL: the packet goes on LCID 4; while waiting, an SR is due
        assert!(a.send_ip(&[0x45; 40]));
        assert!(a.pending());
        a.on_ul_dci(60, &Dci00 { harq: 1, ..d }, &c).unwrap();
        let t = a.take(u32::MAX);
        let tb = t.iter().find_map(|x| if let Ul::Pusch(_, tb, _) = &x.ul { Some(tb) } else { None }).unwrap();
        // the STATUS for the poll first, then the data, both on LCID 4
        assert_eq!(tb[0] & 0x3f, 4);
        let first = tb[1] as usize;
        assert_eq!(tb[2] >> 7, 0, "a STATUS PDU (D/C 0)");
        assert_eq!(tb[2 + first] & 0x3f, 4);
        assert_eq!(&tb[4 + first..4 + first + 3], &[0xc0, 0, 0], "AMD SN 0, poll (empty buffer)");
        assert_eq!(&tb[7 + first..10 + first], &[0x80, 0, 0], "PDCP SN 0");
        assert!(!a.pending());
        // the TB had room left: a zero BSR tells the gNB the buffer is empty
        assert_eq!(short_bsr(tb), Some(2 << 5));
        // a backlog bigger than the grant: the full TB still carries the BSR
        for _ in 0..20 {
            assert!(a.send_ip(&[0x45; 1000]));
        }
        a.on_ul_dci(80, &Dci00 { harq: 2, ..d }, &c).unwrap();
        let t = a.take(u32::MAX);
        let tb = t.iter().find_map(|x| if let Ul::Pusch(_, tb, _) = &x.ul { Some(tb) } else { None }).unwrap();
        let b = short_bsr(tb).expect("a Short BSR in a full TB");
        assert_eq!(b >> 5, 2, "the DRB's LCG");
        assert!(b & 0x1f >= macul::bs5(15000), "the backlog, index {}", b & 0x1f);
    }

    /// SRB2: DL SDUs on its LCID go into `dcch_in`; in the UL it ranks
    /// below SRB1 and above the DRB, and the BSR names its LCG while it has
    /// data (invented LCG and LCIDs).
    #[test]
    fn srb2_down_to_dcch_and_up_before_the_drb() {
        let c = common();
        let mut a = Attach::new([1; 6], vec![0; 30]);
        a.on_rar(0, &rar(), &c).unwrap();
        a.on_pdsch(&pd(10, 0), Some(&[DlSub::ConRes([1; 6])]), Some((1, Ok(ded()))), &c).unwrap();
        a.take(u32::MAX);
        let d = Dci00 { fdra: 1204, tdra: 0, hopping: 0, mcs: 9, ndi: 1, rv: 0, harq: 0, tpc: 1 };
        a.on_ul_dci(30, &d, &c).unwrap();
        a.take(u32::MAX);
        assert!(!a.push_srb(2, vec![1]), "no SRB2 yet");
        let s = crate::rrc::bearer::SrbSetup { srb_id: 2, lcid: 2, rlc: rlc::Config::srb(), priority: 3, lcg: 1 };
        a.add_srb2(s, pdcp::Srb::new(2));
        a.add_drb(
            crate::rrc::bearer::DrbSetup {
                drb_id: 1,
                pdu_session: 1,
                qfis: vec![1],
                pdcp_ul_bits: 18,
                pdcp_dl_bits: 18,
                integrity: false,
                t_reordering: Some(220),
                lcid: 4,
                rlc: rlc::Config::srb(),
                priority: 5,
                lcg: 2,
            },
            pdcp::Keys::default(),
        );
        // DL: AMD SN 0 (12-bit, full SDU, no poll) around a PDCP SRB PDU
        let mut dl = vec![0x80, 0];
        dl.extend(pdcp::Srb::new(2).tx(b"dcch"));
        a.on_pdsch(&pd(40, 0), Some(&[DlSub::Sdu { lcid: 2, data: dl }]), None, &c).unwrap();
        assert_eq!(a.dcch_in, vec![b"dcch".to_vec()]);
        // UL: the DRB's data queued first still goes after SRB2's
        assert!(a.send_ip(&[0x45; 20]));
        assert!(a.push_srb(2, vec![0x11; 10]));
        a.on_ul_dci(60, &Dci00 { harq: 1, ..d }, &c).unwrap();
        let t = a.take(u32::MAX);
        let tb = t.iter().find_map(|x| if let Ul::Pusch(_, tb, _) = &x.ul { Some(tb) } else { None }).unwrap();
        assert_eq!(tb[0] & 0x3f, 2, "SRB2 first");
        let next = 2 + tb[1] as usize;
        assert_eq!(tb[next] & 0x3f, 4, "then the DRB");
        // a backlog on SRB2 alone: the BSR names SRB2's LCG
        for _ in 0..20 {
            assert!(a.push_srb(2, vec![0x22; 1000]));
        }
        a.on_ul_dci(80, &Dci00 { harq: 2, ..d }, &c).unwrap();
        let t = a.take(u32::MAX);
        let tb = t.iter().find_map(|x| if let Ul::Pusch(_, tb, _) = &x.ul { Some(tb) } else { None }).unwrap();
        assert_eq!(short_bsr(tb).expect("a Short BSR") >> 5, 1, "SRB2's LCG");
    }

    /// The Short BSR octet of a UL MAC PDU, if it has one.
    fn short_bsr(tb: &[u8]) -> Option<u8> {
        let mut i = 0;
        while i < tb.len() {
            let lcid = tb[i] & 0x3f;
            match lcid {
                macul::LCID_SHORT_BSR => return Some(tb[i + 1]),
                macul::LCID_PADDING => return None,
                _ if tb[i] & 0x40 != 0 => i += 3 + ((tb[i + 1] as usize) << 8 | tb[i + 2] as usize),
                _ => i += 2 + tb[i + 1] as usize,
            }
        }
        None
    }

    /// The test gNB's RRCSetup masterCellGroup, from a capture of an
    /// emulated test cell (PCI 1).
    fn lab_cell_group() -> Dedicated {
        let b = crate::sec::aes::hex(include_str!("testdata/lab_cell_group.hex"));
        let cg = crate::asn1::per::decode(crate::rrc::sib1::schema(), "CellGroupConfig", &b).unwrap();
        dedicated_from_cg(&cg, 1).unwrap()
    }

    #[test]
    fn csi_alone_with_an_ack_and_under_a_pusch() {
        let c = common();
        let mut a = Attach::new([1; 6], vec![]);
        (a.rnti, a.conres, a.ded, a.complete) = (Some(0x4601), Some(0), Some(lab_cell_group()), Some(10));
        // no SNR yet: CQI 1 on the report's own resource, at slot % 20 == 6
        for now in 20..30 {
            a.tick(now, 3);
        }
        let t = a.take(u32::MAX);
        assert_eq!(t.len(), 1);
        assert_eq!((t[0].slot, t[0].what), (26, "csi"));
        let Ul::Pucch2(f, bits) = &t[0].ul else { panic!() };
        assert_eq!((f.prb, f.first_sym, f.rnti, bits.clone()), (7, 4, 0x4601, vec![0, 0, 0, 1]));
        // an ACK for slot 46: HARQ-ACK then CQI 15, on set 1 entry Δ_PRI 2
        a.dl_snr_db = Some(40.0);
        a.on_pdsch(&pd(42, 2), Some(&[]), None, &c).unwrap();
        a.tick(43, 3);
        let t = a.take(46);
        assert_eq!(t.len(), 1);
        assert_eq!((t[0].slot, t[0].what), (46, "ack+csi"));
        let Ul::Pucch2(f, bits) = &t[0].ul else { panic!() };
        assert_eq!((f.prb, f.first_sym, bits.clone()), (6, 4, vec![1, 1, 1, 1, 1]));
        // its grid decodes back to the 5 bits
        let g = t[0].grid(&c.ul, 0.3).unwrap();
        assert_eq!(pucch::detect2(f, 6, 5, 0, &g, c.ul.f0_hz).unwrap(), vec![1, 1, 1, 1, 1]);
        // an ACK outside a CSI slot stays format 1 on set 0
        a.on_pdsch(&pd(50, 1), Some(&[]), None, &c).unwrap();
        assert!(matches!(&a.take(u32::MAX)[..], [Tx { slot: 54, ul: Ul::Pucch(..), what: "ack" }]));
        // a PUSCH in the CSI slot carries the held CSI (uci-OnPUSCH of the
        // test cell: ACK index 11, CSI-1 index 13, scaling f0p5)
        let cfg = a.ded.as_ref().unwrap().uci_pusch.unwrap();
        assert_eq!(cfg, pusch::UciOnPusch { beta_ack: 20000, beta_csi1: 6250, alpha: 50 });
        a.tick(63, 3);
        let d = Dci00 { fdra: 1204, tdra: 0, hopping: 0, mcs: 9, ndi: 1, rv: 0, harq: 0, tpc: 1 };
        a.on_ul_dci(62, &d, &c).unwrap();
        let t = a.take(u32::MAX);
        assert_eq!((t.len(), t[0].slot, t[0].what, a.dropped), (1, 66, "pusch+csi", 0));
        let Ul::Pusch(g, tb, Some(u)) = &t[0].ul else { panic!() };
        assert_eq!((u.ack.clone(), u.csi1.clone()), (vec![], vec![1, 1, 1, 1]));
        // and the gNB side gets both back from its grid
        let (al, dl) = (g.alloc(&c.ul).unwrap(), g.ulsch(&c.ul).unwrap());
        let x = crate::phy::ofdm::modulate_slot(&t[0].grid(&c.ul, 0.2).unwrap(), c.ul.k_bwp);
        let (llr, _) = crate::phy::pdsch::receive(&mut crate::phy::ofdm::Demod::new(), &x, &al).unwrap();
        let (ul, _, csi) = pusch::layout(&al, &dl, 0, 4, &cfg).unwrap().demux(&llr);
        assert_eq!(&crate::phy::pdsch::to_bytes(&dl.decode(&ul, 20).unwrap()), tb);
        assert_eq!(uci::rm_decode(&csi, 4).unwrap(), vec![1, 1, 1, 1]);
        assert_eq!(a.csis, 3);
        // an ACK due in a PUSCH's slot goes on it too
        a.on_pdsch(&pd(70, 2), Some(&[]), None, &c).unwrap();
        let d = Dci00 { ndi: 0, ..d };
        a.on_ul_dci(70, &d, &c).unwrap();
        let t = a.take(u32::MAX);
        assert_eq!((t.len(), t[0].slot, t[0].what, a.dropped), (1, 74, "pusch+ack", 0), "{t:?}");
        // after RRCRelease: no CSI, no SR
        a.tick(83, 3);
        a.release(84);
        for n in 84..200 {
            a.tick(n, 3);
        }
        assert!(a.take(u32::MAX).is_empty());
        assert_eq!(a.csis, 4, "the one held at 86 was dropped, none after");
    }
}
