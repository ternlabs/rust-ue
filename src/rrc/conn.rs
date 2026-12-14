// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! RRC in RRC_CONNECTED on SRB1 and SRB2 (TS 38.331 V15.8.0): what each
//! DL-DCCH message asks of the UE, and the PDCP PDUs it answers with, each
//! tagged with the SRB it goes on.
//! - DLInformationTransfer (§5.7.2): the NAS PDU goes to 5GMM; each NAS
//!   reply goes back in a ULInformationTransfer (§5.7.3).
//! - SecurityModeCommand (§5.3.4.3): derive KRRCint / KRRCenc from KgNB
//!   (TS 33.501 Annex A.8) for the indicated algorithms; verify the
//!   command's MAC-I with KRRCint; switch on integrity both ways and
//!   downlink ciphering; send SecurityModeComplete integrity protected but
//!   unciphered; then switch on uplink ciphering. Only NIA2 and NEA0/NEA2
//!   are implemented; any other choice is an error.
//! - RRCReconfiguration (§5.3.5.3): the dedicatedNAS-MessageList goes to
//!   5GMM, then RRCReconfigurationComplete, then the NAS replies. The
//!   masterCellGroup is kept for the MAC/PHY to apply; this module does not
//!   apply its PHY parts. The DRBs in force after the message, with their
//!   RLC bearers from the masterCellGroup (`bearer::drbs_after`), are
//!   handed to the caller in `new_drbs`; a new one's user plane keys come
//!   from [`Conn::up_keys`] (KUPenc / KUPint of TS 33.501 Annex A.8 for the
//!   algorithms of the AS SecurityModeCommand, §5.3.4.3). SRB2, when the radioBearerConfig adds
//!   it (`bearer::srb2_setup`, §5.3.5.6.3), gets a PDCP entity with SRB1's
//!   KRRCint / KRRCenc and COUNT 0 (TS 33.501 §6.8; 38.323 §5.1.1), handed
//!   to the caller in `new_srb2`; adding it before AS security is an error.
//! - Which SRB: ULInformationTransfer goes on SRB2 once it is established,
//!   else on SRB1 (§5.7.3.2 via §6.2.2), so the NAS replies to a
//!   reconfiguration that adds SRB2 already go on SRB2. Every other
//!   message here goes on SRB1.
//! - UECapabilityEnquiry (§5.6.1.3): for a request of rat-Type nr, a
//!   UECapabilityInformation with the bands this UE supports
//!   ([`BANDS`]); other RATs are left out of the reply.
//! - RRCRelease (§5.3.8): noted; the caller leaves RRC_CONNECTED.
//! - Anything else is listed in `unhandled`.

use super::bearer::{drbs_after, srb2_setup, DrbSetup, Drbs, SrbSetup};
use super::{dcch, ul};
use crate::asn1::per::Val;
use crate::nas::Mm;
use crate::pdcp::{Keys, Srb};
use crate::sec::kdf::{alg_key, ALG_2, RRC_ENC, RRC_INT, UP_ENC, UP_INT};

/// The NR bands this UE reports (n3: the test cell's band).
pub const BANDS: [u16; 1] = [3];

#[derive(Default)]
pub struct Conn {
    /// the c1 alternatives received, in order
    pub seen: Vec<String>,
    pub log: Vec<String>,
    pub unhandled: Vec<String>,
    pub as_secure: bool,
    pub released: bool,
    /// the last RRCReconfiguration's masterCellGroup (a CellGroupConfig)
    pub master_cell_group: Option<Vec<u8>>,
    pub reconfigurations: u32,
    /// the AS algorithms of the SecurityModeCommand: (NIA, NEA)
    pub as_alg: Option<(u8, u8)>,
    /// the DRBs in force
    drbs: Drbs,
    /// every DRB in force, when the last RRCReconfiguration changed any of
    /// them, for the caller to take
    pub new_drbs: Option<Vec<DrbSetup>>,
    /// SRB2 as the last RRCReconfiguration added it, with its PDCP entity,
    /// for the caller to take
    pub new_srb2: Option<(SrbSetup, Srb)>,
}

/// A PDCP PDU to send and the SRB (1 or 2) it goes on.
pub type SrbPdu = (u8, Vec<u8>);

fn alg(v: Option<&Val>, prefix: &str) -> Result<u8, String> {
    match v {
        Some(Val::Enum(n)) if n.starts_with(prefix) => n[prefix.len()..].parse().map_err(|_| format!("algorithm {n}")),
        other => Err(format!("{prefix} algorithm {other:?}")),
    }
}

impl Conn {
    /// A DL-DCCH SDU from SRB1's or SRB2's PDCP: the PDCP PDUs to send, in
    /// order. `pdcp` is SRB1's entity, `srb2` SRB2's once the caller has it.
    pub fn on_dcch(
        &mut self,
        sdu: &[u8],
        pdcp: &mut Srb,
        mut srb2: Option<&mut Srb>,
        mm: &mut Mm,
    ) -> Result<Vec<SrbPdu>, String> {
        let d = dcch::decode(sdu)?;
        let tid = d.tid.unwrap_or(0) as u8;
        self.seen.push(d.kind.clone());
        self.log.push(format!("rrc dl kind={} tid={} bytes={}", d.kind, tid, sdu.len()));
        let mut out = vec![];
        match d.kind.as_str() {
            "dlInformationTransfer" => {
                if let Some(nas) = &d.nas {
                    let ul = srb2.as_deref_mut().or(self.new_srb2.as_mut().map(|x| &mut x.1));
                    Self::nas(nas, pdcp, ul, mm, &mut out)?;
                }
            }
            "securityModeCommand" => out.push((1, self.security_mode(&d.msg, tid, pdcp, mm.kgnb())?)),
            "rrcReconfiguration" => {
                let ies = "message.c1.rrcReconfiguration.criticalExtensions.rrcReconfiguration";
                let v1530 = format!("{ies}.nonCriticalExtension");
                if let Some(Val::Octets(cg)) = d.msg.get(&format!("{v1530}.masterCellGroup")) {
                    self.log.push(format!("rrc master_cell_group bytes={}", cg.len()));
                    self.master_cell_group = Some(cg.clone());
                }
                let fresh = d.msg.get(&format!("{v1530}.masterCellGroup")).is_some();
                let rbc = d.msg.get(&format!("{ies}.radioBearerConfig"));
                let cg = match &self.master_cell_group {
                    Some(cg) if fresh || rbc.is_some() => {
                        Some(crate::asn1::per::decode(super::sib1::schema(), "CellGroupConfig", cg)?)
                    }
                    _ => None,
                };
                if let (Some(rbc), Some(cg)) = (rbc, &cg) {
                    if let Some(b) = srb2_setup(rbc, cg)? {
                        if srb2.is_some() || self.new_srb2.is_some() {
                            self.log.push("rrc srb2_again".into());
                        } else if self.as_alg.is_none() {
                            return Err("SRB2 before AS security".into());
                        } else {
                            self.log.push(format!(
                                "rrc srb2_add lcid={} rlc_sn={} t_poll_retransmit={} max_retx={} lcg={} priority={}",
                                b.lcid, b.rlc.sn_bits, b.rlc.t_poll_retransmit, b.rlc.max_retx, b.lcg, b.priority
                            ));
                            let mut p = Srb::new(2);
                            p.tx = pdcp.tx;
                            p.rx = pdcp.rx;
                            self.new_srb2 = Some((b, p));
                        }
                    }
                }
                self.set_drbs(drbs_after(&self.drbs, rbc, cg.as_ref(), fresh)?);
                for k in ["radioBearerConfig", "measConfig"] {
                    if d.msg.get(&format!("{ies}.{k}")).is_some() {
                        self.log.push(format!("rrc reconfiguration has {k}"));
                    }
                }
                self.reconfigurations += 1;
                out.push((1, pdcp.tx(&ul::reconfiguration_complete(tid))));
                if let Some(Val::List(l)) = d.msg.get(&format!("{v1530}.dedicatedNAS-MessageList")) {
                    for m in l {
                        if let Val::Octets(nas) = m {
                            let ul = srb2.as_deref_mut().or(self.new_srb2.as_mut().map(|x| &mut x.1));
                            Self::nas(nas, pdcp, ul, mm, &mut out)?;
                        }
                    }
                }
            }
            "ueCapabilityEnquiry" => {
                let l = "message.c1.ueCapabilityEnquiry.criticalExtensions.ueCapabilityEnquiry.ue-CapabilityRAT-RequestList";
                let rats: Vec<String> = match d.msg.get(l) {
                    Some(Val::List(r)) => r
                        .iter()
                        .filter_map(|x| match x.get("rat-Type") {
                            Some(Val::Enum(n)) => Some(n.clone()),
                            _ => None,
                        })
                        .collect(),
                    _ => vec![],
                };
                self.log.push(format!("rrc capability_enquiry rats={}", rats.join(",")));
                if rats.iter().any(|r| r == "nr") {
                    out.push((1, pdcp.tx(&ul::ue_capability_information(tid, &BANDS)?)));
                } else {
                    self.unhandled.push(format!("ueCapabilityEnquiry rats={}", rats.join(",")));
                }
            }
            "rrcRelease" => self.released = true,
            other => self.unhandled.push(other.to_string()),
        }
        Ok(out)
    }

    /// Take the DRBs in force after a message, and log what changed.
    fn set_drbs(&mut self, next: Drbs) {
        if next == self.drbs {
            return;
        }
        for id in self.drbs.keys().filter(|id| !next.contains_key(id)) {
            self.log.push(format!("rrc drb_release drb={id}"));
        }
        for b in next.values() {
            let old = self.drbs.get(&b.drb_id);
            if old == Some(b) {
                continue;
            }
            let pbr = b.pbr.map_or("inf".into(), |x| x.to_string());
            let qfis = b.qfis.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
            self.log.push(format!(
                "rrc drb_{} drb={} lcid={} pdu_session={} pdcp_sn={}/{} integrity={} t_reordering={:?} rlc_sn={} lcg={} priority={} pbr={pbr} bsd={} qfis={qfis} default={}",
                if old.is_some() { "mod" } else { "add" },
                b.drb_id, b.lcid, b.pdu_session, b.pdcp_ul_bits, b.pdcp_dl_bits, b.integrity,
                b.t_reordering, b.rlc.sn_bits, b.lcg, b.priority, b.bsd, u8::from(b.default_drb)
            ));
        }
        self.new_drbs = Some(next.values().cloned().collect());
        self.drbs = next;
    }

    /// The DRB's keys from KgNB: KUPenc for the AS NEA (none for NEA0),
    /// KUPint for the AS NIA when the DRB has integrity protection.
    pub fn up_keys(&self, kgnb: Option<[u8; 32]>, integrity: bool) -> Result<Keys, String> {
        let (int, enc) = self.as_alg.ok_or("DRB before AS security")?;
        let kgnb = kgnb.ok_or("DRB without KgNB")?;
        Ok(Keys {
            int: integrity.then(|| alg_key(&kgnb, UP_INT, int)),
            enc: (enc != 0).then(|| alg_key(&kgnb, UP_ENC, enc)),
        })
    }

    /// The NAS PDU to 5GMM; its replies in ULInformationTransfer on SRB2
    /// when `srb2` is given, else on SRB1 (`srb1`).
    fn nas(
        nas: &[u8],
        srb1: &mut Srb,
        srb2: Option<&mut Srb>,
        mm: &mut Mm,
        out: &mut Vec<SrbPdu>,
    ) -> Result<(), String> {
        let replies = mm.on_dl(nas).map_err(|e| format!("nas {e}"))?;
        let (id, p) = match srb2 {
            Some(p) => (2, p),
            None => (1, srb1),
        };
        for r in replies {
            out.push((id, p.tx(&ul::ul_information_transfer(&r)?)));
        }
        Ok(())
    }

    /// §5.3.4.3 for the SecurityModeCommand `msg` that `pdcp` just
    /// delivered: the SecurityModeComplete PDU.
    pub fn security_mode(
        &mut self,
        msg: &Val,
        tid: u8,
        pdcp: &mut Srb,
        kgnb: Option<[u8; 32]>,
    ) -> Result<Vec<u8>, String> {
        let a = "message.c1.securityModeCommand.criticalExtensions.securityModeCommand.securityConfigSMC.securityAlgorithmConfig";
        let enc = alg(msg.get(&format!("{a}.cipheringAlgorithm")), "nea")?;
        let int = alg(msg.get(&format!("{a}.integrityProtAlgorithm")), "nia")?;
        if int != ALG_2 || !(enc == 0 || enc == ALG_2) {
            return Err(format!("AS security nia{int} nea{enc}: only NIA2 with NEA0 or NEA2 implemented"));
        }
        let kgnb = kgnb.ok_or("AS SecurityModeCommand before NAS security (no KgNB)")?;
        let kint = alg_key(&kgnb, RRC_INT, int);
        if !pdcp.verify_last(&kint) {
            return Err("AS SecurityModeCommand MAC-I failure under KRRCint".into());
        }
        let kenc = (enc == ALG_2).then(|| alg_key(&kgnb, RRC_ENC, enc));
        self.as_alg = Some((int, enc));
        pdcp.rx = Keys { int: Some(kint), enc: kenc };
        pdcp.tx = Keys { int: Some(kint), enc: None };
        let pdu = pdcp.tx(&ul::security_mode_complete(tid));
        pdcp.tx.enc = kenc;
        self.as_secure = true;
        self.log.push(format!("rrc as_security int=nia{int} enc=nea{enc} complete_count={}", pdcp.tx_next() - 1));
        Ok(pdu)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::per;
    use crate::rrc::sib1::schema;
    use crate::sec::nxa2::{nea2, nia2, DOWNLINK, UPLINK};

    /// DL-DCCH SecurityModeCommand, PER by hand: c1 (0), index 4 (0100),
    /// tid (2), IEs (0), two optionals absent (00), SecurityConfigSMC ext
    /// (0), SecurityAlgorithmConfig ext (0) with integrity present (1),
    /// ciphering ext (0) + 3 bits, integrity ext (0) + 3 bits.
    fn smc(tid: u8, nea: u8, nia: u8) -> Vec<u8> {
        let bits = format!("0{:04b}{:02b}0000010{nea:03b}0{nia:03b}", 4, tid);
        let mut o = vec![0u8; bits.len().div_ceil(8)];
        bits.bytes().enumerate().for_each(|(i, c)| o[i / 8] |= (c - b'0') << (7 - i % 8));
        o
    }

    /// The gNB's PDCP PDU for `sdu` at COUNT `count` on SRB1.
    fn down(kint: &[u8; 16], count: u32, sdu: &[u8]) -> Vec<u8> {
        let mut p = vec![(count >> 8) as u8 & 0xf, count as u8];
        p.extend_from_slice(sdu);
        let mac = nia2(kint, count, 0, DOWNLINK, &p);
        p.extend_from_slice(&mac);
        p
    }

    #[test]
    fn smc_decodes() {
        let v = per::decode(schema(), "DL-DCCH-Message", &smc(2, 2, 2)).unwrap();
        let a = "message.c1.securityModeCommand.criticalExtensions.securityModeCommand.securityConfigSMC.securityAlgorithmConfig";
        assert_eq!(v.get(&format!("{a}.cipheringAlgorithm")), Some(&Val::Enum("nea2".into())));
        assert_eq!(v.get(&format!("{a}.integrityProtAlgorithm")), Some(&Val::Enum("nia2".into())));
    }

    #[test]
    fn security_mode_complete_integrity_only_then_ciphered() {
        let kgnb = [0x5a; 32];
        let kint = alg_key(&kgnb, RRC_INT, 2);
        let kenc = alg_key(&kgnb, RRC_ENC, 2);
        let mut pdcp = Srb::new(1);
        let mut c = Conn::default();
        let cmd = smc(1, 2, 2);
        pdcp.rx(&down(&kint, 3, &cmd)).unwrap();
        let msg = per::decode(schema(), "DL-DCCH-Message", &cmd).unwrap();
        // the first two UL PDUs went before security
        pdcp.tx(&[1]);
        pdcp.tx(&[2]);
        let p = c.security_mode(&msg, 1, &mut pdcp, Some(kgnb)).unwrap();
        let plain = ul::security_mode_complete(1);
        assert_eq!(&p[2..2 + plain.len()], &plain[..], "unciphered");
        assert_eq!(p[2 + plain.len()..], nia2(&kint, 2, 0, UPLINK, &p[..2 + plain.len()]));
        assert!(c.as_secure);
        // the next UL PDU is ciphered and integrity protected
        let q = pdcp.tx(&[0xaa]);
        let mut d = q[2..].to_vec();
        nea2(&kenc, 3, 0, UPLINK, &mut d);
        assert_eq!(d[0], 0xaa);
        assert_eq!(d[1..], nia2(&kint, 3, 0, UPLINK, &[0, 3, 0xaa]));
        // a wrong key fails the command's MAC-I
        let mut pdcp = Srb::new(1);
        pdcp.rx(&down(&[0; 16], 0, &cmd)).unwrap();
        assert!(c.security_mode(&msg, 1, &mut pdcp, Some(kgnb)).unwrap_err().contains("MAC-I"));
        let msg = per::decode(schema(), "DL-DCCH-Message", &smc(1, 1, 2)).unwrap();
        assert!(c.security_mode(&msg, 1, &mut pdcp, Some(kgnb)).is_err(), "NEA1 is not implemented");
    }

    /// The lab gNB's RRCReconfiguration at a rejoin adds SRB2: before AS
    /// security that is an error; after it, SRB2's PDCP entity has SRB1's
    /// keys, BEARER 1 and COUNT 0. (The NAS in the message needs a NAS
    /// security context this test has not, so 5GMM rejects it.)
    #[test]
    fn reconfiguration_adds_srb2() {
        let sdu = crate::sec::aes::hex(include_str!("../testdata/lab_srb2_reconf.hex").trim());
        let id = crate::nas::Identity {
            mcc: "001".into(),
            mnc: "01".into(),
            msin: "0000000042".into(),
            k: [1; 16],
            opc: [2; 16],
        };
        let mut mm = Mm::new(id).unwrap();
        let mut srb1 = Srb::new(1);
        let mut c = Conn::default();
        assert!(c.on_dcch(&sdu, &mut srb1, None, &mut mm).unwrap_err().contains("SRB2 before AS security"));
        let (kint, kenc) = ([7; 16], [9; 16]);
        srb1.tx = Keys { int: Some(kint), enc: Some(kenc) };
        srb1.rx = srb1.tx;
        let mut c = Conn { as_alg: Some((2, 2)), ..Default::default() };
        let _ = c.on_dcch(&sdu, &mut srb1, None, &mut mm);
        let (s, p) = c.new_srb2.take().expect("SRB2 added");
        assert_eq!((s.srb_id, s.lcid), (2, 2));
        assert!(c.log.iter().any(|l| l.starts_with("rrc srb2_add lcid=2")));
        let drbs = c.new_drbs.take().expect("the DRB added");
        assert_eq!(drbs.iter().map(|b| (b.drb_id, b.lcid)).collect::<Vec<_>>(), [(1, 4)]);
        // the same configuration again: nothing to hand over
        let mut srb2 = p;
        let _ = c.on_dcch(&sdu, &mut srb1, Some(&mut srb2), &mut mm);
        assert!(c.new_drbs.is_none());
        let mut p = srb2;
        // a DL PDU under KRRCint / KRRCenc, BEARER 1 (rb 2 − 1), COUNT 0
        let mut pdu = vec![0, 0, 0x5a, 0xa5];
        let mac = nia2(&kint, 0, 1, DOWNLINK, &pdu);
        pdu.extend_from_slice(&mac);
        nea2(&kenc, 0, 1, DOWNLINK, &mut pdu[2..]);
        assert_eq!(p.rx(&pdu).unwrap(), vec![0x5a, 0xa5]);
        assert_eq!(p.tx_next(), 0);
    }
}
