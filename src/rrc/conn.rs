// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! RRC in RRC_CONNECTED for SRB1 (TS 38.331 V15.8.0): what each
//! DL-DCCH message asks of the UE, and the PDCP PDUs it answers with.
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
//!   apply its PHY parts. A DRB the radioBearerConfig adds, with its RLC
//!   bearer from the masterCellGroup (`bearer::drb_setup`), is handed to
//!   the caller in `new_drb` with its user plane keys ([`Conn::up_keys`]:
//!   KUPenc / KUPint of TS 33.501 Annex A.8 for the algorithms of the AS
//!   SecurityModeCommand, §5.3.4.3). SRB2, when added, is not set up here:
//!   the UE sends nothing on it.
//! - UECapabilityEnquiry (§5.6.1.3): for a request of rat-Type nr, a
//!   UECapabilityInformation with the bands this UE supports
//!   ([`BANDS`]); other RATs are left out of the reply.
//! - RRCRelease (§5.3.8): noted; the caller leaves RRC_CONNECTED.
//! - Anything else is listed in `unhandled`.

use super::bearer::{drb_setup, DrbSetup};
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
    /// a DRB the last RRCReconfiguration added, for the caller to take
    pub new_drb: Option<DrbSetup>,
}

fn alg(v: Option<&Val>, prefix: &str) -> Result<u8, String> {
    match v {
        Some(Val::Enum(n)) if n.starts_with(prefix) => n[prefix.len()..].parse().map_err(|_| format!("algorithm {n}")),
        other => Err(format!("{prefix} algorithm {other:?}")),
    }
}

impl Conn {
    /// A DL-DCCH SDU from SRB1's PDCP: the PDCP PDUs to send, in order.
    pub fn on_dcch(&mut self, sdu: &[u8], pdcp: &mut Srb, mm: &mut Mm) -> Result<Vec<Vec<u8>>, String> {
        let d = dcch::decode(sdu)?;
        let tid = d.tid.unwrap_or(0) as u8;
        self.seen.push(d.kind.clone());
        self.log.push(format!("rrc dl kind={} tid={} bytes={}", d.kind, tid, sdu.len()));
        let mut out = vec![];
        match d.kind.as_str() {
            "dlInformationTransfer" => {
                if let Some(nas) = &d.nas {
                    self.nas(nas, pdcp, mm, &mut out)?;
                }
            }
            "securityModeCommand" => out.push(self.security_mode(&d.msg, tid, pdcp, mm.kgnb())?),
            "rrcReconfiguration" => {
                let ies = "message.c1.rrcReconfiguration.criticalExtensions.rrcReconfiguration";
                let v1530 = format!("{ies}.nonCriticalExtension");
                if let Some(Val::Octets(cg)) = d.msg.get(&format!("{v1530}.masterCellGroup")) {
                    self.log.push(format!("rrc master_cell_group bytes={}", cg.len()));
                    self.master_cell_group = Some(cg.clone());
                }
                if let (Some(rbc), Some(cg)) = (d.msg.get(&format!("{ies}.radioBearerConfig")), &self.master_cell_group)
                {
                    let cg = crate::asn1::per::decode(super::sib1::schema(), "CellGroupConfig", cg)?;
                    if let Some(b) = drb_setup(rbc, &cg)? {
                        self.log.push(format!(
                            "rrc drb_add drb={} lcid={} pdu_session={} pdcp_sn={}/{} integrity={} t_reordering={:?} rlc_sn={} lcg={} priority={}",
                            b.drb_id, b.lcid, b.pdu_session, b.pdcp_ul_bits, b.pdcp_dl_bits, b.integrity,
                            b.t_reordering, b.rlc.sn_bits, b.lcg, b.priority
                        ));
                        self.new_drb = Some(b);
                    }
                }
                for k in ["radioBearerConfig", "measConfig"] {
                    if d.msg.get(&format!("{ies}.{k}")).is_some() {
                        self.log.push(format!("rrc reconfiguration has {k}"));
                    }
                }
                self.reconfigurations += 1;
                out.push(pdcp.tx(&ul::reconfiguration_complete(tid)));
                if let Some(Val::List(l)) = d.msg.get(&format!("{v1530}.dedicatedNAS-MessageList")) {
                    for m in l {
                        if let Val::Octets(nas) = m {
                            self.nas(nas, pdcp, mm, &mut out)?;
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
                    out.push(pdcp.tx(&ul::ue_capability_information(tid, &BANDS)?));
                } else {
                    self.unhandled.push(format!("ueCapabilityEnquiry rats={}", rats.join(",")));
                }
            }
            "rrcRelease" => self.released = true,
            other => self.unhandled.push(other.to_string()),
        }
        Ok(out)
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

    fn nas(&mut self, nas: &[u8], pdcp: &mut Srb, mm: &mut Mm, out: &mut Vec<Vec<u8>>) -> Result<(), String> {
        for r in mm.on_dl(nas).map_err(|e| format!("nas {e}"))? {
            out.push(pdcp.tx(&ul::ul_information_transfer(&r)?));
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
}
