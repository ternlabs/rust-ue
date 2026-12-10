// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! The two uplink RRC messages of connection setup, hand-encoded in
//! unaligned PER (ITU-T X.691, as TS 38.331 clause 8 requires) and
//! checked against the generic decoder in the tests:
//! - UL-CCCH-Message / RRCSetupRequest (38.331 clause 6.2.1, 6.2.2):
//!   48 bits, the size the MAC's 48-bit CCCH carries.
//! - UL-DCCH-Message / RRCSetupComplete with the dedicated NAS message,
//!   selectedPLMN-Identity and no optional fields.
//! - UL-DCCH-Message / ULInformationTransfer (clause 6.2.2), c1 index 7,
//!   with only dedicatedNAS-Message present.
//! - UL-DCCH-Message / SecurityModeComplete (clause 6.2.2), c1 index 5,
//!   and RRCReconfigurationComplete, c1 index 1: the transaction id and
//!   no optional fields.
//! - UL-DCCH-Message / UECapabilityInformation (clause 6.2.2), c1 index 9,
//!   built as a value tree and written by the generic encoder
//!   ([`crate::asn1::per::encode`]): one container of rat-Type nr holding a
//!   UE-NR-Capability (clause 6.3.3) with only the mandatory fields:
//!   accessStratumRelease rel15, no ROHC, empty phy-Parameters, and
//!   rf-Parameters listing the bands given.
//!
//! PER rules used: a CHOICE without extension marker is its index in
//! ceil(log2 n) bits (X.691 23.6); a constrained INTEGER is its offset
//! from the lower bound in the bits its range needs (13.2.2); ENUMERATED
//! without extension the same (14.2); a SEQUENCE without extension marker
//! starts with one presence bit per OPTIONAL field (19.2); a fixed-size
//! BIT STRING is its bits (16.9); an unconstrained OCTET STRING has a
//! general length determinant, 8 bits below 128 octets, else 10 + 14 bits
//! below 16384 (11.9.3.6, 11.9.3.7).

use crate::asn1::per::{encode, Val};
use crate::rrc::sib1::schema;

/// A big-endian bit writer.
#[derive(Default)]
struct Bits {
    out: Vec<u8>,
    n: usize,
}

impl Bits {
    fn put(&mut self, v: u64, width: usize) {
        for i in (0..width).rev() {
            if self.n.is_multiple_of(8) {
                self.out.push(0);
            }
            if (v >> i) & 1 == 1 {
                *self.out.last_mut().expect("pushed") |= 0x80 >> (self.n % 8);
            }
            self.n += 1;
        }
    }
    fn octets(&mut self, d: &[u8]) -> Result<(), String> {
        match d.len() {
            0..=127 => self.put(d.len() as u64, 8),
            128..=16383 => self.put(0x8000 | d.len() as u64, 16),
            _ => return Err("OCTET STRING of 16384 octets or more (fragmented length) unsupported".into()),
        }
        d.iter().for_each(|&b| self.put(b as u64, 8));
        Ok(())
    }
}

/// EstablishmentCause values (index in the ENUMERATED).
pub const CAUSE_MO_SIGNALLING: u8 = 3;

/// RRCSetupRequest with a 39-bit random UE identity (the UE has no
/// 5G-S-TMSI) and `cause`; 6 octets.
pub fn setup_request(random39: u64, cause: u8) -> [u8; 6] {
    request(1, random39, cause)
}

/// RRCSetupRequest from a UE whose upper layers gave it a 5G-S-TMSI
/// (48 bits): §5.3.3.3, ue-Identity ng-5G-S-TMSI-Part1, its rightmost 39
/// bits. The RRCSetupComplete then carries Part2 (`s_tmsi_part2`).
pub fn setup_request_s_tmsi(s_tmsi: u64, cause: u8) -> [u8; 6] {
    request(0, s_tmsi, cause)
}

/// The leftmost 9 bits of a 48-bit 5G-S-TMSI, ng-5G-S-TMSI-Part2.
pub fn s_tmsi_part2(s_tmsi: u64) -> u16 {
    ((s_tmsi >> 39) & 0x1ff) as u16
}

fn request(choice: u64, id39: u64, cause: u8) -> [u8; 6] {
    let mut b = Bits::default();
    b.put(0, 1); // UL-CCCH-MessageType: c1
    b.put(0, 2); // c1: rrcSetupRequest (of 4)
    b.put(choice, 1); // InitialUE-Identity: ng-5G-S-TMSI-Part1 (0), randomValue (1)
    b.put(id39 & ((1 << 39) - 1), 39);
    b.put(cause as u64 & 0xf, 4); // EstablishmentCause, 16 values
    b.put(0, 1); // spare
    let mut o = [0; 6];
    o.copy_from_slice(&b.out);
    o
}

/// RRCSetupComplete for transaction `tid` (0..3) carrying `nas`, with
/// selectedPLMN-Identity `plmn` (1..12, the index into SIB1's list), and
/// ng-5G-S-TMSI-Value as ng-5G-S-TMSI-Part2 when the request went with
/// Part1 (§5.3.3.4).
pub fn setup_complete(tid: u8, plmn: u8, nas: &[u8], part2: Option<u16>) -> Result<Vec<u8>, String> {
    if tid > 3 || !(1..=12).contains(&plmn) {
        return Err("transaction id 0..3, selectedPLMN-Identity 1..12".into());
    }
    let mut b = Bits::default();
    b.put(0, 1); // UL-DCCH-MessageType: c1
    b.put(2, 4); // c1: rrcSetupComplete, index 2 of 16
    b.put(tid as u64, 2); // RRC-TransactionIdentifier 0..3
    b.put(0, 1); // criticalExtensions: rrcSetupComplete
    b.put(0, 3); // registeredAMF, guami-Type, s-NSSAI-List absent
    b.put(part2.is_some() as u64, 1); // ng-5G-S-TMSI-Value
    b.put(0, 2); // lateNonCriticalExtension, nonCriticalExtension absent
    b.put(plmn as u64 - 1, 4); // INTEGER (1..maxPLMN = 12)
    b.octets(nas)?;
    if let Some(p) = part2 {
        b.put(1, 1); // CHOICE: ng-5G-S-TMSI-Part2
        b.put(p as u64 & 0x1ff, 9);
    }
    Ok(b.out)
}

/// ULInformationTransfer carrying `nas`.
pub fn ul_information_transfer(nas: &[u8]) -> Result<Vec<u8>, String> {
    let mut b = Bits::default();
    b.put(0, 1); // UL-DCCH-MessageType: c1
    b.put(7, 4); // c1: ulInformationTransfer, index 7 of 16
    b.put(0, 1); // criticalExtensions: ulInformationTransfer
    b.put(0b100, 3); // dedicatedNAS-Message present, the other two absent
    b.octets(nas)?;
    Ok(b.out)
}

/// A c1 message whose IEs are the transaction id, criticalExtensions'
/// first alternative and `optionals` absent OPTIONAL fields.
fn bare(index: u64, tid: u8, optionals: usize) -> Vec<u8> {
    let mut b = Bits::default();
    b.put(0, 1); // UL-DCCH-MessageType: c1
    b.put(index, 4);
    b.put(tid as u64 & 3, 2);
    b.put(0, 1); // criticalExtensions: the IEs
    b.put(0, optionals);
    b.out
}

/// SecurityModeComplete for transaction `tid`.
pub fn security_mode_complete(tid: u8) -> Vec<u8> {
    bare(5, tid, 2) // lateNonCriticalExtension, nonCriticalExtension
}

/// RRCReconfigurationComplete for transaction `tid`.
pub fn reconfiguration_complete(tid: u8) -> Vec<u8> {
    bare(1, tid, 2) // lateNonCriticalExtension, nonCriticalExtension
}

fn seq(f: Vec<(&str, Val)>) -> Val {
    Val::Seq(f.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn choice(n: &str, v: Val) -> Val {
    Val::Choice(n.into(), Box::new(v))
}

/// The UE-NR-Capability value: release 15, the mandatory fields only,
/// `bands` as supportedBandListNR.
pub fn ue_nr_capability(bands: &[u16]) -> Val {
    let rohc = [
        "profile0x0000",
        "profile0x0001",
        "profile0x0002",
        "profile0x0003",
        "profile0x0004",
        "profile0x0006",
        "profile0x0101",
        "profile0x0102",
        "profile0x0103",
        "profile0x0104",
    ];
    seq(vec![
        ("accessStratumRelease", Val::Enum("rel15".into())),
        (
            "pdcp-Parameters",
            seq(vec![
                ("supportedROHC-Profiles", seq(rohc.iter().map(|p| (*p, Val::Bool(false))).collect())),
                ("maxNumberROHC-ContextSessions", Val::Enum("cs2".into())),
            ]),
        ),
        ("phy-Parameters", seq(vec![])),
        (
            "rf-Parameters",
            seq(vec![(
                "supportedBandListNR",
                Val::List(bands.iter().map(|&b| seq(vec![("bandNR", Val::Int(b as i64))])).collect()),
            )]),
        ),
    ])
}

/// UECapabilityInformation for transaction `tid` with one NR container.
pub fn ue_capability_information(tid: u8, bands: &[u16]) -> Result<Vec<u8>, String> {
    let s = schema();
    let cap = encode(s, "UE-NR-Capability", &ue_nr_capability(bands))?;
    let container = seq(vec![("rat-Type", Val::Enum("nr".into())), ("ue-CapabilityRAT-Container", Val::Octets(cap))]);
    let ies = seq(vec![("ue-CapabilityRAT-ContainerList", Val::List(vec![container]))]);
    let msg = seq(vec![
        ("rrc-TransactionIdentifier", Val::Int(tid as i64 & 3)),
        ("criticalExtensions", choice("ueCapabilityInformation", ies)),
    ]);
    encode(s, "UL-DCCH-Message", &seq(vec![("message", choice("c1", choice("ueCapabilityInformation", msg)))]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asn1::per::{self, Val};
    use crate::rrc::sib1::schema;

    #[test]
    fn setup_request_decodes() {
        let r = 0x12_3456_789a & ((1 << 39) - 1);
        let o = setup_request(r, CAUSE_MO_SIGNALLING);
        let v = per::decode(schema(), "UL-CCCH-Message", &o).unwrap();
        let ies = "message.c1.rrcSetupRequest.rrcSetupRequest";
        assert_eq!(v.get(&format!("{ies}.ue-Identity.randomValue")).and_then(Val::int), Some(r as i64));
        assert_eq!(v.get(&format!("{ies}.establishmentCause")), Some(&Val::Enum("mo-Signalling".into())));
        // an invented 5G-S-TMSI: Part1 its rightmost 39 bits, Part2 the leftmost 9
        let t = 0xa5c3_1234_5678u64;
        let o = setup_request_s_tmsi(t, CAUSE_MO_SIGNALLING);
        let v = per::decode(schema(), "UL-CCCH-Message", &o).unwrap();
        let p1 = v.get(&format!("{ies}.ue-Identity.ng-5G-S-TMSI-Part1"));
        assert!(matches!(p1, Some(Val::Bits(_, 39))), "{p1:?}");
        assert_eq!(p1.and_then(Val::int), Some((t & ((1 << 39) - 1)) as i64));
        assert_eq!(s_tmsi_part2(t), (t >> 39) as u16);
        assert_eq!((s_tmsi_part2(t) as u64) << 39 | (t & ((1 << 39) - 1)), t);
    }

    #[test]
    fn setup_complete_decodes() {
        for n in [5usize, 130] {
            let nas: Vec<u8> = (0..n).map(|i| i as u8 ^ 0x7e).collect();
            for part2 in [None, Some(0x1a5u16)] {
                let o = setup_complete(1, 1, &nas, part2).unwrap();
                let v = per::decode(schema(), "UL-DCCH-Message", &o).unwrap();
                let c = "message.c1.rrcSetupComplete";
                assert_eq!(v.get(&format!("{c}.rrc-TransactionIdentifier")).and_then(Val::int), Some(1));
                let ies = format!("{c}.criticalExtensions.rrcSetupComplete");
                assert_eq!(v.get(&format!("{ies}.selectedPLMN-Identity")).and_then(Val::int), Some(1));
                assert_eq!(v.get(&format!("{ies}.dedicatedNAS-Message")), Some(&Val::Octets(nas.clone())));
                let p2 = v.get(&format!("{ies}.ng-5G-S-TMSI-Value.ng-5G-S-TMSI-Part2"));
                assert_eq!(p2.and_then(Val::int), part2.map(i64::from));
            }
        }
        assert!(setup_complete(4, 1, &[], None).is_err());
    }

    #[test]
    fn ul_information_transfer_decodes() {
        let nas = vec![0x7e, 0x00, 0x57, 0x2d, 0x10, 1, 2];
        let v = per::decode(schema(), "UL-DCCH-Message", &ul_information_transfer(&nas).unwrap()).unwrap();
        let p = "message.c1.ulInformationTransfer.criticalExtensions.ulInformationTransfer.dedicatedNAS-Message";
        assert_eq!(v.get(p), Some(&Val::Octets(nas)));
    }

    #[test]
    fn completes_decode() {
        let v = per::decode(schema(), "UL-DCCH-Message", &security_mode_complete(3)).unwrap();
        assert_eq!(v.get("message.c1.securityModeComplete.rrc-TransactionIdentifier").and_then(Val::int), Some(3));
        assert!(v.get("message.c1.securityModeComplete.criticalExtensions.securityModeComplete").is_some());
        let v = per::decode(schema(), "UL-DCCH-Message", &reconfiguration_complete(1)).unwrap();
        let c = "message.c1.rrcReconfigurationComplete";
        assert_eq!(v.get(&format!("{c}.rrc-TransactionIdentifier")).and_then(Val::int), Some(1));
        assert!(v.get(&format!("{c}.criticalExtensions.rrcReconfigurationComplete")).is_some());
    }

    #[test]
    fn encoder_matches_the_hand_encodings() {
        let nas: Vec<u8> = (0..130).map(|i| i as u8).collect();
        let dcch = [
            setup_complete(2, 1, &nas, None).unwrap(),
            ul_information_transfer(&nas[..9]).unwrap(),
            security_mode_complete(1),
            reconfiguration_complete(2),
        ];
        for o in dcch {
            let v = per::decode(schema(), "UL-DCCH-Message", &o).unwrap();
            assert_eq!(encode(schema(), "UL-DCCH-Message", &v).unwrap(), o);
        }
        let o = setup_request(0x55_5555_5555, CAUSE_MO_SIGNALLING);
        let v = per::decode(schema(), "UL-CCCH-Message", &o).unwrap();
        assert_eq!(encode(schema(), "UL-CCCH-Message", &v).unwrap(), o);
    }

    #[test]
    fn ue_capability_information_decodes() {
        let o = ue_capability_information(2, &[3, 78]).unwrap();
        let v = per::decode(schema(), "UL-DCCH-Message", &o).unwrap();
        let c = "message.c1.ueCapabilityInformation";
        assert_eq!(v.get(&format!("{c}.rrc-TransactionIdentifier")).and_then(Val::int), Some(2));
        let l = format!("{c}.criticalExtensions.ueCapabilityInformation.ue-CapabilityRAT-ContainerList.0");
        assert_eq!(v.get(&format!("{l}.rat-Type")), Some(&Val::Enum("nr".into())));
        let Some(Val::Octets(cap)) = v.get(&format!("{l}.ue-CapabilityRAT-Container")) else { panic!("container") };
        let cap = per::decode(schema(), "UE-NR-Capability", cap).unwrap();
        assert_eq!(cap, ue_nr_capability(&[3, 78]));
        assert_eq!(cap.get("rf-Parameters.supportedBandListNR.1.bandNR").and_then(Val::int), Some(78));
    }
}
