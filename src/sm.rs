// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! 5GSM in the UE, TS 24.501 V15.7.0, for one IPv4 PDU session:
//! - PDU SESSION ESTABLISHMENT REQUEST (§8.3.1, Table 8.3.1.1.1): EPD 0x2e
//!   (§9.2), PDU session ID (§9.4), PTI (§9.6), message type 0xc1 (Table
//!   9.7.2), Integrity protection maximum data rate (§9.11.4.7: 0xff 0xff,
//!   full data rate both ways), PDU session type (TV 0x9-, §9.11.4.11:
//!   1 = IPv4), SSC mode (TV 0xA-, §9.11.4.16: 1).
//! - It travels in an UL NAS TRANSPORT (§8.2.10, Table 8.2.10.1.1): payload
//!   container type 1 "N1 SM information" (§9.11.3.40), the payload
//!   container (LV-E, §9.11.3.39), PDU session ID (TV 0x12, §9.11.3.41),
//!   request type (TV 0x8-, §9.11.3.47: 1 = initial request), S-NSSAI
//!   (TLV 0x22, §9.11.2.8: SST only), DNN (TLV 0x25, §9.11.2.1A: the APN
//!   label encoding of 23.003 §9.1, a length octet before each label).
//! - PDU SESSION ESTABLISHMENT ACCEPT (§8.3.2, Table 8.3.2.1.1): selected
//!   PDU session type and SSC mode (half octets, the first IE in bits 4-1),
//!   authorized QoS rules (LV-E, §9.11.4.13), session-AMBR (LV), then the
//!   optional IEs; the PDU address (TLV 0x29, §9.11.4.10: type 1 + IPv4)
//!   gives the UE's address. The QFI is the one of the first QoS rule
//!   (Figure 9.11.4.13.2: rule id, length (2), op code / DQR / number of
//!   packet filters, the filters, precedence, segregation + QFI).
//!   The rules and the QoS flow descriptions (TLV-E 0x79) are kept as they
//!   came in, for `qos::Rules`.
//! - PDU SESSION ESTABLISHMENT REJECT (§8.3.3): the 5GSM cause (§9.11.4.2).
//! - PDU SESSION MODIFICATION COMMAND (§8.3.9, Table 8.3.9.1.1): all IEs
//!   are optional; the QoS rules (TLV-E 0x7A) and the QoS flow descriptions
//!   (TLV-E 0x79) are used. Its answer, with the command's PTI, is a
//!   MODIFICATION COMPLETE (§8.3.10), a MODIFICATION COMMAND REJECT with a
//!   cause (§8.3.11), or for a session that is not there a 5GSM STATUS
//!   (§8.3.16) with cause 43 (§6.3.2.6), in an UL NAS TRANSPORT with the
//!   PDU session ID.
//! - The answer comes in a DL NAS TRANSPORT (§8.2.11) whose payload
//!   container type is 1.

pub const EPD_5GSM: u8 = 0x2e;
pub const UL_NAS_TRANSPORT: u8 = 0x67;
pub const PDU_SESSION_ESTABLISHMENT_REQUEST: u8 = 0xc1;
pub const PDU_SESSION_ESTABLISHMENT_ACCEPT: u8 = 0xc2;
pub const PDU_SESSION_ESTABLISHMENT_REJECT: u8 = 0xc3;
pub const PDU_SESSION_MODIFICATION_COMMAND: u8 = 0xcb;
pub const PDU_SESSION_MODIFICATION_COMPLETE: u8 = 0xcc;
pub const PDU_SESSION_MODIFICATION_COMMAND_REJECT: u8 = 0xcd;
pub const STATUS_5GSM: u8 = 0xd6;
/// 5GSM cause "invalid PDU session identity"
pub const INVALID_PSI: u8 = 43;
pub const N1_SM: u8 = 1;

/// The PDU session the UE asks for.
#[derive(Clone, Debug)]
pub struct Request {
    pub psi: u8,
    pub pti: u8,
    pub dnn: String,
    pub sst: u8,
}

/// What the network granted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Session {
    pub psi: u8,
    pub ipv4: Option<[u8; 4]>,
    pub qfi: Option<u8>,
    pub ssc: u8,
    /// its QoS rules in force
    pub rules: crate::qos::Rules,
}

/// The values of a QoS rules IE and a QoS flow descriptions IE, empty when
/// absent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct QosIes {
    pub rules: Vec<u8>,
    pub flows: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// the session, its rules still to be applied
    Accept(Session, QosIes),
    Modify {
        psi: u8,
        pti: u8,
        qos: QosIes,
    },
    Reject(u8),
    Other(u8),
}

/// §8.3.1: the 5GSM message.
pub fn establishment_request(r: &Request) -> Vec<u8> {
    vec![EPD_5GSM, r.psi, r.pti, PDU_SESSION_ESTABLISHMENT_REQUEST, 0xff, 0xff, 0x91, 0xa1]
}

/// 23.003 §9.1: each label with its length before it.
pub fn dnn_bytes(dnn: &str) -> Vec<u8> {
    dnn.split('.').flat_map(|l| std::iter::once(l.len() as u8).chain(l.bytes())).collect()
}

/// §8.2.10: the plain 5GMM UL NAS TRANSPORT around the request.
pub fn ul_nas_transport(r: &Request) -> Vec<u8> {
    let sm = establishment_request(r);
    let mut m = vec![0x7e, 0, UL_NAS_TRANSPORT, N1_SM];
    m.extend_from_slice(&(sm.len() as u16).to_be_bytes());
    m.extend_from_slice(&sm);
    m.extend_from_slice(&[0x12, r.psi, 0x81, 0x22, 1, r.sst]);
    let d = dnn_bytes(&r.dnn);
    m.extend_from_slice(&[0x25, d.len() as u8]);
    m.extend_from_slice(&d);
    m
}

/// §8.2.10: the plain 5GMM UL NAS TRANSPORT around a 5GSM message of an
/// existing session: type `t`, then its cause when it has one.
pub fn ul_answer(psi: u8, pti: u8, t: u8, cause: Option<u8>) -> Vec<u8> {
    let sm = [EPD_5GSM, psi, pti, t].into_iter().chain(cause).collect::<Vec<u8>>();
    let mut m = vec![0x7e, 0, UL_NAS_TRANSPORT, N1_SM, 0, sm.len() as u8];
    m.extend(sm);
    m.extend([0x12, psi]);
    m
}

/// The N1 SM payload of a plain DL NAS TRANSPORT (§8.2.11), if it has one.
pub fn dl_payload(m: &[u8]) -> Result<Option<&[u8]>, String> {
    let t = *m.get(3).ok_or("DL NAS TRANSPORT short")? & 0x0f;
    if t != N1_SM {
        return Ok(None);
    }
    let l = u16::from_be_bytes([*m.get(4).ok_or("no payload length")?, *m.get(5).ok_or("no payload length")?]) as usize;
    m.get(6..6 + l).map(Some).ok_or_else(|| "payload container truncated".into())
}

/// The QFI of the first QoS rule in `rules` (Figure 9.11.4.13.2).
fn first_qfi(rules: &[u8]) -> Option<u8> {
    let len = u16::from_be_bytes([*rules.get(1)?, *rules.get(2)?]) as usize;
    let rule = rules.get(3..3 + len)?;
    let nf = (rule.first()? & 0x0f) as usize;
    // each filter: direction + id (1), length (1), contents
    let mut i = 1;
    for _ in 0..nf {
        i += 2 + *rule.get(i + 1)? as usize;
    }
    // precedence, then segregation (bit 7) + QFI (bits 6-1)
    rule.get(i + 1).map(|q| q & 0x3f)
}

/// A 5GSM message from the network.
pub fn on_dl(sm: &[u8]) -> Result<Answer, String> {
    if sm.len() < 4 || sm[0] != EPD_5GSM {
        return Err(format!("not a 5GSM message: {:02x?}", &sm[..sm.len().min(6)]));
    }
    let (psi, t) = (sm[1], sm[3]);
    match t {
        PDU_SESSION_ESTABLISHMENT_ACCEPT => {
            let o = *sm.get(4).ok_or("ACCEPT short")?;
            let (kind, ssc) = (o & 0x07, (o >> 4) & 0x07);
            let lr =
                u16::from_be_bytes([*sm.get(5).ok_or("no QoS rules")?, *sm.get(6).ok_or("no QoS rules")?]) as usize;
            let rules = sm.get(7..7 + lr).ok_or("QoS rules truncated")?;
            let la = *sm.get(7 + lr).ok_or("no session-AMBR")? as usize;
            let rest = sm.get(8 + lr + la..).ok_or("session-AMBR truncated")?;
            let ies = super::nas::optional_ies(rest, &[(0x59, 2), (0x56, 2)], &[0x75, 0x78, 0x79, 0x7b])?;
            let ipv4 = ies
                .iter()
                .find(|(i, _)| *i == 0x29)
                .and_then(|(_, v)| (v.first() == Some(&1)).then(|| v.get(1..5)?.try_into().ok()).flatten());
            if kind != 1 {
                return Err(format!("selected PDU session type {kind}, only IPv4 (1) is handled"));
            }
            let flows = ies.into_iter().find(|(i, _)| *i == 0x79).map(|(_, v)| v).unwrap_or_default();
            let s = Session { psi, ipv4, qfi: first_qfi(rules), ssc, ..Default::default() };
            Ok(Answer::Accept(s, QosIes { rules: rules.to_vec(), flows }))
        }
        PDU_SESSION_MODIFICATION_COMMAND => {
            let mut qos = QosIes::default();
            let tlv_e = [0x7a, 0x75, 0x7f, 0x79, 0x7b];
            for (i, v) in super::nas::optional_ies(&sm[4..], &[(0x59, 2), (0x56, 2)], &tlv_e)? {
                match i {
                    0x7a => qos.rules = v,
                    0x79 => qos.flows = v,
                    _ => {}
                }
            }
            Ok(Answer::Modify { psi, pti: sm[2], qos })
        }
        PDU_SESSION_ESTABLISHMENT_REJECT => Ok(Answer::Reject(sm.get(4).copied().unwrap_or(0))),
        other => Ok(Answer::Other(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> Request {
        Request { psi: 1, pti: 1, dnn: "internet".into(), sst: 1 }
    }

    #[test]
    fn request_layout() {
        let m = ul_nas_transport(&req());
        assert_eq!(&m[..6], &[0x7e, 0, 0x67, 1, 0, 8]);
        assert_eq!(&m[6..14], &[0x2e, 1, 1, 0xc1, 0xff, 0xff, 0x91, 0xa1]);
        assert_eq!(&m[14..20], &[0x12, 1, 0x81, 0x22, 1, 1]);
        assert_eq!(&m[20..22], &[0x25, 9]);
        assert_eq!(&m[22..], b"\x08internet");
        assert_eq!(dnn_bytes("a.bc"), vec![1, b'a', 2, b'b', b'c']);
    }

    #[test]
    fn accept_reject_parse() {
        // an invented ACCEPT: IPv4, SSC 1; one rule (id 1, op 1 create, DQR,
        // one match-all filter), precedence 255, QFI 9; AMBR; PDU address
        // 10.45.1.7; a 5GSM cause; DNN
        let rule = [0x31, 0x01, 0x01, 0x01, 0xff, 0x09];
        let mut sm = vec![0x2e, 1, 1, 0xc2, 0x11, 0, 9, 1, 0, rule.len() as u8];
        sm.extend_from_slice(&rule);
        sm.extend_from_slice(&[6, 6, 0, 1, 6, 0, 1]);
        sm.extend_from_slice(&[0x59, 0x32, 0x29, 5, 1, 10, 45, 1, 7, 0x25, 2, 1, b'x']);
        let flow = [9, 0x20, 0x41, 1, 1, 9];
        sm.extend_from_slice(&[0x79, 0, 6]);
        sm.extend_from_slice(&flow);
        let want = Session { psi: 1, ipv4: Some([10, 45, 1, 7]), qfi: Some(9), ssc: 1, ..Default::default() };
        let qos = QosIes { rules: sm[7..16].to_vec(), flows: flow.to_vec() };
        assert_eq!(on_dl(&sm).unwrap(), Answer::Accept(want, qos));
        // around it, the DL NAS TRANSPORT
        let mut dl = vec![0x7e, 0, 0x68, 0x01, 0, sm.len() as u8];
        dl.extend_from_slice(&sm);
        dl.extend_from_slice(&[0x12, 1]);
        assert_eq!(dl_payload(&dl).unwrap(), Some(&sm[..]));
        assert_eq!(on_dl(&[0x2e, 1, 1, 0xc3, 0x1b]).unwrap(), Answer::Reject(27));
        assert!(on_dl(&[0x7e, 0, 0x68, 0]).is_err());
        // an IPv6 session is refused
        let mut v6 = sm.clone();
        v6[4] = 0x12;
        assert!(on_dl(&v6).is_err());
    }

    #[test]
    fn modification_command_and_its_answers() {
        // a 5GSM cause, an always-on indication, rules, descriptions
        let m = [0x2e, 1, 0, 0xcb, 0x59, 0x24, 0x81, 0x7a, 0, 2, 5, 6, 0x79, 0, 1, 7];
        let qos = QosIes { rules: vec![5, 6], flows: vec![7] };
        assert_eq!(on_dl(&m).unwrap(), Answer::Modify { psi: 1, pti: 0, qos });
        let none = Answer::Modify { psi: 2, pti: 3, qos: QosIes::default() };
        assert_eq!(on_dl(&[0x2e, 2, 3, 0xcb]).unwrap(), none);
        assert!(on_dl(&m[..13]).is_err());
        let a = ul_answer(1, 0, PDU_SESSION_MODIFICATION_COMPLETE, None);
        assert_eq!(a, [0x7e, 0, 0x67, 1, 0, 4, 0x2e, 1, 0, 0xcc, 0x12, 1]);
        let a = ul_answer(2, 3, PDU_SESSION_MODIFICATION_COMMAND_REJECT, Some(83));
        assert_eq!(a, [0x7e, 0, 0x67, 1, 0, 5, 0x2e, 2, 3, 0xcd, 83, 0x12, 2]);
    }
}
