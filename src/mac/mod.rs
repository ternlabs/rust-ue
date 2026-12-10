// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! MAC PDU parsing, TS 38.321 V15.14.0:
//! - Random Access Response: §6.1.5 (subPDUs), §6.2.2 (E/T/RAPID and
//!   E/T/R/R/BI subheaders), §6.2.3 (the 7-octet MAC RAR: R, TA 12 bits,
//!   UL grant 27 bits, Temporary C-RNTI 16 bits).
//! - DL-SCH: §6.1.2 (subPDUs), §6.2.1 (R/F/LCID/L and R/LCID subheaders,
//!   Table 6.2.1-1 DL LCIDs), §6.1.3.3 (UE Contention Resolution Identity,
//!   48 bits), §6.1.3.4 (Timing Advance Command: TAG ID 2 bits, TA 6 bits).
//! - The RAR UL grant fields: TS 38.213 V15.15.0 §8.2, Table 8.2-1, and
//!   the TPC values of Table 8.2-2.

pub mod harq;
pub mod ul;

/// Bits `[at, at + n)` of `b`, MSB first.
fn bits(b: &[u8], at: usize, n: usize) -> u64 {
    (at..at + n).fold(0u64, |v, i| (v << 1) | ((b[i / 8] >> (7 - i % 8)) & 1) as u64)
}

/// The RAR UL grant of Table 8.2-1, MSB first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RarGrant {
    pub hopping: u8,
    /// PUSCH frequency resource allocation, 14 bits (38.213 §8.3 truncates or extends it)
    pub fdra: u16,
    pub tdra: u8,
    pub mcs: u8,
    pub tpc: u8,
    pub csi: u8,
}

impl RarGrant {
    pub fn from_bits(g: u32) -> Self {
        RarGrant {
            hopping: (g >> 26) as u8 & 1,
            fdra: (g >> 12) as u16 & 0x3fff,
            tdra: (g >> 8) as u8 & 0xf,
            mcs: (g >> 4) as u8 & 0xf,
            tpc: (g >> 1) as u8 & 0x7,
            csi: g as u8 & 1,
        }
    }
    /// Table 8.2-2: TPC command to dB.
    pub fn tpc_db(&self) -> i8 {
        -6 + 2 * self.tpc as i8
    }
    /// The FDRA as a DCI 0_0 FDRA over `n_ul` RBs (38.213 §8.3), no hopping:
    /// truncated to its LSBs when the BWP is 180 RBs or fewer, else
    /// extended with zero MSBs (after the hopping bits, none here), which
    /// leaves the value as it is.
    pub fn fdra_for(&self, n_ul: usize) -> u32 {
        let w = crate::phy::pdcch::fdra_bits(n_ul);
        if n_ul <= 180 {
            self.fdra as u32 & ((1 << w) - 1)
        } else {
            self.fdra as u32
        }
    }
}

/// One MAC RAR with its RAPID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rar {
    pub rapid: u8,
    pub ta: u16,
    /// the 27 grant bits as sent
    pub grant_bits: u32,
    pub grant: RarGrant,
    pub tc_rnti: u16,
}

/// What a RAR MAC PDU holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RarPdu {
    pub backoff: Option<u8>,
    /// RAPIDs with no MAC RAR (SI request acknowledgements)
    pub rapid_only: Vec<u8>,
    pub rars: Vec<Rar>,
    /// octets after the last subPDU (padding)
    pub padding: usize,
}

/// Parse a RAR MAC PDU. `si_rapids` are the preambles configured for SI
/// requests (their subPDUs carry no MAC RAR); none in the test cell.
pub fn parse_rar(pdu: &[u8], si_rapids: &[u8]) -> Result<RarPdu, String> {
    let mut out = RarPdu::default();
    let mut i = 0;
    loop {
        let h = *pdu.get(i).ok_or("RAR PDU ends inside a subheader")?;
        let (e, t) = (h >> 7, (h >> 6) & 1);
        i += 1;
        if t == 0 {
            if !out.rars.is_empty() || !out.rapid_only.is_empty() || out.backoff.is_some() {
                return Err("Backoff Indicator subPDU not first".into());
            }
            out.backoff = Some(h & 0xf);
        } else {
            let rapid = h & 0x3f;
            if si_rapids.contains(&rapid) {
                out.rapid_only.push(rapid);
            } else {
                let r = pdu.get(i..i + 7).ok_or("MAC RAR cut short")?;
                if r[0] >> 7 != 0 {
                    return Err("MAC RAR reserved bit set".into());
                }
                let grant_bits = bits(r, 13, 27) as u32;
                out.rars.push(Rar {
                    rapid,
                    ta: bits(r, 1, 12) as u16,
                    grant_bits,
                    grant: RarGrant::from_bits(grant_bits),
                    tc_rnti: bits(r, 40, 16) as u16,
                });
                i += 7;
            }
        }
        if e == 0 {
            break;
        }
    }
    out.padding = pdu.len() - i;
    Ok(out)
}

/// DL-SCH LCIDs of Table 6.2.1-1 this parser names.
pub const LCID_CCCH: u8 = 0;
pub const LCID_LONG_DRX: u8 = 59;
pub const LCID_DRX: u8 = 60;
pub const LCID_TA: u8 = 61;
pub const LCID_CONRES: u8 = 62;
pub const LCID_PADDING: u8 = 63;

/// One DL-SCH subPDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DlSub {
    /// MAC SDU on a logical channel (0 = CCCH)
    Sdu {
        lcid: u8,
        data: Vec<u8>,
    },
    ConRes([u8; 6]),
    Ta {
        tag: u8,
        ta: u8,
    },
    Drx,
    LongDrx,
    /// any other MAC CE, kept raw (variable size ones only: a fixed-size CE
    /// this parser does not know ends the parse with an error)
    Ce {
        lcid: u8,
        data: Vec<u8>,
    },
    Padding(usize),
}

/// Fixed-size DL MAC CEs (R/LCID subheader): their payload octets.
fn fixed_size(lcid: u8) -> Option<usize> {
    match lcid {
        LCID_CONRES => Some(6),
        LCID_TA => Some(1),
        LCID_DRX | LCID_LONG_DRX => Some(0),
        58 => Some(1), // SCell activation, one octet
        57 => Some(4), // SCell activation, four octets
        56 => Some(1), // duplication activation
        LCID_PADDING => Some(0),
        _ => None,
    }
}

/// Parse a DL-SCH MAC PDU into its subPDUs.
pub fn parse_dlsch(pdu: &[u8]) -> Result<Vec<DlSub>, String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < pdu.len() {
        let h = pdu[i];
        if h >> 7 != 0 {
            return Err(format!("reserved bit set at octet {i}"));
        }
        let lcid = h & 0x3f;
        if lcid == LCID_PADDING {
            out.push(DlSub::Padding(pdu.len() - i - 1));
            break;
        }
        if let Some(n) = fixed_size(lcid) {
            let d = pdu.get(i + 1..i + 1 + n).ok_or(format!("LCID {lcid} CE cut short"))?;
            out.push(match lcid {
                LCID_CONRES => DlSub::ConRes(d.try_into().expect("6 octets")),
                LCID_TA => DlSub::Ta { tag: d[0] >> 6, ta: d[0] & 0x3f },
                LCID_DRX => DlSub::Drx,
                LCID_LONG_DRX => DlSub::LongDrx,
                _ => DlSub::Ce { lcid, data: d.to_vec() },
            });
            i += 1 + n;
            continue;
        }
        if (33..=46).contains(&lcid) {
            return Err(format!("reserved LCID {lcid}"));
        }
        let f = (h >> 6) & 1;
        let (l, hl) = if f == 0 {
            (*pdu.get(i + 1).ok_or("L cut short")? as usize, 2)
        } else {
            let b = pdu.get(i + 1..i + 3).ok_or("L cut short")?;
            (((b[0] as usize) << 8) | b[1] as usize, 3)
        };
        let d = pdu.get(i + hl..i + hl + l).ok_or(format!("LCID {lcid} SDU of {l} octets cut short"))?.to_vec();
        out.push(if lcid <= 32 { DlSub::Sdu { lcid, data: d } } else { DlSub::Ce { lcid, data: d } });
        i += hl + l;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An invented RAR: RAPID 5, TA 300, grant fields set one by one, TC-RNTI 0x1234.
    fn rar_pdu() -> Vec<u8> {
        let g: u32 = (1 << 26) | (0x155 << 12) | (2 << 8) | (3 << 4) | (6 << 1);
        let v: u64 = ((300u64) << 43) | ((g as u64) << 16) | 0x1234;
        let mut p = vec![0x40 | 5];
        p.extend((0..7).rev().map(|k| (v >> (8 * k)) as u8));
        p.extend([0, 0]);
        p
    }

    #[test]
    fn rar_fields() {
        let r = parse_rar(&rar_pdu(), &[]).unwrap();
        assert_eq!(r.padding, 2);
        let x = &r.rars[0];
        assert_eq!((x.rapid, x.ta, x.tc_rnti), (5, 300, 0x1234));
        assert_eq!(x.grant, RarGrant { hopping: 1, fdra: 0x155, tdra: 2, mcs: 3, tpc: 6, csi: 0 });
        assert_eq!(x.grant.tpc_db(), 6);
        // E set with nothing after it
        let mut p = rar_pdu();
        p.truncate(8);
        p[0] |= 0x80;
        assert!(parse_rar(&p, &[]).is_err());
        // a backoff subPDU first
        let mut p = vec![0x80 | 3];
        p.extend(rar_pdu());
        let r = parse_rar(&p, &[]).unwrap();
        assert_eq!(r.backoff, Some(3));
        assert_eq!(r.rars.len(), 1);
    }

    #[test]
    fn two_ues_in_one_rar() {
        // another UE's RAR first (E set), ours (RAPID 41) second: both
        // parse, each with its own TC-RNTI, and ours is found by RAPID
        // (TS 38.321 §5.1.4, §6.1.5)
        let sub = |rapid: u8, tc: u16, more: bool| {
            let v: u64 = (2u64 << 43) | tc as u64;
            let mut p = vec![if more { 0x80 } else { 0 } | 0x40 | rapid];
            p.extend((0..7).rev().map(|k| (v >> (8 * k)) as u8));
            p
        };
        let mut p = sub(5, 0x4601, true);
        p.extend(sub(41, 0x4602, false));
        let r = parse_rar(&p, &[]).unwrap();
        assert_eq!(r.rars.iter().map(|x| (x.rapid, x.tc_rnti)).collect::<Vec<_>>(), [(5, 0x4601), (41, 0x4602)]);
        assert_eq!(r.rars.iter().find(|x| x.rapid == 41).map(|x| x.tc_rnti), Some(0x4602));
    }

    #[test]
    fn grant_fdra_truncation() {
        let g = RarGrant { hopping: 0, fdra: 0x3fff, tdra: 0, mcs: 0, tpc: 0, csi: 0 };
        assert_eq!(g.fdra_for(52), 0x7ff);
        assert_eq!(g.fdra_for(273), 0x3fff);
    }

    #[test]
    fn dlsch_subpdus() {
        // ConRes CE, TA CE, CCCH SDU of 3 octets (8-bit L), LCID 1 SDU of 300 octets (16-bit L), padding
        let mut p = vec![62, 1, 2, 3, 4, 5, 6, 61, (1 << 6) | 17, 0, 3, 0xa, 0xb, 0xc, 0x40 | 1, 0x01, 0x2c];
        p.extend(vec![0x55; 300]);
        p.extend([63, 0, 0]);
        let s = parse_dlsch(&p).unwrap();
        assert_eq!(s[0], DlSub::ConRes([1, 2, 3, 4, 5, 6]));
        assert_eq!(s[1], DlSub::Ta { tag: 1, ta: 17 });
        assert_eq!(s[2], DlSub::Sdu { lcid: 0, data: vec![0xa, 0xb, 0xc] });
        assert!(matches!(&s[3], DlSub::Sdu { lcid: 1, data } if data.len() == 300));
        assert_eq!(s[4], DlSub::Padding(2));
        assert!(parse_dlsch(&[0, 9, 1]).is_err(), "SDU longer than the PDU");
        assert!(parse_dlsch(&[40, 1, 1]).is_err(), "reserved LCID");
    }
}
