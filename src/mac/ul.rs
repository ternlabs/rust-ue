// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! UL-SCH MAC PDUs, TS 38.321 V15.14.0:
//! - §6.1.2: subPDUs; R/F/LCID/L subheaders (8-bit L with F = 0, 16-bit
//!   with F = 1) for SDUs, R/LCID for fixed-size CEs, padding and UL
//!   CCCH; UL CEs after all SDUs and before padding.
//! - Table 6.2.1-2: UL-SCH LCIDs.
//! - §6.1.3.1: the Short BSR (LCG ID 3 bits, Buffer Size 5 bits) and the
//!   levels of Table 6.1.3.1-1.

/// UL-SCH LCIDs of Table 6.2.1-2 this builder writes.
pub const LCID_CCCH48: u8 = 52;
pub const LCID_SHORT_BSR: u8 = 61;
pub const LCID_PADDING: u8 = 63;

/// Table 6.1.3.1-1, the upper bound in bytes of index 1..30 (31 is "> 150000").
const BS5: [u32; 30] = [
    10, 14, 20, 28, 38, 53, 74, 102, 142, 198, 276, 384, 535, 745, 1038, 1446, 2014, 2806, 3909, 5446, 7587, 10570,
    14726, 20516, 28581, 39818, 55474, 77284, 107669, 150000,
];

/// The 5-bit Buffer Size index for `bytes` buffered (the smallest level that holds them).
pub fn bs5(bytes: u32) -> u8 {
    if bytes == 0 {
        return 0;
    }
    BS5.iter().position(|&b| bytes <= b).map_or(31, |i| i as u8 + 1)
}

/// One UL subPDU before it is laid out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UlSub {
    /// UL CCCH SDU of 48 bits (RRCSetupRequest), R/LCID subheader
    Ccch48([u8; 6]),
    /// MAC SDU on logical channel 1..32, R/F/LCID/L subheader
    Sdu(u8, Vec<u8>),
    /// Short BSR: LCG ID and buffered bytes
    ShortBsr(u8, u32),
}

impl UlSub {
    fn len(&self) -> usize {
        match self {
            UlSub::Ccch48(_) => 7,
            UlSub::Sdu(_, d) if d.len() < 256 => 2 + d.len(),
            UlSub::Sdu(_, d) => 3 + d.len(),
            UlSub::ShortBsr(..) => 2,
        }
    }
}

/// Lay out `subs` (SDUs first, then CEs, as §6.1.2 orders them) in a TB of
/// `tbs` bytes, padding the rest. Error if they do not fit.
pub fn build(subs: &[UlSub], tbs: usize) -> Result<Vec<u8>, String> {
    let mut sdus: Vec<&UlSub> = subs.iter().filter(|s| !matches!(s, UlSub::ShortBsr(..))).collect();
    sdus.extend(subs.iter().filter(|s| matches!(s, UlSub::ShortBsr(..))));
    let need: usize = sdus.iter().map(|s| s.len()).sum();
    if need > tbs {
        return Err(format!("MAC subPDUs need {need} bytes, TB is {tbs}"));
    }
    let mut out = Vec::with_capacity(tbs);
    for s in sdus {
        match s {
            UlSub::Ccch48(d) => {
                out.push(LCID_CCCH48);
                out.extend_from_slice(d);
            }
            UlSub::Sdu(lcid, d) => {
                if !(1..=32).contains(lcid) {
                    return Err(format!("LCID {lcid} is not a logical channel"));
                }
                if d.len() < 256 {
                    out.extend_from_slice(&[*lcid, d.len() as u8]);
                } else if d.len() < 65536 {
                    out.extend_from_slice(&[0x40 | lcid, (d.len() >> 8) as u8, d.len() as u8]);
                } else {
                    return Err("MAC SDU over 65535 bytes".into());
                }
                out.extend_from_slice(d);
            }
            UlSub::ShortBsr(lcg, bytes) => {
                out.extend_from_slice(&[LCID_SHORT_BSR, (lcg & 7) << 5 | bs5(*bytes)]);
            }
        }
    }
    if out.len() < tbs {
        out.push(LCID_PADDING);
        out.resize(tbs, 0);
    }
    Ok(out)
}

/// Msg3 of the contention-based random access: the RRCSetupRequest on
/// UL CCCH (LCID 52) and padding, in a TB of `tbs` bytes.
pub fn msg3(ccch: [u8; 6], tbs: usize) -> Result<Vec<u8>, String> {
    build(&[UlSub::Ccch48(ccch)], tbs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msg3_in_11_bytes() {
        let p = msg3([1, 2, 3, 4, 5, 6], 11).unwrap();
        assert_eq!(p, vec![52, 1, 2, 3, 4, 5, 6, 63, 0, 0, 0]);
        assert_eq!(msg3([0; 6], 7).unwrap().len(), 7, "no room, no padding subheader");
        assert!(msg3([0; 6], 6).is_err());
    }

    #[test]
    fn sdu_then_bsr_then_padding() {
        let p = build(&[UlSub::ShortBsr(0, 60), UlSub::Sdu(1, vec![0xaa; 3])], 10).unwrap();
        assert_eq!(p, vec![1, 3, 0xaa, 0xaa, 0xaa, 61, 7, 63, 0, 0]);
        let long = build(&[UlSub::Sdu(1, vec![0; 300])], 303).unwrap();
        assert_eq!(&long[..3], &[0x41, 1, 44]);
    }

    #[test]
    fn buffer_size_levels() {
        assert_eq!(bs5(0), 0);
        assert_eq!(bs5(10), 1);
        assert_eq!(bs5(11), 2);
        assert_eq!(bs5(150_000), 30);
        assert_eq!(bs5(150_001), 31);
    }
}
