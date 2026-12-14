// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! UL-SCH MAC PDUs, TS 38.321 V15.14.0:
//! - §6.1.2: subPDUs; R/F/LCID/L subheaders (8-bit L with F = 0, 16-bit
//!   with F = 1) for SDUs, R/LCID for fixed-size CEs, padding and UL
//!   CCCH; UL CEs after all SDUs and before padding.
//! - Table 6.2.1-2: UL-SCH LCIDs.
//! - §6.1.3.1: the Short BSR and the Short Truncated BSR (LCG ID 3 bits,
//!   Buffer Size 5 bits, the levels of Table 6.1.3.1-1), and the Long BSR
//!   (one bit per LCG, LCG 7 in the top bit, then 8 bits of Buffer Size
//!   for each LCG marked, lowest LCG first, the levels of Table 6.1.3.1-2).

/// UL-SCH LCIDs of Table 6.2.1-2 this builder writes.
pub const LCID_CCCH48: u8 = 52;
pub const LCID_SHORT_TRUNC_BSR: u8 = 59;
pub const LCID_SHORT_BSR: u8 = 61;
pub const LCID_LONG_BSR: u8 = 62;
pub const LCID_PADDING: u8 = 63;

/// Table 6.1.3.1-1, the upper bound in bytes of index 1..30 (31 is "> 150000").
const BS5: [u32; 30] = [
    10, 14, 20, 28, 38, 53, 74, 102, 142, 198, 276, 384, 535, 745, 1038, 1446, 2014, 2806, 3909, 5446, 7587, 10570,
    14726, 20516, 28581, 39818, 55474, 77284, 107669, 150000,
];

/// Table 6.1.3.1-2, the upper bound in bytes of index 1..253 (254 is "> 81338368").
#[rustfmt::skip]
const BS8: [u32; 253] = [
    10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 22, 23, 25, 26, 28, 30, 32, 34, 36, 38, 40, 43, 46, 49, 52, 55, 59,
    62, 66, 71, 75, 80, 85, 91, 97, 103, 110, 117, 124, 132, 141, 150, 160, 170, 181, 193, 205, 218, 233, 248, 264,
    281, 299, 318, 339, 361, 384, 409, 436, 464, 494, 526, 560, 597, 635, 677, 720, 767, 817, 870, 926, 987, 1051,
    1119, 1191, 1269, 1351, 1439, 1532, 1631, 1737, 1850, 1970, 2098, 2234, 2379, 2533, 2698, 2873, 3059, 3258, 3469,
    3694, 3934, 4189, 4461, 4751, 5059, 5387, 5737, 6109, 6506, 6928, 7378, 7857, 8367, 8910, 9488, 10104, 10760,
    11458, 12202, 12994, 13838, 14736, 15692, 16711, 17795, 18951, 20181, 21491, 22885, 24371, 25953, 27638, 29431,
    31342, 33376, 35543, 37850, 40307, 42923, 45709, 48676, 51836, 55200, 58784, 62599, 66663, 70990, 75598, 80505,
    85730, 91295, 97221, 103532, 110252, 117409, 125030, 133146, 141789, 150992, 160793, 171231, 182345, 194182,
    206786, 220209, 234503, 249725, 265935, 283197, 301579, 321155, 342002, 364202, 387842, 413018, 439827, 468377,
    498780, 531156, 565634, 602350, 641449, 683087, 727427, 774645, 824928, 878475, 935498, 996222, 1060888, 1129752,
    1203085, 1281179, 1364342, 1452903, 1547213, 1647644, 1754595, 1868488, 1989774, 2118933, 2256475, 2402946,
    2558924, 2725027, 2901912, 3090279, 3290873, 3504487, 3731968, 3974215, 4232186, 4506902, 4799451, 5110989,
    5442750, 5796046, 6172275, 6572925, 6999582, 7453933, 7937777, 8453028, 9001725, 9586039, 10208280, 10870913,
    11576557, 12328006, 13128233, 13980403, 14887889, 15854280, 16883401, 17979324, 19146385, 20389201, 21712690,
    23122088, 24622972, 26221280, 27923336, 29735875, 31666069, 33721553, 35910462, 38241455, 40723756, 43367187,
    46182206, 49179951, 52372284, 55771835, 59392055, 63247269, 67352729, 71724679, 76380419, 81338368,
];

/// The 5-bit Buffer Size index for `bytes` buffered (the smallest level that holds them).
pub fn bs5(bytes: u32) -> u8 {
    if bytes == 0 {
        return 0;
    }
    BS5.iter().position(|&b| bytes <= b).map_or(31, |i| i as u8 + 1)
}

/// The 8-bit Buffer Size index for `bytes` buffered (the smallest level that holds them).
pub fn bs8(bytes: u32) -> u8 {
    if bytes == 0 {
        return 0;
    }
    BS8.partition_point(|&b| b < bytes) as u8 + 1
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
    /// Short Truncated BSR: more LCGs have data than the one it reports
    ShortTruncBsr(u8, u32),
    /// Long BSR: (LCG ID, buffered bytes), each LCG once
    LongBsr(Vec<(u8, u32)>),
}

impl UlSub {
    fn len(&self) -> usize {
        match self {
            UlSub::Ccch48(_) => 7,
            UlSub::Sdu(_, d) if d.len() < 256 => 2 + d.len(),
            UlSub::Sdu(_, d) => 3 + d.len(),
            UlSub::ShortBsr(..) | UlSub::ShortTruncBsr(..) => 2,
            UlSub::LongBsr(l) => 3 + l.len(),
        }
    }

    /// A MAC control element, which goes after the SDUs.
    fn is_ce(&self) -> bool {
        matches!(self, UlSub::ShortBsr(..) | UlSub::ShortTruncBsr(..) | UlSub::LongBsr(_))
    }
}

/// Lay out `subs` (SDUs first, then CEs, as §6.1.2 orders them) in a TB of
/// `tbs` bytes, padding the rest. Error if they do not fit.
pub fn build(subs: &[UlSub], tbs: usize) -> Result<Vec<u8>, String> {
    let mut sdus: Vec<&UlSub> = subs.iter().filter(|s| !s.is_ce()).collect();
    sdus.extend(subs.iter().filter(|s| s.is_ce()));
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
            UlSub::ShortTruncBsr(lcg, bytes) => {
                out.extend_from_slice(&[LCID_SHORT_TRUNC_BSR, (lcg & 7) << 5 | bs5(*bytes)]);
            }
            UlSub::LongBsr(l) => {
                let mut l = l.clone();
                l.sort_unstable();
                let map = l.iter().fold(0u8, |m, (g, _)| m | 1 << (g & 7));
                if map.count_ones() as usize != l.len() {
                    return Err(format!("Long BSR with an LCG twice: {l:?}"));
                }
                out.extend_from_slice(&[LCID_LONG_BSR, 1 + l.len() as u8, map]);
                out.extend(l.iter().map(|&(_, b)| bs8(b)));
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
        assert_eq!(bs8(0), 0);
        assert_eq!((bs8(1), bs8(10), bs8(11)), (1, 1, 2));
        assert_eq!((bs8(31_342), bs8(31_343)), (128, 129));
        assert_eq!((bs8(81_338_368), bs8(81_338_369), bs8(u32::MAX)), (253, 254, 254));
        assert!(BS8.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn long_and_truncated_bsr() {
        // LCGs 2 and 0, given out of order: the bitmap, then LCG 0 before LCG 2
        let p = build(&[UlSub::LongBsr(vec![(2, 11), (0, 0)]), UlSub::Sdu(4, vec![0xaa])], 10).unwrap();
        assert_eq!(p, vec![4, 1, 0xaa, 62, 3, 0b101, 0, 2, 63, 0]);
        let p = build(&[UlSub::LongBsr(vec![(7, 10)])], 4).unwrap();
        assert_eq!(p, vec![62, 2, 0x80, 1]);
        assert!(build(&[UlSub::LongBsr(vec![(1, 1), (1, 2)])], 9).is_err());
        let p = build(&[UlSub::ShortTruncBsr(3, 60)], 2).unwrap();
        assert_eq!(p, vec![59, 3 << 5 | 7]);
    }
}
