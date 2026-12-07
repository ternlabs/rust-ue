// SPDX-FileCopyrightText: Copyright (C) 2026 Tern Labs
// SPDX-License-Identifier: AGPL-3.0-only
//
//! The BCH transport channel, TS 38.212 clause 7.1, for L_max = 4 (the
//! test cell's band n3, FR1 <= 3 GHz): payload generation and interleaving
//! (7.1.1), scrambling (7.1.2), CRC24C (7.1.3), polar K = 56, E = 864
//! (7.1.4, 7.1.5). A = 24 (the BCCH-BCH-Message).

use super::crc::{self, CRC24C};
use super::polar::PolarCode;
use super::seq::gold;
use super::tables::PBCH_G;

pub const A: usize = 24;
pub const A_BAR: usize = A + 8;
pub const K: usize = A_BAR + 24;
pub const E: usize = 864;

/// What the PBCH carries beyond the MIB bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Payload {
    /// a_0 .. a_23: the BCCH-BCH-Message
    pub mib: Vec<u8>,
    /// the full 10-bit SFN (6 MSBs from the MIB, 4 LSBs added by L1)
    pub sfn: u16,
    /// half frame bit
    pub hrf: u8,
    /// a_(A+5): the MSB of k_SSB (L_max = 4)
    pub k_ssb_msb: u8,
}

/// dest[i]: index in the interleaved sequence a' of payload bit a_i,
/// clause 7.1.1 with Table 7.1.1-1.
fn dest() -> [usize; A_BAR] {
    let (mut j_sfn, j_hrf, mut j_ssb, mut j_other) = (0usize, 10usize, 11usize, 14usize);
    let mut d = [0usize; A_BAR];
    for (i, di) in d.iter_mut().enumerate() {
        let sfn_bit = (1..=6).contains(&i) || (A..A + 4).contains(&i);
        *di = if sfn_bit {
            j_sfn += 1;
            PBCH_G[j_sfn - 1] as usize
        } else if i == A + 4 {
            PBCH_G[j_hrf] as usize
        } else if i >= A + 5 {
            j_ssb += 1;
            PBCH_G[j_ssb - 1] as usize
        } else {
            j_other += 1;
            PBCH_G[j_other - 1] as usize
        };
    }
    d
}

/// The scrambling sequence s_0..s_(A_BAR-1) of clause 7.1.2 for a cell
/// and v = (3rd LSB, 2nd LSB) of the SFN. With L_max = 4 the unscrambled
/// bits are the half frame bit and the SFN's 2nd and 3rd LSBs; M = A_BAR - 3.
fn scrambling(pci: u16, v: usize) -> [u8; A_BAR] {
    const M: usize = A_BAR - 3;
    let c = gold(pci as u32, 4 * M);
    let d = dest();
    let skip = [d[A + 1], d[A + 2], d[A + 4]];
    let mut s = [0u8; A_BAR];
    let mut j = 0;
    for (i, si) in s.iter_mut().enumerate() {
        if !skip.contains(&i) {
            *si = c[j + v * M];
            j += 1;
        }
    }
    s
}

/// Build the 56 bits after CRC attachment (clause 7.1.1-7.1.3).
pub fn pack(p: &Payload, pci: u16) -> Vec<u8> {
    assert_eq!(p.mib.len(), A);
    let mut a = p.mib.clone();
    for b in (0..4).rev() {
        a.push(((p.sfn >> b) & 1) as u8); // 4th, 3rd, 2nd, 1st LSB
    }
    a.push(p.hrf);
    a.extend_from_slice(&[p.k_ssb_msb, 0, 0]);
    let d = dest();
    let mut ap = [0u8; A_BAR];
    for (i, &di) in d.iter().enumerate() {
        ap[di] = a[i];
    }
    let v = ((p.sfn >> 1) & 3) as usize;
    let s = scrambling(pci, v);
    let mut out: Vec<u8> = ap.iter().zip(&s).map(|(x, y)| x ^ y).collect();
    crc::attach(&mut out, CRC24C, 24);
    out
}

/// Undo `pack`. None when the CRC fails.
pub fn unpack(c: &[u8], pci: u16) -> Option<Payload> {
    if c.len() != K || !crc::check(c, CRC24C, 24) {
        return None;
    }
    let d = dest();
    let app = &c[..A_BAR];
    // the 3rd and 2nd LSBs are not scrambled; they choose v
    let v = 2 * app[d[A + 1]] as usize + app[d[A + 2]] as usize;
    let s = scrambling(pci, v);
    let a: Vec<u8> = d.iter().map(|&di| app[di] ^ s[di]).collect();
    let msb6 = a[1..7].iter().fold(0u16, |acc, &b| (acc << 1) | b as u16);
    let lsb4 = a[A..A + 4].iter().fold(0u16, |acc, &b| (acc << 1) | b as u16);
    Some(Payload { mib: a[..A].to_vec(), sfn: (msb6 << 4) | lsb4, hrf: a[A + 4], k_ssb_msb: a[A + 5] })
}

/// The BCH channel code (K = 56, E = 864, n_max = 9, I_IL = 1).
pub fn code() -> PolarCode {
    PolarCode::new(K, E, 9, true)
}

/// Decode 864 descrambled LLRs (see `super::ssb`) to a payload.
pub fn decode(code: &PolarCode, llr: &[f32], pci: u16) -> Option<Payload> {
    unpack(&code.decode(llr), pci)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rrc::mib::Mib;

    fn mib(sfn: u16) -> Mib {
        Mib {
            sfn_msb6: (sfn >> 4) as u8,
            scs30or120: false,
            ssb_subcarrier_offset: 6,
            dmrs_type_a_position: 2,
            coreset0: 6,
            search_space0: 0,
            cell_barred: false,
            intra_freq_reselection_allowed: true,
            spare: 0,
        }
    }

    #[test]
    fn dest_is_a_permutation_and_follows_the_table() {
        let d = dest();
        let mut s = d.to_vec();
        s.sort();
        assert_eq!(s, (0..A_BAR).collect::<Vec<_>>());
        // a_0 (the CHOICE bit) is the first "other" bit -> G(14)
        assert_eq!(d[0], PBCH_G[14] as usize);
        // the MIB's SFN MSB is the first SFN bit -> G(0); the 4th LSB -> G(6)
        assert_eq!(d[1], PBCH_G[0] as usize);
        assert_eq!(d[A], PBCH_G[6] as usize);
        assert_eq!(d[A + 4], PBCH_G[10] as usize);
    }

    #[test]
    fn pack_unpack_every_sfn() {
        for pci in [0u16, 1, 503, 1007] {
            for sfn in (0..1024u16).step_by(37).chain([1023]) {
                let p = Payload { mib: mib(sfn).encode(), sfn, hrf: (sfn & 1) as u8, k_ssb_msb: 0 };
                let c = pack(&p, pci);
                assert_eq!(c.len(), K);
                assert_eq!(unpack(&c, pci).unwrap(), p, "pci {pci} sfn {sfn}");
                let mut bad = c.clone();
                bad[3] ^= 1;
                assert!(unpack(&bad, pci).is_none());
            }
        }
    }

    #[test]
    fn through_the_polar_code() {
        let code = code();
        let p = Payload { mib: mib(517).encode(), sfn: 517, hrf: 1, k_ssb_msb: 1 };
        let e = code.encode(&pack(&p, 1));
        let llr: Vec<f32> = e.iter().map(|&b| 1.0 - 2.0 * b as f32).collect();
        assert_eq!(decode(&code, &llr, 1).unwrap(), p);
    }
}
